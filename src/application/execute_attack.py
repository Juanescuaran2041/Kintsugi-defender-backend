"""Use case: execute_attack (G1, task 1.1).

Runs the attack cycle against the decoy lab.

For every technique of the closed MITRE catalog:
  1. Check the kill switch and the step limit.
  2. Ask the LLM (ReasoningEngine) for a proposed technique with an observation
     and its reasoning.
  3. Validate: technique in the catalog, not already run in this phase,
     T1078.004 first, ARN allowlist.
  4. If the LLM fails or returns invalid JSON twice in a row, fall back to the
     catalog order.
  5. Save the decision (accepted or rejected) as an AttackerDecision.
  6. If accepted, run the technique through AttackToolsPort.
  7. Save the AttackTechnique with its result.
  8. On the reattack phase, overlay COVERS on the techniques that the applied
     remediations block or detect.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from src.domain.entities.decision import AttackerDecision, AttackerDecisionSource
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.entities.attack_technique import (
    CATALOG,
    Phase,
    AttackTechnique,
    TechniqueID,
    TechniqueStatus,
)
from src.domain.ports.attack_tools_port import AttackToolsPort, TechniqueResult
from src.domain.ports.kill_switch_port import KillSwitchPort
from src.domain.ports.log_query_port import LogQueryPort
from src.domain.ports.reasoning_engine import ReasoningEngine
from src.domain.ports.run_repository import RunRepository
from src.domain.entities.recommendation import RemediationAction, COVERS, RecommendationStatus
from src.shared.config import Config
from src.shared.exceptions import (
    AllowlistViolationError,
    KillSwitchActiveError,
    StepLimitExceededError,
)

logger = logging.getLogger(__name__)


@dataclass
class ExecuteAttackResult:
    run: Run
    executed_techniques: list[AttackTechnique]
    decisions: list[AttackerDecision]


class ExecuteAttack:
    """Use case: runs an attack (initial or reattack phase) on a run."""

    def __init__(
        self,
        run_repository: RunRepository,
        reasoning_engine: ReasoningEngine,
        attack_tools: AttackToolsPort,
        kill_switch: KillSwitchPort,
        config: Config,
    ) -> None:
        self._repo = run_repository
        self._llm = reasoning_engine
        self._tools = attack_tools
        self._kill_switch = kill_switch
        self._config = config

    def execute(self, run_id: str, phase: Phase) -> ExecuteAttackResult:
        run = self._repo.get_run(run_id)
        if run is None:
            from src.shared.exceptions import RunNotFoundError

            raise RunNotFoundError(run_id)

        if self._kill_switch.is_active():
            raise KillSwitchActiveError()

        run.status = RunStatus.ATTACKING if phase == Phase.INITIAL else RunStatus.REATTACKING
        run.updated_at = datetime.now(timezone.utc)
        self._repo.save_run(run)

        previous = self._repo.list_techniques(run_id, phase)
        done = {t.technique_id for t in previous}

        applied: set[RemediationAction] = set()
        if phase == Phase.REATTACK:
            applied = {
                r.action
                for r in self._repo.list_recommendations(run_id)
                if r.status == RecommendationStatus.APPLIED
            }

        decisions: list[AttackerDecision] = []
        executed: list[AttackTechnique] = []
        step = len(self._repo.list_decisions(run_id, phase.value))
        invalid_count = 0

        def record(technique: str, accepted: bool, source, observation, reasoning,
                      reason: str | None = None, result: str | None = None) -> None:
            decision = AttackerDecision(
                step=step, phase=phase.value, observation=observation,
                reasoning=reasoning, proposed_technique=technique, accepted=accepted,
                rejection_reason=reason, source=source, result=result,
                timestamp=datetime.now(timezone.utc),
            )
            self._repo.save_decision(run_id, decision)
            decisions.append(decision)

        pending = [t for t, _, _ in CATALOG if t not in done]
        for technique_id in list(pending):
            if not self._tools.validate_target_arn(self._tools.target_arn(technique_id)):
                step += 1
                record(technique_id.value, False, AttackerDecisionSource.FALLBACK,
                          f"Target ARN not allowed for {technique_id.value}",
                          "Allowlist violation", reason="not_in_allowlist")
                pending.remove(technique_id)

        while pending:
            if self._kill_switch.is_active():
                raise KillSwitchActiveError()
            step += 1
            if step > self._config.attacker_max_steps:
                raise StepLimitExceededError()

            # With no room for another rejection, or after two invalid replies,
            # the catalog order wins (D20).
            no_margin = self._config.attacker_max_steps - step + 1 <= len(pending)
            proposal, llm_down = None, False
            if invalid_count < 2 and not no_margin:
                proposal, llm_down = self._ask_llm_for_decision(
                    run_id, phase, step, previous + executed
                )

            if proposal is None and (llm_down or invalid_count >= 2 or no_margin):
                chosen = pending[0]
                source = AttackerDecisionSource.FALLBACK
                observation = "Sin una propuesta válida del modelo"
                reasoning = "Respaldo: orden del catálogo"
            else:
                data = proposal or {}
                proposed_name = str(data.get("technique", ""))
                observation = str(data.get("observation", ""))
                reasoning = str(data.get("reasoning", ""))
                reason = None
                if proposal is None:
                    reason = "invalid_response"
                elif proposed_name not in {t.value for t, _, _ in CATALOG}:
                    reason = "technique_not_in_catalog"
                elif TechniqueID(proposed_name) not in pending:
                    reason = "already_run_in_phase"
                elif TechniqueID.T1078_004 in pending and proposed_name != TechniqueID.T1078_004.value:
                    reason = "t1078004_must_go_first"
                if reason:
                    invalid_count += 1
                    record(proposed_name, False, AttackerDecisionSource.LLM,
                              observation, reasoning, reason=reason)
                    continue
                chosen = TechniqueID(proposed_name)
                source = AttackerDecisionSource.LLM

            invalid_count = 0
            technique = self._build_technique(
                chosen, self._technique_name(chosen), self._technique_description(chosen),
                phase, self._tools.execute(chosen), applied=applied,
                explanation=reasoning,
            )
            self._repo.save_technique(run_id, technique)
            record(chosen.value, True, source, observation, reasoning,
                      result=technique.status.value)
            executed.append(technique)
            pending.remove(chosen)

        return ExecuteAttackResult(
            run=run,
            executed_techniques=executed,
            decisions=decisions,
        )

    def _ask_llm_for_decision(
        self,
        run_id: str,
        phase: Phase,
        step: int,
        previous_executed: list[AttackTechnique],
    ) -> tuple[dict[str, Any] | None, bool]:
        """Returns (proposal, llm_down). The proposal is None when the reply is not valid JSON."""
        try:
            catalog_txt = "\n".join(
                f"- {t.value}: {name} — {desc}" for t, name, desc in CATALOG
            )
            previous_txt = "\n".join(
                f"- {t.technique_id}: {t.status.value} ({t.explanation or 'no explanation'})"
                for t in previous_executed
            ) or "(none yet)"

            system_prompt = (
                "You are an attacker in an isolated cybersecurity lab. "
                "Your goal is to pick an attack technique from the closed MITRE ATT&CK catalog. "
                "The first technique of every phase is T1078.004 (use the leaked key) "
                "and you may not repeat one that has already run. "
                "Reply with valid JSON ONLY, with the keys: observation, reasoning, technique. "
                "Add no text outside the JSON. "
                # The dashboard is Spanish; only the keys and the technique id are not.
                "Write observation and reasoning in Spanish."
            )
            user_message = (
                f"Phase: {phase.value}\n"
                f"Step: {step}\n"
                f"Run: {run_id}\n"
                f"Available MITRE ATT&CK catalog:\n{catalog_txt}\n"
                f"Techniques already run in this phase:\n{previous_txt}\n"
                "Pick the next technique to run and justify your decision."
            )

            response = self._llm.invoke(system_prompt, user_message, self._config.max_tokens_per_invoke)
        except Exception:
            logger.exception("LLM invocation failed")
            return None, True
        try:
            data = json.loads(response)
        except json.JSONDecodeError:
            return None, False
        if not isinstance(data, dict) or not {"technique", "observation", "reasoning"} <= data.keys():
            return None, False
        return data, False

    def _build_technique(
        self,
        technique_id: TechniqueID,
        name: str,
        description: str,
        phase: Phase,
        result: TechniqueResult,
        applied: set[RemediationAction],
        explanation: str | None = None,
    ) -> AttackTechnique:
        status = result.status

        # AWS decides the blocking; only "detected" is overlaid, because AWS never reports it (D19).
        if status == TechniqueStatus.SUCCESS and any(
            COVERS.get(action, {}).get(technique_id) == TechniqueStatus.DETECTED for action in applied
        ):
            status = TechniqueStatus.DETECTED

        return AttackTechnique(
            technique_id=technique_id,
            name=name,
            description=description,
            status=status,
            phase=phase,
            raw_response=result.raw_response,
            error_detail=result.error_detail,
            explanation=explanation,
            resources=result.resources,
        )

    def _technique_name(self, technique_id: TechniqueID) -> str:
        for tid, name, _ in CATALOG:
            if tid == technique_id:
                return name
        return ""

    def _technique_description(self, technique_id: TechniqueID) -> str:
        for tid, _, desc in CATALOG:
            if tid == technique_id:
                return desc
        return ""
