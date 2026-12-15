"""Use case: consult_assistant (G7).

Answers an operator question about one run. The server builds the context from
the run itself, so neither the question nor the history can widen what the model
sees: only aggregates of the requested run are sent, never raw text written by
the attacker, the model or the operator.
"""

from __future__ import annotations

import json
from collections import Counter

from src.domain.entities.attack_technique import CATALOG, AttackTechnique, Phase, TechniqueID
from src.domain.entities.finding import Finding
from src.domain.entities.recommendation import Recommendation, RiskLevel
from src.domain.entities.run import Run

_TECHNIQUE_NAMES = {technique.value: name for technique, name, _ in CATALOG}
from src.domain.ports.chat_engine import ChatEngine
from src.domain.ports.run_repository import RunRepository
from src.shared.exceptions import RunNotFoundError


class ConsultAssistant:
    """Use case: answers a question about a run with the run as the only evidence."""

    def __init__(self, run_repository: RunRepository, chat_engine: ChatEngine) -> None:
        self._repo = run_repository
        self._chat = chat_engine

    def execute(
        self, run_id: str, question: str, history: tuple[tuple[str, str], ...] = ()
    ) -> str:
        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        context = self.build_context(
            run,
            self._repo.list_findings(run_id),
            self._repo.list_recommendations(run_id),
            {phase.value: self._repo.list_techniques(run_id, phase) for phase in Phase},
        )
        return self._chat.respond(context, question, history)

    @staticmethod
    def build_context(
        run: Run,
        findings: list[Finding],
        recommendations: list[Recommendation],
        techniques: dict[str, list[AttackTechnique]] | None = None,
    ) -> str:
        """Aggregates the run into the JSON the model is allowed to see.

        Only counts and enum values cross this line. Free text (task tokens,
        descriptions, IPs, user agents, the defender summary) stays out, and
        values outside the closed enums collapse to None or "unknown" so a
        poisoned record cannot smuggle instructions into the prompt.
        """
        verdict = run.verdict
        valid_severities = {level.value for level in RiskLevel}
        valid_techniques = {technique.value for technique in TechniqueID}

        context = {
            "status": run.status.value,
            "score_before": run.score_before,
            "score_after": run.score_after,
            "score_breakdown": run.score_breakdown,
            # What each technique did in each phase: without this the model
            # invents both the catalog and how the score moved.
            "techniques": {
                phase: {
                    technique.technique_id.value: {
                        "name": _TECHNIQUE_NAMES.get(technique.technique_id.value, "unknown"),
                        "outcome": technique.status.value,
                    }
                    for technique in phase_techniques
                }
                for phase, phase_techniques in (techniques or {}).items()
            },
            "verdict": {
                "result": verdict.result.value,
                "severity": verdict.severity if verdict.severity in valid_severities else None,
            } if verdict else None,
            "findings": {
                "total": len(findings),
                "confirmed": sum(f.confirmed is True for f in findings),
                "pending": sum(f.confirmed is None for f in findings),
                "by_technique": Counter(
                    f.mitre_technique if f.mitre_technique in valid_techniques else "unknown"
                    for f in findings
                ),
            },
            "recommendations": {
                "by_type": Counter(r.type.value for r in recommendations),
                "by_status": Counter(r.status.value for r in recommendations),
            },
        }
        return json.dumps(context, ensure_ascii=False)
