"""Use case: generate_recommendation (G1, task 1.3).

Produces 1-5 remediation recommendations ordered by risk, tied to CloudTrail
eventIDs, using actions from the closed catalog (D7).
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from src.domain.entities.decision import Verdict
from src.domain.entities.finding import Finding
from src.domain.entities.recommendation import (
    RemediationAction,
    RecommendationStatus,
    RiskLevel,
    Recommendation,
    RecommendationType,
)
from src.domain.entities.run import Run, RunStatus
from src.domain.ports.run_repository import RunRepository
from src.domain.ports.reasoning_engine import ReasoningEngine
from src.shared.exceptions import RunNotFoundError

logger = logging.getLogger(__name__)

# Actions of the closed catalog (D7) as strings, for validation.
VALID_ACTIONS = {a.value for a in RemediationAction}
VALID_TYPES = {t.value for t in RecommendationType}
VALID_LEVELS = {n.value for n in RiskLevel}


# (action, type, risk, technique that motivates it, description, change)
# The description is Spanish on purpose: the operator reads it on the dashboard
# before approving, so it is wire contract, not code.
_BASE = (
    ("revocar_clave_filtrada", "politica_iam", "critico", "T1078.004",
     "Desactivar la clave de acceso filtrada", {"iam:UpdateAccessKey": "Inactive"}),
    ("denegar_lectura_senuelo", "politica_iam", "alto", "T1530",
     "Denegar la lectura del bucket señuelo", {"Effect": "Deny", "Action": "s3:GetObject"}),
    ("denegar_enumeracion_usuarios", "politica_iam", "medio", "T1087.004",
     "Denegar la enumeración de usuarios IAM", {"Effect": "Deny", "Action": "iam:ListUsers"}),
    ("denegar_listado_buckets", "politica_iam", "medio", "T1526",
     "Denegar el listado de buckets", {"Effect": "Deny", "Action": "s3:ListAllMyBuckets"}),
    ("alarma_escalada", "alarma", "medio", "T1098.001",
     "Alarmar los intentos de escalar privilegios", {"eventName": "AttachUserPolicy"}),
)


# The operator approves what actually runs: the model does not write these texts.
_APPLIED = {action: (type, description, change) for action, type, _, _, description, change in _BASE}
_APPLIED["alarma_clave_filtrada"] = (
    "alarma", "Alarmar el uso de la clave filtrada", {"eventName": "GetCallerIdentity"},
)


def _catalog_recommendations(findings: list[Finding]) -> list[dict[str, Any]]:
    """Catalog recommendations for the observed techniques (all of them when there are no logs)."""
    seen = {h.mitre_technique for h in findings}
    return [
        {
            "action": action, "type": type, "risk_level": risk, "description": description,
            "justification": f"Catalog rule for technique {technique}.",
            "evidence_event_ids": [h.event_id for h in findings if h.mitre_technique == technique],
            "concrete_change": change,
        }
        for action, type, risk, technique, description, change in _BASE
        if not seen or technique in seen
    ][:5]


def _as_text(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)


@dataclass
class GenerateRecommendationResult:
    run: Run
    recommendations: list[Recommendation]


class GenerateRecommendation:
    """Use case: generates remediation recommendations for a run."""

    def __init__(
        self,
        run_repository: RunRepository,
        reasoning_engine: ReasoningEngine,
    ) -> None:
        self._repo = run_repository
        self._llm = reasoning_engine

    def execute(self, run_id: str) -> GenerateRecommendationResult:
        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        # Fetch the findings of the investigation.
        findings = self._repo.list_findings(run_id)

        # Fetch the verdict if there is one.
        verdict = run.verdict

        # Ask the LLM for recommendations.
        llm_recommendations = self._ask_llm_for_recommendations(run_id, findings, verdict)

        # Validate and build Recommendation objects.

        recommendations: list[Recommendation] = []
        for i, rec_data in enumerate(llm_recommendations[:5]):
            if any(r.action.value == rec_data.get("action") for r in recommendations):
                continue
            try:
                rec = self._build_recommendation(run_id, i + 1, rec_data, findings)
                recommendations.append(rec)
            except (ValueError, KeyError) as e:
                logger.warning("Invalid recommendation %d: %s", i + 1, e)
                continue

        # With no valid proposal from the model, the flow still needs something to approve.
        if not recommendations:
            recommendations = [
                self._build_recommendation(run_id, i + 1, data, findings)
                for i, data in enumerate(_catalog_recommendations(findings))
            ]

        # Order by risk level (critical > high > medium > low).
        risk_order = {
            RiskLevel.CRITICAL: 0,
            RiskLevel.HIGH: 1,
            RiskLevel.MEDIUM: 2,
            RiskLevel.LOW: 3,
        }
        recommendations.sort(key=lambda r: risk_order.get(r.risk_level, 99))

        # Save the recommendations.
        for rec in recommendations:
            self._repo.save_recommendation(rec)

        # wait_approval sets AWAITING_APPROVAL, once the task token exists.
        run.updated_at = datetime.now(timezone.utc)
        self._repo.save_run(run)

        return GenerateRecommendationResult(
            run=run,
            recommendations=recommendations,
        )

    def _ask_llm_for_recommendations(
        self,
        run_id: str,
        findings: list[Finding],
        verdict: Verdict | None,
    ) -> list[dict[str, Any]]:
        """Asks the LLM to generate recommendations. Returns a list of dicts."""
        findings_summary = "\n".join(
            f"- {h.event_id}: {h.event_name} ({h.mitre_technique}) from {h.source_ip}"
            for h in findings[:20]
        ) or "(none)"

        verdict_text = ""
        if verdict:
            verdict_text = (
                f"\nDefender verdict: {verdict.result.value} "
                f"(severity: {verdict.severity}) - {verdict.summary}"
            )

        system_prompt = (
            "You are a security analyst in an isolated cybersecurity lab. "
            "Given the CloudTrail findings and the defender verdict, generate 1-5 "
            "remediation recommendations. Each recommendation must carry: "
            '"type" (politica_iam, regla_deteccion, alarma), '
            '"description", "justification", "evidence_event_ids", '
            '"concrete_change" (JSON with the IAM/S3 action), '
            '"risk_level" (critico, alto, medio, bajo), '
            '"action" (one of: revocar_clave_filtrada, denegar_enumeracion_usuarios, '
            'denegar_listado_buckets, denegar_lectura_senuelo, alarma_clave_filtrada, alarma_escalada). '
            "Reply with valid JSON ONLY, under the key 'recommendations': a list. "
            # The operator reads these two on a Spanish dashboard; the rest are enums.
            "Write description and justification in Spanish."
        )
        user_message = (
            f"Run: {run_id}\n"
            f"Findings:\n{findings_summary}\n"
            f"{verdict_text}\n"
            "Generate 1-5 remediation recommendations ordered by risk."
        )

        try:
            response = self._llm.invoke(system_prompt, user_message, 2048)
            data = json.loads(response)
            recs = data.get("recommendations", [])
            if not isinstance(recs, list):
                return []
            return recs
        except Exception:
            logger.exception("LLM failed generating recommendations")
            return []

    def _build_recommendation(
        self,
        run_id: str,
        index: int,
        data: dict[str, Any],
        findings: list[Finding],
    ) -> Recommendation:
        type_str = str(data.get("type", ""))
        if type_str not in VALID_TYPES:
            raise ValueError(f"invalid type: {type_str}")

        level_str = str(data.get("risk_level", ""))
        if level_str not in VALID_LEVELS:
            raise ValueError(f"invalid risk_level: {level_str}")

        action_str = str(data.get("action", ""))
        if action_str not in VALID_ACTIONS:
            raise ValueError(f"invalid action: {action_str}")

        evidence_ids = data.get("evidence_event_ids", [])
        if not isinstance(evidence_ids, list):
            evidence_ids = []

        # Link findings by event_id.
        finding_ids = [
            h.finding_id for h in findings if h.event_id in evidence_ids
        ]

        type_str, description, change = _APPLIED[action_str]

        return Recommendation(
            rec_id=f"rec-{index}",
            run_id=run_id,
            type=RecommendationType(type_str),
            description=description,
            justification=str(data.get("justification", "")),
            evidence_event_ids=evidence_ids,
            concrete_change=_as_text(change),
            risk_level=RiskLevel(level_str),
            action=RemediationAction(action_str),
            finding_ids=finding_ids,
            status=RecommendationStatus.PENDING,
        )
