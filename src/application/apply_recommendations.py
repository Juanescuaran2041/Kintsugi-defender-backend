"""Use case: apply_recommendations (G1, task 1.5).

Applies only the `approved` recommendations, marks them `applied` and records
`APPLIED` in the custody chain. With nothing approved it raises
`UnapprovedRecommendationError` (R7.1).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from src.domain.entities.evidence import CustodyAction
from src.domain.entities.recommendation import (
    RemediationAction,
    RecommendationStatus,
)
from src.domain.entities.run import Run, RunStatus
from src.domain.ports.remediation_port import RemediationPort
from src.domain.ports.run_repository import RunRepository
from src.shared.exceptions import RunNotFoundError, UnapprovedRecommendationError


@dataclass
class ApplyRecommendationsResult:
    run: Run
    applied: list[str]  # applied rec_ids


class ApplyRecommendations:
    """Use case: applies the approved recommendations."""

    def __init__(
        self,
        run_repository: RunRepository,
        remediation_port: RemediationPort,
    ) -> None:
        self._repo = run_repository
        self._remediation = remediation_port

    def execute(self, run_id: str) -> ApplyRecommendationsResult:
        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        recommendations = self._repo.list_recommendations(run_id)
        approved = [
            r for r in recommendations
            if r.status == RecommendationStatus.APPROVED
        ]

        if not approved:
            raise UnapprovedRecommendationError(
                f"No approved recommendations to apply on run {run_id}"
            )

        applied_ids: list[str] = []
        now = datetime.now(timezone.utc)

        for rec in approved:
            # Apply the remediation action to the account.
            self._remediation.apply(rec.action, run_id)

            # Mark it as applied.
            rec.status = RecommendationStatus.APPLIED
            rec.decision_timestamp = now.isoformat()
            self._repo.save_recommendation(rec)

            # Record the APPLIED custody entry.
            self._repo.append_custody_entry(
                run_id,
                "system",
                CustodyAction.APPLIED,
                {"rec_id": rec.rec_id, "action": rec.action.value},
            )
            applied_ids.append(rec.rec_id)

        # Update the run.
        run.status = RunStatus.REATTACKING
        run.updated_at = now
        self._repo.save_run(run)

        return ApplyRecommendationsResult(
            run=run,
            applied=applied_ids,
        )
