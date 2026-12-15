"""Use case: approve_recommendation (G1, task 1.4).

Approves or rejects a remediation recommendation, records the custody entry and
reports when every recommendation of a run has been decided (D8).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal

from src.domain.entities.evidence import CustodyAction, CustodyEntry
from src.domain.entities.recommendation import (
    RecommendationStatus,
    Recommendation,
)
from src.domain.entities.run import Run, RunStatus
from src.domain.ports.run_repository import RunRepository
from src.shared.exceptions import (
    RecommendationAlreadyDecidedError,
    RecommendationNotFoundError,
    RunNotFoundError,
)

Decision = Literal["approve", "reject"]


@dataclass
class ApproveRecommendationResult:
    rec_id: str
    status: RecommendationStatus
    operator_id: str
    decision_timestamp: str
    all_decided: bool


class ApproveRecommendation:
    """Use case: approves or rejects a recommendation."""

    def __init__(self, run_repository: RunRepository) -> None:
        self._repo = run_repository

    def execute(
        self,
        run_id: str,
        rec_id: str,
        decision: Decision,
        operator_id: str,
        rejection_reason: str | None = None,
    ) -> ApproveRecommendationResult:
        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        recommendation = self._repo.get_recommendation(run_id, rec_id)
        if recommendation is None:
            raise RecommendationNotFoundError(rec_id)

        if recommendation.status != RecommendationStatus.PENDING:
            raise RecommendationAlreadyDecidedError(rec_id)

        now = datetime.now(timezone.utc)
        timestamp_iso = now.isoformat()

        if decision == "approve":
            recommendation.status = RecommendationStatus.APPROVED
            recommendation.operator_id = operator_id
            recommendation.decision_timestamp = timestamp_iso
            custody_action = CustodyAction.APPROVED
            detail = {"operator_id": operator_id, "rec_id": rec_id}
        else:
            recommendation.status = RecommendationStatus.REJECTED
            recommendation.operator_id = operator_id
            recommendation.decision_timestamp = timestamp_iso
            recommendation.rejection_reason = rejection_reason
            custody_action = CustodyAction.REJECTED
            detail = {
                "operator_id": operator_id,
                "rec_id": rec_id,
                "reason": rejection_reason,
            }

        # Save the updated recommendation.
        self._repo.save_recommendation(recommendation)

        # Record the custody entry.
        self._repo.append_custody_entry(
            run_id,
            operator_id,
            custody_action,
            detail,
        )

        # Check whether every recommendation has been decided.
        all_recs = self._repo.list_recommendations(run_id)
        all_decided = all(
            r.status != RecommendationStatus.PENDING for r in all_recs
        )

        if all_decided:
            # Mark the run ready to move on to the next step (D8).
            run.status = RunStatus.APPLYING
            run.updated_at = now
            self._repo.save_run(run)

        return ApproveRecommendationResult(
            rec_id=rec_id,
            status=recommendation.status,
            operator_id=operator_id,
            decision_timestamp=timestamp_iso,
            all_decided=all_decided,
        )

    def approve(
        self,
        run_id: str,
        rec_id: str,
        operator_id: str,
    ) -> ApproveRecommendationResult:
        return self.execute(run_id, rec_id, "approve", operator_id)

    def reject(
        self,
        run_id: str,
        rec_id: str,
        operator_id: str,
        reason: str | None = None,
    ) -> ApproveRecommendationResult:
        return self.execute(run_id, rec_id, "reject", operator_id, reason)
