"""Tests for the apply_recommendations use case (G1, task 1.5)."""

from datetime import datetime, timezone

import pytest

from src.application.apply_recommendations import (
    ApplyRecommendations,
    ApplyRecommendationsResult,
)
from src.domain.entities.evidence import CustodyAction
from src.domain.entities.recommendation import (
    RemediationAction,
    RecommendationStatus,
    RiskLevel,
    Recommendation,
    RecommendationType,
)
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.ports.remediation_port import RemediationPort
from src.shared.exceptions import UnapprovedRecommendationError
from tests.unit import fakes


class FakeRemediationPort(RemediationPort):
    """Fake that records the applied actions."""

    def __init__(self) -> None:
        self.applied: list[tuple[RemediationAction, str]] = []
        self.reset_called = False

    def apply(self, action: RemediationAction, run_id: str) -> None:
        self.applied.append((action, run_id))

    def reset(self) -> None:
        self.reset_called = True


def _make_repo(run: Run | None = None) -> fakes.FakeRunRepository:
    repo = fakes.FakeRunRepository()
    if run is not None:
        repo.save_run(run)
    return repo


def _make_run(run_id: str = "r1", status: RunStatus = RunStatus.AWAITING_APPROVAL) -> Run:
    return Run(
        run_id=run_id,
        mode=RunMode.REPLAY,
        status=status,
        created_at=datetime.now(timezone.utc),
    )


def _make_recommendation(
    rec_id: str = "rec-1",
    run_id: str = "r1",
    status: RecommendationStatus = RecommendationStatus.APPROVED,
    action: RemediationAction = RemediationAction.DENY_DECOY_READ,
) -> Recommendation:
    return Recommendation(
        rec_id=rec_id,
        run_id=run_id,
        type=RecommendationType.IAM_POLICY,
        description="Deny reads on the decoy bucket",
        justification="The leaked key read an object",
        evidence_event_ids=["evt-1"],
        concrete_change='{"Effect": "Deny", "Action": "s3:GetObject"}',
        risk_level=RiskLevel.CRITICAL,
        action=action,
        status=status,
    )


def test_applies_only_approved_recommendations():
    """Only APPROVED recommendations are applied; PENDING ones are not."""
    repo = _make_repo(_make_run())
    approved_rec = _make_recommendation("rec-1", "r1", RecommendationStatus.APPROVED)
    pending_rec = _make_recommendation("rec-2", "r1", RecommendationStatus.PENDING)
    rejected_rec = _make_recommendation("rec-3", "r1", RecommendationStatus.REJECTED)
    repo.save_recommendation(approved_rec)
    repo.save_recommendation(pending_rec)
    repo.save_recommendation(rejected_rec)

    remediation = FakeRemediationPort()
    use_case = ApplyRecommendations(repo, remediation)

    result = use_case.execute("r1")

    assert isinstance(result, ApplyRecommendationsResult)
    assert result.applied == ["rec-1"]
    assert len(remediation.applied) == 1
    assert remediation.applied[0] == (RemediationAction.DENY_DECOY_READ, "r1")

    # Check the statuses
    guardada = repo.get_recommendation("r1", "rec-1")
    assert guardada.status == RecommendationStatus.APPLIED

    pending = repo.get_recommendation("r1", "rec-2")
    assert pending.status == RecommendationStatus.PENDING

    rejected = repo.get_recommendation("r1", "rec-3")
    assert rejected.status == RecommendationStatus.REJECTED

    # Check the APPLIED custody entry
    custody = repo.list_custody("r1")
    applied = [c for c in custody if c.action == CustodyAction.APPLIED]
    assert len(applied) == 1


def test_nothing_approved_raises():
    """With nothing approved it raises UnapprovedRecommendationError."""
    repo = _make_repo(_make_run())
    rec = _make_recommendation("rec-1", "r1", RecommendationStatus.PENDING)
    repo.save_recommendation(rec)

    remediation = FakeRemediationPort()
    use_case = ApplyRecommendations(repo, remediation)

    with pytest.raises(UnapprovedRecommendationError):
        use_case.execute("r1")

    # The remediation port must not have been called
    assert len(remediation.applied) == 0


def test_missing_run_raises():
    """A missing run raises RunNotFoundError."""
    repo = _make_repo()
    remediation = FakeRemediationPort()
    use_case = ApplyRecommendations(repo, remediation)
    with pytest.raises(Exception):
        use_case.execute("missing")


def test_run_moves_to_reattacking():
    """After applying, the run moves to REATTACKING."""
    repo = _make_repo(_make_run())
    rec = _make_recommendation("rec-1", "r1", RecommendationStatus.APPROVED)
    repo.save_recommendation(rec)

    remediation = FakeRemediationPort()
    use_case = ApplyRecommendations(repo, remediation)

    result = use_case.execute("r1")

    assert result.run.status == RunStatus.REATTACKING


def test_multiple_approved():
    """Several approved recommendations get applied."""
    repo = _make_repo(_make_run())
    rec1 = _make_recommendation("rec-1", "r1", RecommendationStatus.APPROVED, RemediationAction.REVOKE_LEAKED_KEY)
    rec2 = _make_recommendation("rec-2", "r1", RecommendationStatus.APPROVED, RemediationAction.ALARM_ESCALATION)
    repo.save_recommendation(rec1)
    repo.save_recommendation(rec2)

    remediation = FakeRemediationPort()
    use_case = ApplyRecommendations(repo, remediation)

    result = use_case.execute("r1")

    assert set(result.applied) == {"rec-1", "rec-2"}
    assert len(remediation.applied) == 2
    assert (RemediationAction.REVOKE_LEAKED_KEY, "r1") in remediation.applied
    assert (RemediationAction.ALARM_ESCALATION, "r1") in remediation.applied
