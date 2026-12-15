"""Tests for the approve_recommendation use case (G1, task 1.4)."""

from datetime import datetime, timezone

import pytest

from src.application.approve_recommendation import (
    ApproveRecommendation,
    ApproveRecommendationResult,
    RecommendationAlreadyDecidedError,
    RecommendationNotFoundError,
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
from tests.unit import fakes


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
    status: RecommendationStatus = RecommendationStatus.PENDING,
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
        action=RemediationAction.DENY_DECOY_READ,
        status=status,
    )


def test_approve_pending_recommendation():
    """Approves a pending recommendation and records the custody entry."""
    repo = _make_repo(_make_run())
    rec = _make_recommendation("rec-1", "r1", RecommendationStatus.PENDING)
    repo.save_recommendation(rec)

    use_case = ApproveRecommendation(repo)
    result = use_case.approve("r1", "rec-1", "operador-1")

    assert isinstance(result, ApproveRecommendationResult)
    assert result.rec_id == "rec-1"
    assert result.status == RecommendationStatus.APPROVED
    assert result.operator_id == "operador-1"
    assert result.all_decided is True  # there is only one recommendation

    # Verificar custodia
    custody = repo.list_custody("r1")
    assert len(custody) == 1
    assert custody[0].action == CustodyAction.APPROVED

    # Check the stored recommendation
    guardada = repo.get_recommendation("r1", "rec-1")
    assert guardada.status == RecommendationStatus.APPROVED
    assert guardada.operator_id == "operador-1"


def test_reject_pending_recommendation():
    """Rejects a pending recommendation with a reason."""
    repo = _make_repo(_make_run())
    rec = _make_recommendation("rec-1", "r1", RecommendationStatus.PENDING)
    repo.save_recommendation(rec)

    use_case = ApproveRecommendation(repo)
    result = use_case.reject("r1", "rec-1", "operador-1", reason="Demasiado riesgoso")

    assert result.status == RecommendationStatus.REJECTED
    assert result.all_decided is True

    guardada = repo.get_recommendation("r1", "rec-1")
    assert guardada.rejection_reason == "Demasiado riesgoso"

    custody = repo.list_custody("r1")
    assert custody[0].action == CustodyAction.REJECTED


def test_missing_run_raises():
    """A missing run raises RunNotFoundError."""
    repo = _make_repo()
    use_case = ApproveRecommendation(repo)
    with pytest.raises(Exception):
        use_case.approve("inexistente", "rec-1", "op")


def test_missing_recommendation_raises():
    """A missing recommendation raises RecommendationNotFoundError."""
    repo = _make_repo(_make_run())
    use_case = ApproveRecommendation(repo)
    with pytest.raises(RecommendationNotFoundError):
        use_case.approve("r1", "rec-inexistente", "op")


def test_already_decided_recommendation_cannot_change():
    """An already approved recommendation cannot be approved again."""
    repo = _make_repo(_make_run())
    rec = _make_recommendation("rec-1", "r1", RecommendationStatus.APPROVED)
    repo.save_recommendation(rec)

    use_case = ApproveRecommendation(repo)
    with pytest.raises(RecommendationAlreadyDecidedError):
        use_case.approve("r1", "rec-1", "op")

    with pytest.raises(RecommendationAlreadyDecidedError):
        use_case.reject("r1", "rec-1", "op")


def test_all_decided_when_the_last_one_is_decided():
    """Deciding the last pending recommendation sets all_decided=True."""
    repo = _make_repo(_make_run())
    rec1 = _make_recommendation("rec-1", "r1", RecommendationStatus.PENDING)
    rec2 = _make_recommendation("rec-2", "r1", RecommendationStatus.PENDING)
    repo.save_recommendation(rec1)
    repo.save_recommendation(rec2)

    use_case = ApproveRecommendation(repo)

    # Decide the first one: one is still pending
    result1 = use_case.approve("r1", "rec-1", "op")
    assert result1.all_decided is False

    # Decide the second one: now everything is decided
    result2 = use_case.approve("r1", "rec-2", "op")
    assert result2.all_decided is True

    # The run moved to APPLYING
    run = repo.get_run("r1")
    assert run.status == RunStatus.APPLYING


def test_multiple_custody_entries():
    """Every decision appends a custody entry."""
    repo = _make_repo(_make_run())
    rec = _make_recommendation("rec-1", "r1", RecommendationStatus.PENDING)
    repo.save_recommendation(rec)

    use_case = ApproveRecommendation(repo)
    use_case.approve("r1", "rec-1", "op-1")
    # It cannot be approved twice, but another recommendation can be rejected
    rec2 = _make_recommendation("rec-2", "r1", RecommendationStatus.PENDING)
    repo.save_recommendation(rec2)
    use_case.reject("r1", "rec-2", "op-2", reason="Not applicable")

    custody = repo.list_custody("r1")
    assert len(custody) == 2
    assert custody[0].action == CustodyAction.APPROVED
    assert custody[1].action == CustodyAction.REJECTED
