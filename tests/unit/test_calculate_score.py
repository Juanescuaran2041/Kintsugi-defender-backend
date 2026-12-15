"""Tests for the calculate_score use case (G1, task 1.6)."""

from datetime import datetime, timezone, timedelta

import pytest

from src.application.calculate_score import (
    CalculateScore,
    CalculateScoreResult,
    ScoreBreakdown,
)
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.entities.attack_technique import (
    Phase,
    AttackTechnique,
    TechniqueID,
    TechniqueStatus,
)
from tests.unit import fakes


def _make_repo(run: Run | None = None) -> fakes.FakeRunRepository:
    repo = fakes.FakeRunRepository()
    if run is not None:
        repo.save_run(run)
    return repo


def _make_run(
    run_id: str = "r1",
    status: RunStatus = RunStatus.APPLYING,
    detection_seconds: float | None = 60.0,
    resources_touched: list[str] | None = None,
) -> Run:
    return Run(
        run_id=run_id,
        mode=RunMode.REPLAY,
        status=status,
        created_at=datetime.now(timezone.utc),
        detection_seconds=detection_seconds,
        resources_touched=resources_touched or [],
    )


def _make_technique(
    technique_id: TechniqueID,
    status: TechniqueStatus,
    phase: Phase,
    resources: list[str] | None = None,
) -> AttackTechnique:
    return AttackTechnique(
        technique_id=technique_id,
        name=f"Technique {technique_id}",
        description="Description",
        status=status,
        phase=phase,
        resources=resources or [],
    )


def test_score_without_reattack():
    """With no reattack techniques there is only score_before."""
    repo = _make_repo(_make_run())
    # Initial techniques: 2 success, 1 blocked, 2 error
    initial_techniques = [
        _make_technique(TechniqueID.T1078_004, TechniqueStatus.SUCCESS, Phase.INITIAL),
        _make_technique(TechniqueID.T1087_004, TechniqueStatus.BLOCKED, Phase.INITIAL),
        _make_technique(TechniqueID.T1526, TechniqueStatus.DETECTED, Phase.INITIAL),
        _make_technique(TechniqueID.T1530, TechniqueStatus.ERROR, Phase.INITIAL),
        _make_technique(TechniqueID.IAM_ESCALATION, TechniqueStatus.SUCCESS, Phase.INITIAL),
    ]
    for t in initial_techniques:
        repo.save_technique("r1", t)

    use_case = CalculateScore(repo)
    result = use_case.execute("r1")

    assert result.score_before is not None
    assert result.score_after is None
    assert result.delta is None
    assert result.run.status == RunStatus.SCORING
    # Coverage: 2 blocked/detected out of 5 = 40%
    assert result.breakdown.coverage == 0.0  # No reattack techniques


def test_score_with_reattack():
    """With reattack techniques it computes both score_before and score_after."""
    repo = _make_repo(_make_run(resources_touched=["arn:aws:s3:::decoy-bucket/obj1"]))

    # Initial: all success (none blocked)
    initial_techniques = [
        _make_technique(TechniqueID.T1078_004, TechniqueStatus.SUCCESS, Phase.INITIAL,
                      resources=["arn:aws:s3:::decoy-bucket/obj1"]),
        _make_technique(TechniqueID.T1087_004, TechniqueStatus.SUCCESS, Phase.INITIAL),
        _make_technique(TechniqueID.T1526, TechniqueStatus.SUCCESS, Phase.INITIAL),
        _make_technique(TechniqueID.T1530, TechniqueStatus.SUCCESS, Phase.INITIAL),
        _make_technique(TechniqueID.IAM_ESCALATION, TechniqueStatus.SUCCESS, Phase.INITIAL),
    ]
    for t in initial_techniques:
        repo.save_technique("r1", t)

    # Reattack: 3 blocked/detected (CUBRE aplicado), 2 success
    reattack_techniques = [
        _make_technique(TechniqueID.T1078_004, TechniqueStatus.BLOCKED, Phase.REATTACK),
        _make_technique(TechniqueID.T1087_004, TechniqueStatus.SUCCESS, Phase.REATTACK),
        _make_technique(TechniqueID.T1526, TechniqueStatus.BLOCKED, Phase.REATTACK),
        _make_technique(TechniqueID.T1530, TechniqueStatus.DETECTED, Phase.REATTACK),
        _make_technique(TechniqueID.IAM_ESCALATION, TechniqueStatus.SUCCESS, Phase.REATTACK),
    ]
    for t in reattack_techniques:
        repo.save_technique("r1", t)

    use_case = CalculateScore(repo)
    result = use_case.execute("r1")

    assert result.score_before is not None
    assert result.score_after is not None
    assert result.delta is not None
    assert result.score_after > result.score_before  # improved thanks to the remediations
    # Coverage after: 3 out of 5 = 60%
    assert result.breakdown.coverage == 60.0


def test_missing_run_raises():
    """A missing run raises RunNotFoundError."""
    repo = _make_repo()
    use_case = CalculateScore(repo)
    with pytest.raises(Exception):
        use_case.execute("inexistente")


def test_detection_with_detection_seconds():
    """The detection score uses detection_seconds from the run."""
    run = _make_run(detection_seconds=30.0)  # 30s out of a 300s timeout = 0.9
    repo = _make_repo(run)
    use_case = CalculateScore(repo, detection_timeout_seconds=300)

    initial_techniques = [
        _make_technique(TechniqueID.T1078_004, TechniqueStatus.SUCCESS, Phase.INITIAL),
    ]
    for t in initial_techniques:
        repo.save_technique("r1", t)

    result = use_case.execute("r1")
    # detection = max(0, 1 - 30/300) * 100 = 90%
    assert result.breakdown.detection == 90.0


def test_detection_without_seconds():
    """Without detection_seconds the detection score is 0."""
    run = _make_run(detection_seconds=None)
    repo = _make_repo(run)
    use_case = CalculateScore(repo)

    initial_techniques = [
        _make_technique(TechniqueID.T1078_004, TechniqueStatus.SUCCESS, Phase.INITIAL),
    ]
    for t in initial_techniques:
        repo.save_technique("r1", t)

    result = use_case.execute("r1")
    assert result.breakdown.detection == 0.0


def test_reduction_without_resources():
    """With no resources touched the reduction is 0."""
    run = _make_run(resources_touched=[])
    repo = _make_repo(run)
    use_case = CalculateScore(repo)

    initial_techniques = [
        _make_technique(TechniqueID.T1078_004, TechniqueStatus.SUCCESS, Phase.INITIAL),
    ]
    for t in initial_techniques:
        repo.save_technique("r1", t)

    result = use_case.execute("r1")
    assert result.breakdown.reduction == 0.0
