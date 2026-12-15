"""Tests for SimulatedLab (G2, task 2.3)."""

from unittest.mock import MagicMock

import pytest

from src.adapters.outbound.simulated_lab import SimulatedLab
from src.domain.entities.recommendation import (
    RemediationAction,
    RecommendationStatus,
    RiskLevel,
    Recommendation,
    RecommendationType,
)
from src.domain.entities.attack_technique import TechniqueID, TechniqueStatus
from src.domain.ports.attack_tools_port import TechniqueResult
from src.shared.config import Config


def _make_config() -> Config:
    return Config.from_env({"SIMULATED_LAB": "1"})


def _make_repo_with_recommendations(
    applied: list[RemediationAction],
) -> MagicMock:
    """Builds a mock FakeRunRepository with applied recommendations."""
    repo = MagicMock()
    recs = []
    for i, action in enumerate(applied):
        recs.append(
            Recommendation(
                rec_id=f"rec-{i + 1}",
                run_id="r1",
                type=RecommendationType.IAM_POLICY,
                description=f"Rec {i + 1}",
                justification="Test",
                evidence_event_ids=["evt-1"],
                concrete_change="{}",
                risk_level=RiskLevel.CRITICAL,
                action=action,
                status=RecommendationStatus.APPLIED,
            )
        )
    repo.list_recommendations.return_value = recs
    return repo


def _make_lab(
    config: Config | None = None, repo: MagicMock | None = None
) -> SimulatedLab:
    if config is None:
        config = _make_config()
    return SimulatedLab(config, run_repository=repo)


def test_target_arn():
    """target_arn returns the simulated ARN of each technique."""
    lab = _make_lab()
    assert lab.target_arn(TechniqueID.T1078_004) == "arn:aws:sts::*:get-caller-identity"
    assert lab.target_arn(TechniqueID.T1087_004) == "arn:aws:iam::*:user"
    assert lab.target_arn(TechniqueID.T1526) == "arn:aws:s3:::*"
    assert lab.target_arn(TechniqueID.T1530) == "arn:aws:s3:::decoy/*"
    assert lab.target_arn(TechniqueID.IAM_ESCALATION) == "arn:aws:iam::*:policy"


def test_validate_target_arn_always_valid():
    """In simulated mode every ARN is valid."""
    lab = _make_lab()
    assert lab.validate_target_arn("arn:aws:cualquier:::cosa") is True


def test_execute_without_remediations_is_success():
    """With no applied recommendations every technique is SUCCESS."""
    lab = _make_lab()
    for technique in TechniqueID:
        result = lab.execute(technique)
        assert result.status == TechniqueStatus.SUCCESS, (
            f"{technique} should be SUCCESS with no remediations"
        )


def test_revoking_the_key_blocks_everything():
    """REVOKE_LEAKED_KEY blocks every technique (COVERS)."""
    repo = _make_repo_with_recommendations([RemediationAction.REVOKE_LEAKED_KEY])
    lab = _make_lab(repo=repo)
    lab.set_run_id("r1")

    for technique in TechniqueID:
        result = lab.execute(technique)
        assert result.status == TechniqueStatus.BLOCKED, (
            f"{technique} should be BLOCKED with REVOKE_LEAKED_KEY"
        )


def test_deny_enumeration_blocks_t1087():
    """DENY_USER_ENUMERATION blocks T1087.004 only."""
    repo = _make_repo_with_recommendations(
        [RemediationAction.DENY_USER_ENUMERATION]
    )
    lab = _make_lab(repo=repo)
    lab.set_run_id("r1")

    result = lab.execute(TechniqueID.T1087_004)
    assert result.status == TechniqueStatus.BLOCKED

    # Other techniques are untouched
    for technique in [
        TechniqueID.T1078_004,
        TechniqueID.T1526,
        TechniqueID.T1530,
        TechniqueID.IAM_ESCALATION,
    ]:
        result = lab.execute(technique)
        assert result.status == TechniqueStatus.SUCCESS, (
            f"{technique} should be SUCCESS with no remediation covering it"
        )


def test_deny_listing_blocks_t1526():
    """DENY_BUCKET_LISTING blocks T1526 only."""
    repo = _make_repo_with_recommendations(
        [RemediationAction.DENY_BUCKET_LISTING]
    )
    lab = _make_lab(repo=repo)
    lab.set_run_id("r1")

    result = lab.execute(TechniqueID.T1526)
    assert result.status == TechniqueStatus.BLOCKED


def test_deny_read_blocks_t1530():
    """DENY_DECOY_READ blocks T1530 only."""
    repo = _make_repo_with_recommendations(
        [RemediationAction.DENY_DECOY_READ]
    )
    lab = _make_lab(repo=repo)
    lab.set_run_id("r1")

    result = lab.execute(TechniqueID.T1530)
    assert result.status == TechniqueStatus.BLOCKED


def test_key_alarm_detects_t1078():
    """ALARM_LEAKED_KEY detects T1078.004 (DETECTED, not BLOCKED)."""
    repo = _make_repo_with_recommendations(
        [RemediationAction.ALARM_LEAKED_KEY]
    )
    lab = _make_lab(repo=repo)
    lab.set_run_id("r1")

    result = lab.execute(TechniqueID.T1078_004)
    assert result.status == TechniqueStatus.DETECTED


def test_escalation_alarm_detects_iam_escalation():
    """ALARMA_ESCALADA detecta IAM_ESCALATION (T1098.001)."""
    repo = _make_repo_with_recommendations([RemediationAction.ALARM_ESCALATION])
    lab = _make_lab(repo=repo)
    lab.set_run_id("r1")

    result = lab.execute(TechniqueID.IAM_ESCALATION)
    assert result.status == TechniqueStatus.DETECTED


def test_multiple_actions():
    """Several applied actions combine according to COVERS."""
    repo = _make_repo_with_recommendations(
        [
            RemediationAction.DENY_USER_ENUMERATION,
            RemediationAction.DENY_BUCKET_LISTING,
        ]
    )
    lab = _make_lab(repo=repo)
    lab.set_run_id("r1")

    assert lab.execute(TechniqueID.T1087_004).status == TechniqueStatus.BLOCKED
    assert lab.execute(TechniqueID.T1526).status == TechniqueStatus.BLOCKED
    assert lab.execute(TechniqueID.T1078_004).status == TechniqueStatus.SUCCESS


def test_set_applied_actions_directly():
    """set_applied_actions sets the actions directly, for tests."""
    lab = _make_lab()
    lab.set_applied_actions({RemediationAction.REVOKE_LEAKED_KEY})

    for technique in TechniqueID:
        result = lab.execute(technique)
        assert result.status == TechniqueStatus.BLOCKED


def test_reset_clears_state():
    """reset clears the run_id and the applied actions."""
    repo = _make_repo_with_recommendations([RemediationAction.REVOKE_LEAKED_KEY])
    lab = _make_lab(repo=repo)
    lab.set_run_id("r1")

    assert lab.execute(TechniqueID.T1078_004).status == TechniqueStatus.BLOCKED

    lab.reset()
    assert lab.execute(TechniqueID.T1078_004).status == TechniqueStatus.SUCCESS


def test_without_a_repo_it_is_always_success():
    """With no RunRepository every technique is SUCCESS."""
    lab = SimulatedLab(_make_config(), run_repository=None)
    for technique in TechniqueID:
        result = lab.execute(technique)
        assert result.status == TechniqueStatus.SUCCESS


if __name__ == "__main__":
    import sys
    sys.exit(pytest.main([__file__, "-v"]))
