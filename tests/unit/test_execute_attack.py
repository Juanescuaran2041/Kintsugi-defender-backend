"""Tests for the execute_attack use case (G1, task 1.1)."""

import json
from datetime import datetime, timezone

import pytest

from src.application.execute_attack import ExecuteAttack, ExecuteAttackResult
from src.domain.entities.decision import AttackerDecision, AttackerDecisionSource
from src.domain.entities.recommendation import (
    RemediationAction,
    RecommendationStatus,
    RiskLevel,
    Recommendation,
    RecommendationType,
)
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.entities.attack_technique import (
    CATALOG,
    Phase,
    AttackTechnique,
    TechniqueID,
    TechniqueStatus,
)
from src.domain.ports.attack_tools_port import TechniqueResult
from src.shared.config import Config
from src.shared.exceptions import KillSwitchActiveError, StepLimitExceededError
from tests.unit import fakes


def _make_config() -> Config:
    return Config.from_env({
        "ATTACKER_MAX_STEPS": "10",
        "MAX_TOKENS_PER_INVOKE": "4096",
        "ALLOWLIST_ARNS": '["arn:aws:lab:::T1078.004", "arn:aws:lab:::T1087.004", "arn:aws:lab:::T1526", "arn:aws:lab:::T1530", "arn:aws:lab:::T1098.001"]',
    })


def _make_repo(run: Run | None = None) -> fakes.FakeRunRepository:
    repo = fakes.FakeRunRepository()
    if run is not None:
        repo.save_run(run)
    return repo


def _make_run(run_id: str = "r1", status: RunStatus = RunStatus.PENDING) -> Run:
    return Run(
        run_id=run_id,
        mode=RunMode.REPLAY,
        status=status,
        created_at=datetime.now(timezone.utc),
    )


def json_valido(technique_id: str) -> str:
    return json.dumps({
        "observation": f"Trying {technique_id}",
        "reasoning": f"Technique {technique_id} is viable",
        "technique": technique_id,
    })


def test_runs_techniques_in_catalog_order_with_llm():
    """The LLM proposes valid techniques and they run in catalog order."""
    repo = _make_repo(_make_run())
    llm = fakes.FakeReasoningEngine(default=json_valido("T1078.004"))
    tools = fakes.FakeAttackToolsPort()
    kill = fakes.FakeKillSwitchPort(active=False)
    config = _make_config()

    use_case = ExecuteAttack(repo, llm, tools, kill, config)
    result = use_case.execute("r1", Phase.INITIAL)

    assert isinstance(result, ExecuteAttackResult)
    assert result.run.status == RunStatus.ATTACKING
    assert len(result.executed_techniques) >= 1
    assert result.executed_techniques[0].technique_id == TechniqueID.T1078_004
    assert result.executed_techniques[0].status == TechniqueStatus.SUCCESS
    assert len(result.decisions) >= 1
    assert result.decisions[0].accepted is True


def test_broken_llm_json_uses_fallback():
    """Invalid JSON from the LLM falls back to the catalog order."""
    repo = _make_repo(_make_run())
    llm = fakes.FakeReasoningEngine(default="{this is not json}")
    tools = fakes.FakeAttackToolsPort()
    kill = fakes.FakeKillSwitchPort(active=False)
    config = _make_config()

    use_case = ExecuteAttack(repo, llm, tools, kill, config)
    result = use_case.execute("r1", Phase.INITIAL)

    assert any(t.technique_id == TechniqueID.T1078_004 for t in result.executed_techniques)
    fallbacks = [d for d in result.decisions if d.source == AttackerDecisionSource.FALLBACK]
    assert len(fallbacks) >= 1


def test_llm_exception_uses_fallback():
    """An exception from the LLM falls back to the catalog order."""
    repo = _make_repo(_make_run())
    llm = fakes.FakeReasoningEngine(error=RuntimeError("Bedrock down"))
    tools = fakes.FakeAttackToolsPort()
    kill = fakes.FakeKillSwitchPort(active=False)
    config = _make_config()

    use_case = ExecuteAttack(repo, llm, tools, kill, config)
    result = use_case.execute("r1", Phase.INITIAL)

    assert any(t.technique_id == TechniqueID.T1078_004 for t in result.executed_techniques)


def test_technique_outside_the_catalog_is_rejected():
    """The LLM proposes a technique that does not exist: it is rejected."""
    repo = _make_repo(_make_run())
    llm = fakes.FakeReasoningEngine(default=json_valido("T999.999"))
    tools = fakes.FakeAttackToolsPort()
    kill = fakes.FakeKillSwitchPort(active=False)
    config = _make_config()

    use_case = ExecuteAttack(repo, llm, tools, kill, config)
    result = use_case.execute("r1", Phase.INITIAL)

    rejected = [d for d in result.decisions if d.accepted is False]
    assert len(rejected) >= 1
    assert rejected[0].rejection_reason == "technique_not_in_catalog"


def test_repeated_technique_in_phase_is_rejected():
    """The LLM proposes a technique already run in this phase: it is rejected."""
    repo = _make_repo(_make_run())
    previous_technique = AttackTechnique(
        technique_id=TechniqueID.T1078_004,
        name="Leaked IAM key",
        description="Use the leaked access key",
        status=TechniqueStatus.SUCCESS,
        phase=Phase.INITIAL,
    )
    repo.save_technique("r1", previous_technique)

    llm = fakes.FakeReasoningEngine(default=json_valido("T1078.004"))
    tools = fakes.FakeAttackToolsPort()
    kill = fakes.FakeKillSwitchPort(active=False)
    config = _make_config()

    use_case = ExecuteAttack(repo, llm, tools, kill, config)
    result = use_case.execute("r1", Phase.INITIAL)

    rejected = [d for d in result.decisions if d.accepted is False]
    assert any(d.rejection_reason == "already_run_in_phase" for d in rejected)


def test_t1078004_must_go_first():
    """On step 1, anything but T1078.004 from the LLM is rejected."""
    repo = _make_repo(_make_run())
    llm = fakes.FakeReasoningEngine(default=json_valido("T1526"))
    tools = fakes.FakeAttackToolsPort()
    kill = fakes.FakeKillSwitchPort(active=False)
    config = _make_config()

    use_case = ExecuteAttack(repo, llm, tools, kill, config)
    result = use_case.execute("r1", Phase.INITIAL)

    rejected = [d for d in result.decisions if d.accepted is False]
    assert any(d.rejection_reason == "t1078004_must_go_first" for d in rejected)


def test_active_kill_switch_raises():
    """With the kill switch on, nothing runs."""
    repo = _make_repo(_make_run())
    llm = fakes.FakeReasoningEngine(default=json_valido("T1078.004"))
    tools = fakes.FakeAttackToolsPort()
    kill = fakes.FakeKillSwitchPort(active=True)
    config = _make_config()

    use_case = ExecuteAttack(repo, llm, tools, kill, config)
    with pytest.raises(KillSwitchActiveError):
        use_case.execute("r1", Phase.INITIAL)


def test_step_limit_exceeded():
    """Going past attacker_max_steps raises StepLimitExceededError."""
    repo = _make_repo(_make_run())
    llm = fakes.FakeReasoningEngine(default=json_valido("T1078.004"))
    tools = fakes.FakeAttackToolsPort()
    kill = fakes.FakeKillSwitchPort(active=False)
    config = Config.from_env({"ATTACKER_MAX_STEPS": "1", "MAX_TOKENS_PER_INVOKE": "4096"})

    use_case = ExecuteAttack(repo, llm, tools, kill, config)
    with pytest.raises(StepLimitExceededError):
        use_case.execute("r1", Phase.INITIAL)


def test_allowlist_violation_is_rejected():
    """A target ARN outside the allowlist is rejected."""
    repo = _make_repo(_make_run())
    llm = fakes.FakeReasoningEngine(default=json_valido("T1078.004"))
    tools = fakes.FakeAttackToolsPort(denied_arns={"arn:aws:lab:::T1078.004"})
    kill = fakes.FakeKillSwitchPort(active=False)
    config = _make_config()

    use_case = ExecuteAttack(repo, llm, tools, kill, config)
    result = use_case.execute("r1", Phase.INITIAL)

    rejected = [d for d in result.decisions if d.accepted is False]
    assert any(d.rejection_reason == "not_in_allowlist" for d in rejected)


def test_covers_on_reattack_only_overlays_detected():
    """An applied alarm turns a success into "detected"."""
    repo = _make_repo(_make_run())

    repo.save_recommendation(Recommendation(
        rec_id="rec-1",
        run_id="r1",
        type=RecommendationType.IAM_POLICY,
        description="Revoke the key",
        justification="Leaked key",
        evidence_event_ids=["evt-1"],
        concrete_change="{}",
        risk_level=RiskLevel.CRITICAL,
        action=RemediationAction.ALARM_LEAKED_KEY,
        status=RecommendationStatus.APPLIED,
    ))

    llm = fakes.FakeReasoningEngine(default=json_valido("T1078.004"))
    tools = fakes.FakeAttackToolsPort(
        results={TechniqueID.T1078_004: TechniqueResult(TechniqueStatus.SUCCESS)}
    )
    kill = fakes.FakeKillSwitchPort(active=False)
    config = _make_config()

    use_case = ExecuteAttack(repo, llm, tools, kill, config)
    result = use_case.execute("r1", Phase.REATTACK)

    technique = next(
        (t for t in result.executed_techniques if t.technique_id == TechniqueID.T1078_004),
        None,
    )
    assert technique is not None
    assert technique.status == TechniqueStatus.DETECTED


def test_covers_on_reattack_invents_no_blocks():
    """If AWS let the technique through, a remediation does not mark it blocked."""
    repo = _make_repo(_make_run())

    repo.save_recommendation(Recommendation(
        rec_id="rec-1",
        run_id="r1",
        type=RecommendationType.IAM_POLICY,
        description="Revoke the key",
        justification="Leaked key",
        evidence_event_ids=["evt-1"],
        concrete_change="{}",
        risk_level=RiskLevel.CRITICAL,
        action=RemediationAction.REVOKE_LEAKED_KEY,
        status=RecommendationStatus.APPLIED,
    ))

    llm = fakes.FakeReasoningEngine(default=json_valido("T1078.004"))
    tools = fakes.FakeAttackToolsPort(
        results={TechniqueID.T1078_004: TechniqueResult(TechniqueStatus.SUCCESS)}
    )
    kill = fakes.FakeKillSwitchPort(active=False)
    config = _make_config()

    use_case = ExecuteAttack(repo, llm, tools, kill, config)
    result = use_case.execute("r1", Phase.REATTACK)

    technique = next(
        (t for t in result.executed_techniques if t.technique_id == TechniqueID.T1078_004),
        None,
    )
    assert technique is not None
    assert technique.status == TechniqueStatus.SUCCESS


def test_all_five_are_attempted_even_if_the_llm_repeats():
    repo = _make_repo(_make_run())
    llm = fakes.FakeReasoningEngine(default=json_valido("T1078.004"))
    use_case = ExecuteAttack(repo, llm, fakes.FakeAttackToolsPort(), fakes.FakeKillSwitchPort(active=False), _make_config())

    result = use_case.execute("r1", Phase.INITIAL)

    assert {t.technique_id for t in result.executed_techniques} == set(TechniqueID)
    assert all(d.result for d in result.decisions if d.accepted)
    steps = [d.step for d in result.decisions]
    assert steps == sorted(set(steps)) and steps[-1] <= 10
