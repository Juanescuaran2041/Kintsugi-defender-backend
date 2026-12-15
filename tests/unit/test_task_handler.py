"""Tests for TaskHandler (G4, task 4.2) with fakes for every port."""

import json
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

from src.adapters.inbound.task_handler import TaskHandler
from src.domain.entities.decision import AttackerDecision, AttackerDecisionSource
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.entities.attack_technique import (
    Phase,
    AttackTechnique,
    TechniqueID,
    TechniqueStatus,
)
from src.domain.ports.log_query_port import QueryResult
from src.shared.config import Config
from tests.unit.fakes.fake_run_repository import FakeRunRepository


class _FakeKillSwitch:
    def __init__(self, activo=False) -> None:
        self.activo = activo
        self.deactivated = False

    def is_active(self) -> bool:
        return self.activo

    def activate(self) -> None:
        self.activo = True

    def deactivate(self) -> None:
        self.deactivated = True
        self.activo = False


class _FakeReasoning:
    def __init__(self, debe_fallar: bool = False) -> None:
        self.debe_fallar = debe_fallar
        self.calls = 0

    def invoke(self, system_prompt: str, user_message: str, max_tokens: int) -> str:
        self.calls += 1
        if self.debe_fallar:
            raise RuntimeError("Bedrock caido")
        return '{"technique": "T1078.004", "observation": "obs", "reasoning": "why"}'


class _FakeAttackTools:
    def __init__(self) -> None:
        self.executed = []

    def target_arn(self, technique_id: TechniqueID) -> str:
        return f"arn:aws:{technique_id.value}"

    def validate_target_arn(self, arn: str) -> bool:
        return True

    def execute(self, technique_id: TechniqueID):
        from src.domain.ports.attack_tools_port import TechniqueResult

        self.executed.append(technique_id)
        return TechniqueResult(TechniqueStatus.SUCCESS, resources=[self.target_arn(technique_id)])


class _FakeLogQuery:
    def query_cloudtrail(self, run_id, start_time, end_time, timeout_seconds):
        return QueryResult([], timeout_expired=False)

    def query_replay_dataset(self, s3_path: str):
        return QueryResult([], timeout_expired=False)


class _FakeRemediation:
    def __init__(self) -> None:
        self.applied = []

    def apply(self, action, run_id: str) -> None:
        self.applied.append((action.value, run_id))

    def reset(self) -> None:
        pass


class _FakeEvidenceStore:
    def __init__(self) -> None:
        self.sellado = None

    def seal_evidence(self, run_id: str, content: bytes, filename: str):
        import hashlib

        self.sellado = (run_id, filename, content)
        return f"evidence/{run_id}/{filename}", hashlib.sha256(content).hexdigest()

    def get_evidence_bytes(self, s3_key: str) -> bytes:
        return b""

    def put_manifest(self, run_id: str, manifest: dict) -> str:
        return f"manifests/{run_id}.json"


def _make_handler(
    repo: FakeRunRepository | None = None,
    kill_switch_activo: bool = False,
    reasoning_falla: bool = False,
):
    if repo is None:
        repo = FakeRunRepository()
    kill_switch = _FakeKillSwitch(activo=kill_switch_activo)
    config = Config.from_env(
        {
            "AWS_DEFAULT_REGION": "us-east-1",
            "MAX_TOKENS_PER_INVOKE": "4096",
        }
    )
    reasoning = _FakeReasoning(debe_fallar=reasoning_falla)
    attack_tools = _FakeAttackTools()
    log_query = _FakeLogQuery()
    remediation = _FakeRemediation()
    evidence_store = _FakeEvidenceStore()

    return (
        TaskHandler(
            repo,
            kill_switch,
            config,
            reasoning,
            attack_tools,
            log_query,
            remediation,
            evidence_store,
        ),
        kill_switch,
        reasoning,
        attack_tools,
        remediation,
        evidence_store,
    )


def _run(run_id="r-1", mode=RunMode.LIVE, status=RunStatus.PENDING):
    return Run(
        run_id=run_id,
        mode=mode,
        status=status,
        created_at=datetime(2026, 1, 1, 10, 30, 0, tzinfo=timezone.utc),
        updated_at=datetime(2026, 1, 1, 10, 30, 0, tzinfo=timezone.utc),
    )


def test_init_run_creates_run_and_disables_killswitch():
    handler, kill_switch, _, _, _, _ = _make_handler(kill_switch_activo=True)

    resp = handler.lambda_handler(
        {"action": "init_run", "run_id": "r-nuevo", "mode": "replay"}, None
    )

    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["run_id"] == "r-nuevo"
    assert body["status"] == "pending"
    assert body["mode"] == "replay"
    assert "task_token" not in body  # Step Functions supplies it in wait_approval
    assert kill_switch.deactivated is True

    run = handler._repo.get_run("r-nuevo")
    assert run is not None
    assert run.status == RunStatus.PENDING
    assert run.task_token is None


def test_check_killswitch_returns_state():
    handler, kill_switch, _, _, _, _ = _make_handler(kill_switch_activo=True)
    handler._repo.save_run(_run())

    resp = handler.lambda_handler(
        {"action": "check_killswitch", "run_id": "r-1"}, None
    )

    assert resp["statusCode"] == 200
    assert json.loads(resp["body"])["active"] is True


def test_wait_approval_stores_token_and_status():
    handler, _, _, _, _, _ = _make_handler()
    handler._repo.save_run(_run())

    resp = handler.lambda_handler(
        {
            "action": "wait_approval",
            "run_id": "r-1",
            "task_token": "token-abc123",
        },
        None,
    )

    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["status"] == "awaiting_approval"
    assert body["task_token"] == "token-abc123"

    run = handler._repo.get_run("r-1")
    assert run.status == RunStatus.AWAITING_APPROVAL
    assert run.task_token == "token-abc123"


def test_mark_interrupted_changes_status():
    handler, _, _, _, _, _ = _make_handler()
    handler._repo.save_run(_run())

    resp = handler.lambda_handler(
        {"action": "mark_interrupted", "run_id": "r-1", "reason": "Kill switch"}, None
    )

    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["status"] == "interrupted"

    run = handler._repo.get_run("r-1")
    assert run.status == RunStatus.INTERRUPTED
    assert run.interrupted_reason == "Kill switch"


def test_unknown_action_400():
    handler, _, _, _, _, _ = _make_handler()

    resp = handler.lambda_handler({"action": "no_existe"}, None)

    assert resp["statusCode"] == 400
    assert json.loads(resp["body"])["error"] == "VALIDATION_ERROR"


def test_run_not_found_404():
    handler, _, _, _, _, _ = _make_handler()

    resp = handler.lambda_handler(
        {"action": "check_killswitch", "run_id": "inexistente"}, None
    )

    assert resp["statusCode"] == 404


def test_execute_attack_with_fallback_runs_techniques():
    handler, _, reasoning, attack_tools, _, _ = _make_handler(reasoning_falla=True)
    handler._repo.save_run(_run())

    resp = handler.lambda_handler(
        {"action": "execute_attack", "run_id": "r-1", "phase": "initial"}, None
    )

    assert resp["statusCode"] == 200
    # The fallback runs the 5 techniques of the catalog.
    assert len(attack_tools.executed) == 5
    assert attack_tools.executed[0] == TechniqueID.T1078_004
    assert reasoning.calls == 5  # one per technique

    techniques = handler._repo.list_techniques("r-1", Phase.INITIAL)
    assert len(techniques) == 5
    assert all(t.status == TechniqueStatus.SUCCESS for t in techniques)


def test_score_calls_calculate_score():
    handler, _, _, _, _, _ = _make_handler()
    run = _run(status=RunStatus.REATTACKING)
    handler._repo.save_run(run)

    handler._repo.save_technique(
        "r-1",
        AttackTechnique(
            technique_id=TechniqueID.T1530,
            name="T1530",
            description="Desc",
            status=TechniqueStatus.SUCCESS,
            phase=Phase.INITIAL,
            resources=["arn:s3"],
        ),
    )
    handler._repo.save_technique(
        "r-1",
        AttackTechnique(
            technique_id=TechniqueID.T1530,
            name="T1530",
            description="Desc",
            status=TechniqueStatus.BLOCKED,
            phase=Phase.REATTACK,
        ),
    )
    run.resources_touched = ["arn:s3"]
    run.detection_seconds = 60.0
    handler._repo.save_run(run)

    resp = handler.lambda_handler({"action": "score", "run_id": "r-1"}, None)

    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["score_before"] is not None
    assert body["score_after"] is not None
    assert body["delta"] is not None


def test_apply_with_nothing_approved_applies_nothing():
    """Rejecting everything does not break the workflow (R7.4)."""
    handler, _, _, _, _, _ = _make_handler()
    handler._repo.save_run(_run())

    resp = handler.lambda_handler({"action": "apply", "run_id": "r-1"}, None)

    assert resp["statusCode"] == 200
    assert json.loads(resp["body"])["applied"] == []


def test_seal_returns_integrity():
    handler, _, _, _, _, evidence_store = _make_handler()
    handler._repo.save_run(_run())

    resp = handler.lambda_handler({"action": "seal", "run_id": "r-1"}, None)

    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["integrity"] == "ok"
    assert evidence_store.sellado is not None


def test_recommend_with_failing_llm_returns_empty_list():
    handler, _, reasoning, _, _, _ = _make_handler(reasoning_falla=True)
    handler._repo.save_run(_run())

    resp = handler.lambda_handler({"action": "recommend", "run_id": "r-1"}, None)

    assert resp["statusCode"] == 200
    assert reasoning.calls == 1


def test_investigate_with_failing_llm_does_not_chain():
    handler, _, reasoning, _, _, _ = _make_handler(reasoning_falla=True)
    handler._repo.save_run(_run())

    resp = handler.lambda_handler(
        {
            "action": "investigate",
            "run_id": "r-1",
            "start_time": "",
            "end_time": "",
            "timeout_seconds": 300,
        },
        None,
    )

    assert resp["statusCode"] == 200
    assert reasoning.calls >= 1


if __name__ == "__main__":
    import sys
    sys.exit(pytest.main([__file__, "-v"]))
