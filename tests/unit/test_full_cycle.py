"""In-memory full-cycle test (G4, task 4.3).

Wires api_handler + task_handler together with fakes, walking the Purple Team
flow from POST /runs to the score without touching real AWS.
"""

import json
from datetime import datetime, timezone

import pytest

from src.adapters.inbound.api_handler import ApiHandler
from src.adapters.inbound.task_handler import TaskHandler
from src.domain.entities.decision import AttackerDecisionSource
from src.domain.entities.recommendation import (
    RemediationAction,
    RecommendationStatus,
    RiskLevel,
    Recommendation,
    RecommendationType,
)
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.entities.attack_technique import Phase, TechniqueID
from src.shared.config import Config
from tests.unit.fakes.fake_chat_engine import FakeChatEngine
from tests.unit.fakes.fake_run_repository import FakeRunRepository


class _FakeKillSwitch:
    def __init__(self) -> None:
        self.active = False
        self.deactivated = False

    def is_active(self) -> bool:
        return self.active

    def activate(self) -> None:
        self.active = True

    def deactivate(self) -> None:
        self.deactivated = True
        self.active = False


class _FakeReasoning:
    """Returns a valid recommendation for generate_recommendation; fails for everything else."""

    def __init__(self) -> None:
        self.calls = 0

    def invoke(self, system_prompt: str, user_message: str, max_tokens: int) -> str:
        self.calls += 1
        if "security analyst" in system_prompt:
            return json.dumps(
                {
                    "recommendations": [
                        {
                            "type": "politica_iam",
                            "description": "Revoke the leaked access key",
                            "justification": "T1530 read the decoy object",
                            "evidence_event_ids": ["evt-1"],
                            "concrete_change": "{}",
                            "risk_level": "alto",
                            "action": "revocar_clave_filtrada",
                        }
                    ]
                }
            )
        # execute_attack and investigate_incident: LLM down -> fallback.
        raise RuntimeError("Bedrock down")


class _FakeAttackTools:
    def target_arn(self, technique_id: TechniqueID) -> str:
        return f"arn:aws:{technique_id.value}"

    def validate_target_arn(self, arn: str) -> bool:
        return True

    def execute(self, technique_id: TechniqueID):
        from src.domain.ports.attack_tools_port import TechniqueResult
        from src.domain.entities.attack_technique import TechniqueStatus

        return TechniqueResult(
            TechniqueStatus.SUCCESS,
            resources=[self.target_arn(technique_id)],
        )


class _FakeLogQuery:
    def query_cloudtrail(self, run_id, start_time, end_time, timeout_seconds):
        from src.domain.ports.log_query_port import QueryResult

        return QueryResult([], timeout_expired=False)

    def query_replay_dataset(self, s3_path: str):
        from src.domain.ports.log_query_port import QueryResult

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
        self.sealed = None

    def seal_evidence(self, run_id: str, content: bytes, filename: str):
        import hashlib

        self.sealed = (run_id, filename, content)
        return f"evidence/{run_id}/{filename}", hashlib.sha256(content).hexdigest()

    def get_evidence_bytes(self, s3_key: str) -> bytes:
        return b""

    def put_manifest(self, run_id: str, manifest: dict) -> str:
        return f"manifests/{run_id}.json"


def _start_execution_calls():
    calls = []

    def start_execution(input_data: dict) -> str:
        calls.append(input_data)
        return "arn:aws:states:us-east-1:123456789:execution:KintsugiWorkflow:test"

    return start_execution, calls


def _validate_token(valid_token="operator-token"):
    def validate(token):
        return token == valid_token

    return validate


def _event(method, path, body=None, token="operator-token", path_params=None):
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    return {
        "httpMethod": method,
        "path": path,
        "headers": headers,
        "body": None if body is None else json.dumps(body),
        "pathParameters": path_params or {},
    }


def test_full_cycle_from_post_runs_to_score():
    repo = FakeRunRepository()
    kill_switch = _FakeKillSwitch()
    reasoning = _FakeReasoning()
    attack_tools = _FakeAttackTools()
    log_query = _FakeLogQuery()
    remediation = _FakeRemediation()
    evidence_store = _FakeEvidenceStore()
    start_execution, start_calls = _start_execution_calls()
    validate_token = _validate_token()

    config = Config.from_env(
        {
            "AWS_DEFAULT_REGION": "us-east-1",
            "MAX_TOKENS_PER_INVOKE": "4096",
        }
    )

    chat = FakeChatEngine(response="The score went up and no recommendation is pending.")
    api = ApiHandler(
        repo, kill_switch, evidence_store, start_execution, validate_token,
        reasoning, log_query, remediation, chat_engine=chat,
    )
    task = TaskHandler(
        repo, kill_switch, config, reasoning, attack_tools, log_query, remediation, evidence_store
    )

    # 1. POST /runs -> creates the run and starts Step Functions (202)
    resp = api.lambda_handler(_event("POST", "/runs", {"mode": "live"}), None)
    assert resp["statusCode"] == 202
    body = json.loads(resp["body"])
    run_id = body["run_id"]
    assert body["status"] == "pending"
    assert len(start_calls) == 1

    # 2. task init_run -> resets the kill switch, generates the token
    resp = task.lambda_handler(
        {"action": "init_run", "run_id": run_id, "mode": "live"}, None
    )
    assert resp["statusCode"] == 200
    assert kill_switch.deactivated is True

    # 3. task execute_attack (initial) -> the fallback runs the techniques
    resp = task.lambda_handler(
        {"action": "execute_attack", "run_id": run_id, "phase": "initial"}, None
    )
    assert resp["statusCode"] == 200
    initial_techniques = repo.list_techniques(run_id, Phase.INITIAL)
    assert len(initial_techniques) == 5

    # 4. task investigate -> fallback (LLM down), no chaining
    resp = task.lambda_handler(
        {
            "action": "investigate",
            "run_id": run_id,
            "start_time": "",
            "end_time": "",
            "timeout_seconds": 300,
        },
        None,
    )
    assert resp["statusCode"] == 200

    # 5. task recommend -> the LLM returns 1 valid recommendation
    resp = task.lambda_handler({"action": "recommend", "run_id": run_id}, None)
    assert resp["statusCode"] == 200
    recoms = repo.list_recommendations(run_id)
    assert len(recoms) == 1
    rec_id = recoms[0].rec_id

    # 6. api_handler POST /approve -> approves the recommendation
    resp = api.lambda_handler(
        _event(
            "POST",
            f"/runs/{run_id}/recommendations/{rec_id}/approve",
            {"operator_id": "ops@empresa.com"},
            path_params={"runId": run_id, "recId": rec_id},
        ),
        None,
    )
    assert resp["statusCode"] == 200

    # 7. task apply -> applies the approved recommendation
    resp = task.lambda_handler({"action": "apply", "run_id": run_id}, None)
    assert resp["statusCode"] == 200
    assert len(remediation.applied) == 1
    assert remediation.applied[0][0] == "revocar_clave_filtrada"

    # 8. task reattack -> runs the techniques in the reattack phase
    resp = task.lambda_handler(
        {"action": "reattack", "run_id": run_id, "phase": "reattack"}, None
    )
    assert resp["statusCode"] == 200
    reattack_techniques = repo.list_techniques(run_id, Phase.REATTACK)
    assert len(reattack_techniques) == 5

    # 9. task score -> computes the score before/after
    resp = task.lambda_handler({"action": "score", "run_id": run_id}, None)
    assert resp["statusCode"] == 200
    score_body = json.loads(resp["body"])
    assert score_body["score_before"] is not None
    assert score_body["score_after"] is not None
    assert score_body["delta"] is not None

    # 10. task seal -> seals the evidence
    resp = task.lambda_handler({"action": "seal", "run_id": run_id}, None)
    assert resp["statusCode"] == 200
    assert evidence_store.sealed is not None

    # 11. api_handler GET /status -> final state with techniques and decisions
    resp = api.lambda_handler(_event("GET", f"/runs/{run_id}/status"), None)
    assert resp["statusCode"] == 200
    status_body = json.loads(resp["body"])
    assert status_body["run_id"] == run_id
    assert status_body["status"] == "completed"
    assert len(status_body["tecnicas"]) == 5

    # 12. api_handler GET /score -> the score
    resp = api.lambda_handler(_event("GET", f"/runs/{run_id}/score"), None)
    assert resp["statusCode"] == 200
    score_body2 = json.loads(resp["body"])
    assert score_body2["score_before"] is not None
    assert score_body2["score_after"] is not None

    # 13. api_handler POST /chat -> the assistant answers from the sealed run
    resp = api.lambda_handler(_event("POST", f"/runs/{run_id}/chat", {
        "message": "What changed in this run?",
        "history": [
            {"role": "user", "content": "Did it finish?"},
            {"role": "assistant", "content": "Yes, completed."},
        ],
    }), None)
    assert resp["statusCode"] == 200
    assert json.loads(resp["body"])["answer"] == chat.response
    chat_context, chat_question, chat_history = chat.calls[0]
    assert chat_question == "What changed in this run?"
    assert chat_history == (("Did it finish?", "Yes, completed."),)
    # The context is built from the run, never from what the client sent.
    context = json.loads(chat_context)
    assert context["status"] == "completed"
    assert context["findings"]["total"] == len(repo.list_findings(run_id))
    assert context["score_before"] is not None and context["score_after"] is not None

    # Check that the reasoning engine was used for recommend (1 call).
    assert reasoning.calls >= 1


if __name__ == "__main__":
    import sys
    sys.exit(pytest.main([__file__, "-v"]))
