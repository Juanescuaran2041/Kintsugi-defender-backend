"""Tests for DynamoRunRepository (G2, task 2.1) with a boto3 mock."""

from datetime import datetime, timezone
from decimal import Decimal
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from src.adapters.outbound.dynamo_run_repository import DynamoRunRepository
from src.domain.entities.decision import AttackerDecision, AttackerDecisionSource
from src.domain.entities.evidence import CustodyAction, Evidence
from src.domain.entities.finding import Finding
from src.domain.entities.recommendation import (
    RemediationAction,
    RecommendationStatus,
    RiskLevel,
    Recommendation,
    RecommendationType,
)
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.entities.attack_technique import (
    Phase,
    AttackTechnique,
    TechniqueID,
    TechniqueStatus,
)
from src.shared.config import Config


def _make_config() -> Config:
    return Config.from_env({"RUNS_TABLE": "KintsugiRunsTest"})


def _make_repo(mock_client: MagicMock) -> DynamoRunRepository:
    return DynamoRunRepository(_make_config(), client=mock_client)


def _response_items(items: list[dict[str, Any]]) -> dict[str, Any]:
    return {"Items": items}


def test_save_run_and_get_run():
    """Saves and reads a run back correctly."""
    mock_client = MagicMock()
    repo = _make_repo(mock_client)

    run = Run(
        run_id="r1",
        mode=RunMode.REPLAY,
        status=RunStatus.PENDING,
        created_at=datetime.now(timezone.utc),
    )
    repo.save_run(run)

    # Check that put_item was called with the right structure
    call_args = mock_client.put_item.call_args
    assert call_args is not None
    assert call_args.kwargs["TableName"] == "KintsugiRunsTest"
    item = call_args.kwargs["Item"]
    assert item["PK"]["S"] == "RUN#r1"
    assert item["SK"]["S"] == "METADATA"
    assert item["status"]["S"] == "pending"
    assert item["mode"]["S"] == "replay"

    # Fake the get_item reply
    from src.adapters.outbound.dynamo_run_repository import _entity_to_item

    item = _entity_to_item(run)
    item["PK"] = {"S": "RUN#r1"}
    item["SK"] = {"S": "METADATA"}
    mock_client.get_item.return_value = {"Item": item}
    retrieved = repo.get_run("r1")
    assert retrieved is not None
    assert retrieved.run_id == "r1"
    assert retrieved.status == RunStatus.PENDING


def test_get_run_not_found():
    """get_run on a missing run returns None."""
    mock_client = MagicMock()
    mock_client.get_item.return_value = {}
    repo = _make_repo(mock_client)

    result = repo.get_run("does-not-exist")
    assert result is None


def test_update_run_status():
    """Updates the status of a run."""
    mock_client = MagicMock()
    repo = _make_repo(mock_client)

    repo.update_run_status("r1", RunStatus.ATTACKING)

    call_args = mock_client.update_item.call_args
    assert call_args.kwargs["TableName"] == "KintsugiRunsTest"
    assert call_args.kwargs["Key"] == {"PK": {"S": "RUN#r1"}, "SK": {"S": "METADATA"}}
    assert call_args.kwargs["UpdateExpression"] == "SET #s = :s, updated_at = :u"
    assert call_args.kwargs["ExpressionAttributeValues"][":s"]["S"] == "attacking"


def test_update_scores():
    """Updates the scores of a run."""
    mock_client = MagicMock()
    repo = _make_repo(mock_client)

    repo.update_scores("r1", 23, 44)

    call_args = mock_client.update_item.call_args
    assert call_args.kwargs["ExpressionAttributeValues"][":b"]["N"] == "23"
    assert call_args.kwargs["ExpressionAttributeValues"][":a"]["N"] == "44"


def test_save_and_list_techniques():
    """Saves and lists the techniques of a phase."""
    mock_client = MagicMock()
    repo = _make_repo(mock_client)

    technique = AttackTechnique(
        technique_id=TechniqueID.T1078_004,
        name="Leaked IAM key",
        description="Use the leaked key",
        status=TechniqueStatus.SUCCESS,
        phase=Phase.INITIAL,
        resources=["arn:aws:iam::123456789012:user/decoy"],
    )
    repo.save_technique("r1", technique)

    call_args = mock_client.put_item.call_args
    item = call_args.kwargs["Item"]
    assert item["PK"]["S"] == "RUN#r1"
    assert item["SK"]["S"] == "TECHNIQUE#initial#T1078.004"

    # Fake the query reply
    mock_client.query.return_value = _response_items([item])
    techniques = repo.list_techniques("r1", Phase.INITIAL)
    assert len(techniques) == 1
    assert techniques[0].technique_id == TechniqueID.T1078_004
    assert techniques[0].status == TechniqueStatus.SUCCESS


def test_save_and_list_findings():
    """Saves and lists findings."""
    mock_client = MagicMock()
    repo = _make_repo(mock_client)

    finding = Finding(
        finding_id="hal-1",
        run_id="r1",
        event_id="evt-1",
        timestamp=datetime.now(timezone.utc),
        event_name="GetCallerIdentity",
        source_ip="203.0.113.42",
        user_agent="aws-sdk-python",
        mitre_technique="T1078.004",
        description="Leaked key used",
    )
    repo.save_finding(finding)

    call_args = mock_client.put_item.call_args
    item = call_args.kwargs["Item"]
    assert item["SK"]["S"] == "FINDING#hal-1"

    mock_client.query.return_value = _response_items([item])
    findings = repo.list_findings("r1")
    assert len(findings) == 1
    assert findings[0].event_id == "evt-1"


def test_save_and_list_recommendations():
    """Saves and lists recommendations."""
    mock_client = MagicMock()
    repo = _make_repo(mock_client)

    rec = Recommendation(
        rec_id="rec-1",
        run_id="r1",
        type=RecommendationType.IAM_POLICY,
        description="Denegar lectura",
        justification="Leaked key",
        evidence_event_ids=["evt-1"],
        concrete_change='{"Effect": "Deny"}',
        risk_level=RiskLevel.CRITICAL,
        action=RemediationAction.DENY_DECOY_READ,
    )
    repo.save_recommendation(rec)

    call_args = mock_client.put_item.call_args
    item = call_args.kwargs["Item"]
    assert item["SK"]["S"] == "REC#rec-1"

    mock_client.query.return_value = _response_items([item])
    recs = repo.list_recommendations("r1")
    assert len(recs) == 1
    assert recs[0].action == RemediationAction.DENY_DECOY_READ


def test_get_recommendation():
    """Reads one specific recommendation."""
    mock_client = MagicMock()
    repo = _make_repo(mock_client)

    rec = Recommendation(
        rec_id="rec-1",
        run_id="r1",
        type=RecommendationType.ALARM,
        description="Alarma",
        justification="Test",
        evidence_event_ids=["evt-1"],
        concrete_change="{}",
        risk_level=RiskLevel.MEDIUM,
        action=RemediationAction.ALARM_ESCALATION,
    )
    mock_client.get_item.return_value = {
        "Item": {
            "PK": {"S": "RUN#r1"},
            "SK": {"S": "REC#rec-1"},
            **{
                k: {"S": str(v)} if not isinstance(v, (dict, list)) else {"M": {}}
                for k, v in {
                    "rec_id": rec.rec_id,
                    "run_id": rec.run_id,
                    "type": rec.type.value,
                    "description": rec.description,
                    "justification": rec.justification,
                    "evidence_event_ids": rec.evidence_event_ids,
                    "concrete_change": rec.concrete_change,
                    "risk_level": rec.risk_level.value,
                    "action": rec.action.value,
                    "status": rec.status.value,
                    "finding_ids": rec.finding_ids,
                    "operator_id": rec.operator_id,
                    "decision_timestamp": rec.decision_timestamp,
                    "rejection_reason": rec.rejection_reason,
                }.items()
                if v is not None
            },
        }
    }

    retrieved = repo.get_recommendation("r1", "rec-1")
    assert retrieved is not None
    assert retrieved.rec_id == "rec-1"


def test_save_and_get_evidence():
    """Saves and reads evidence back."""
    mock_client = MagicMock()
    repo = _make_repo(mock_client)

    evidence = Evidence(
        evidence_id="ev-1",
        run_id="r1",
        s3_key="r1/evidence-ev-1.json",
        sha256="abc123",
        sealed_at=datetime.now(timezone.utc),
        files=["findings.json"],
        manifest_key="r1/manifest.json",
    )
    repo.save_evidence(evidence)

    call_args = mock_client.put_item.call_args
    item = call_args.kwargs["Item"]
    assert item["SK"]["S"] == "EVIDENCE"

    mock_client.get_item.return_value = {"Item": call_args.kwargs["Item"]}
    retrieved = repo.get_evidence("r1")
    assert retrieved is not None
    assert retrieved.evidence_id == "ev-1"


def test_append_custody_entry_uses_condition_expression():
    """append_custody_entry uses attribute_not_exists(SK) to stay append-only."""
    mock_client = MagicMock()
    repo = _make_repo(mock_client)

    repo.append_custody_entry(
        "r1", "operator-1", CustodyAction.APPROVED, {"rec_id": "rec-1"}
    )

    call_args = mock_client.put_item.call_args
    assert call_args.kwargs["ConditionExpression"] == "attribute_not_exists(SK)"
    assert call_args.kwargs["Item"]["PK"]["S"] == "RUN#r1"
    assert call_args.kwargs["Item"]["SK"]["S"].startswith("CUSTODY#")


def test_list_custody():
    """Lists the custody entries."""
    mock_client = MagicMock()
    repo = _make_repo(mock_client)

    now = datetime.now(timezone.utc)
    item = {
        "PK": {"S": "RUN#r1"},
        "SK": {"S": f"CUSTODY#{now.isoformat()}#operator-1"},
        "run_id": {"S": "r1"},
        "actor": {"S": "operator-1"},
        "action": {"S": "APPROVED"},
        "timestamp": {"S": now.isoformat()},
        "detail": {"M": {"rec_id": {"S": "rec-1"}}},
    }
    mock_client.query.return_value = _response_items([item])

    entries = repo.list_custody("r1")
    assert len(entries) == 1
    assert entries[0].actor == "operator-1"
    assert entries[0].action == CustodyAction.APPROVED


def test_save_and_list_decisions():
    """Saves and lists the attacker decisions by phase."""
    mock_client = MagicMock()
    repo = _make_repo(mock_client)

    decision = AttackerDecision(
        step=1,
        phase="initial",
        observation="Spotted the leaked key",
        reasoning="The key is active",
        proposed_technique="T1078.004",
        accepted=True,
        source=AttackerDecisionSource.LLM,
        result="success",
    )
    repo.save_decision("r1", decision)

    call_args = mock_client.put_item.call_args
    item = call_args.kwargs["Item"]
    assert item["SK"]["S"] == "DECISION#initial#001"

    mock_client.query.return_value = _response_items([item])
    decisions = repo.list_decisions("r1", "initial")
    assert len(decisions) == 1
    assert decisions[0].proposed_technique == "T1078.004"
    assert decisions[0].accepted is True


def test_decimal_serialization():
    """Decimal values serialize correctly into DynamoDB N."""
    from src.adapters.outbound.dynamo_run_repository import _to_dynamodb

    result = _to_dynamodb(Decimal("10.5"))
    assert result == {"N": "10.5"}


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main([__file__, "-v"]))
