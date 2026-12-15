"""DynamoDB adapter for RunRepository (G2, task 2.1).

Implements the RunRepository port on a single DynamoDB table. Every entity shares
runs_table, keyed by PK/SK:

  Runs:             PK=RUN#{run_id}, SK=METADATA
  Techniques:       PK=RUN#{run_id}, SK=TECHNIQUE#{phase}#{technique_id}
  Findings:         PK=RUN#{run_id}, SK=FINDING#{finding_id}
  Recommendations:  PK=RUN#{run_id}, SK=REC#{rec_id}
  Evidence:         PK=RUN#{run_id}, SK=EVIDENCE
  Custody:          PK=RUN#{run_id}, SK=CUSTODY#{timestamp}#{unique}
  Decisions:        PK=RUN#{run_id}, SK=DECISION#{phase}#{step:03d}

The custody chain uses ConditionExpression attribute_not_exists(SK) so that it is
append-only and never overwrites an existing entry.
"""

from __future__ import annotations

from dataclasses import fields, is_dataclass
from datetime import datetime, timezone
from decimal import Decimal
from enum import Enum
from types import UnionType
from typing import Any, Union, get_args, get_origin, get_type_hints

import boto3
from boto3.dynamodb.types import TypeDeserializer, TypeSerializer

from src.domain.entities.decision import AttackerDecision, AttackerDecisionSource
from src.domain.entities.evidence import (
    CustodyAction,
    CustodyEntry,
    Evidence,
)
from src.domain.entities.finding import Finding, Hypothesis
from src.domain.entities.recommendation import (
    RemediationAction,
    RecommendationStatus,
    RiskLevel,
    Recommendation,
    RecommendationType,
)
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.entities.attack_technique import Phase, AttackTechnique, TechniqueID
from src.domain.ports.run_repository import RunRepository
from src.shared.config import (
    Config,
    SK_EVIDENCE,
    pk,
    sk_custody,
    sk_decision,
    sk_finding,
    sk_recommendation,
    sk_technique,
)
from src.shared.exceptions import RunNotFoundError

serializer = TypeSerializer()
deserializer = TypeDeserializer()


def _to_dynamodb(item: Any) -> Any:
    """Serializes a Python value into the DynamoDB wire format."""
    return serializer.serialize(item)


def _from_dynamodb(item: Any) -> Any:
    """Deserializes a DynamoDB value into Python."""
    return deserializer.deserialize(item)


def _entity_to_item(entity: Any) -> dict[str, Any]:
    """Turns a dataclass entity into a DynamoDB item (a flat dict)."""
    data = _dataclass_to_dict(entity)
    return {k: _to_dynamodb(v) for k, v in data.items()}


def _dataclass_to_dict(obj: Any) -> Any:
    """Values TypeSerializer accepts: no datetime, Enum or float."""
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, float):
        return Decimal(str(obj))
    if is_dataclass(obj):
        return {f.name: _dataclass_to_dict(getattr(obj, f.name)) for f in fields(obj)}
    if isinstance(obj, dict):
        return {_dataclass_to_dict(k): _dataclass_to_dict(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_dataclass_to_dict(v) for v in obj]
    return obj


def _dict_to_dataclass(cls: Any, data: dict[str, Any]) -> Any:
    """Rebuilds a dataclass (and any nested ones) from a flat dict."""
    hints = get_type_hints(cls)
    return cls(**{k: _deserialize_field(v, hints[k]) for k, v in data.items() if k in hints})


def _deserialize_field(value: Any, tp: Any) -> Any:
    """Deserializes a value according to its type annotation."""
    if value is None:
        return None
    origin = get_origin(tp)
    if origin in (Union, UnionType):
        return _deserialize_field(value, next(a for a in get_args(tp) if a is not type(None)))
    if origin is list:
        return [_deserialize_field(v, get_args(tp)[0]) for v in value]
    if origin is dict:
        return {k: _deserialize_field(v, get_args(tp)[1]) for k, v in value.items()}
    if tp is datetime:
        return datetime.fromisoformat(value) if isinstance(value, str) else value
    if isinstance(tp, type) and issubclass(tp, Enum):
        return tp(value)
    if is_dataclass(tp):
        return _dict_to_dataclass(tp, value)
    if tp in (int, float):
        return tp(value)
    return value


class DynamoRunRepository(RunRepository):
    """RunRepository implemented on DynamoDB."""

    def __init__(self, config: Config, client: Any | None = None) -> None:
        self._config = config
        self._client = client or boto3.client("dynamodb", region_name=config.region)
        self._table = config.runs_table

    def _put(self, pk_value: str, sk_value: str, entity: Any) -> None:
        item = _entity_to_item(entity)
        item["PK"] = {"S": pk_value}
        item["SK"] = {"S": sk_value}
        self._client.put_item(TableName=self._table, Item=item)

    def _get(self, pk_value: str, sk_value: str) -> dict[str, Any] | None:
        resp = self._client.get_item(
            TableName=self._table,
            Key={"PK": {"S": pk_value}, "SK": {"S": sk_value}},
        )
        return resp.get("Item")

    def _query(self, pk_value: str, sk_prefix: str) -> list[dict[str, Any]]:
        resp = self._client.query(
            TableName=self._table,
            KeyConditionExpression="PK = :pk AND begins_with(SK, :sk)",
            ExpressionAttributeValues={
                ":pk": {"S": pk_value},
                ":sk": {"S": sk_prefix},
            },
        )
        return resp.get("Items", [])

    # --- Run -----------------------------------------------------------

    def save_run(self, run: Run) -> None:
        self._put(pk(run.run_id), "METADATA", run)

    def get_run(self, run_id: str) -> Run | None:
        item = self._get(pk(run_id), "METADATA")
        if not item:
            return None
        data = {k: _from_dynamodb(v) for k, v in item.items() if k not in ("PK", "SK")}
        return _dict_to_dataclass(Run, data)

    def update_run_status(self, run_id: str, status: RunStatus) -> None:
        self._client.update_item(
            TableName=self._table,
            Key={"PK": {"S": pk(run_id)}, "SK": {"S": "METADATA"}},
            UpdateExpression="SET #s = :s, updated_at = :u",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={
                ":s": {"S": status.value},
                ":u": {"S": datetime.now(timezone.utc).isoformat()},
            },
        )

    def update_scores(
        self, run_id: str, before: int | None, after: int | None
    ) -> None:
        self._client.update_item(
            TableName=self._table,
            Key={"PK": {"S": pk(run_id)}, "SK": {"S": "METADATA"}},
            UpdateExpression="SET score_before = :b, score_after = :a, updated_at = :u",
            ExpressionAttributeValues={
                ":b": _to_dynamodb(before),
                ":a": _to_dynamodb(after),
                ":u": {"S": datetime.now(timezone.utc).isoformat()},
            },
        )

    # --- Techniques -----------------------------------------------------

    def save_technique(self, run_id: str, technique: AttackTechnique) -> None:
        self._put(
            pk(run_id),
            sk_technique(technique.phase.value, technique.technique_id.value),
            technique,
        )

    def list_techniques(self, run_id: str, phase: Phase) -> list[AttackTechnique]:
        items = self._query(pk(run_id), f"TECHNIQUE#{phase.value}#")
        techniques: list[AttackTechnique] = []
        for item in items:
            data = {k: _from_dynamodb(v) for k, v in item.items() if k not in ("PK", "SK")}
            techniques.append(_dict_to_dataclass(AttackTechnique, data))
        return techniques

    # --- Findings -------------------------------------------------------

    def save_finding(self, finding: Finding) -> None:
        self._put(pk(finding.run_id), sk_finding(finding.finding_id), finding)

    def list_findings(self, run_id: str) -> list[Finding]:
        items = self._query(pk(run_id), "FINDING#")
        findings: list[Finding] = []
        for item in items:
            data = {k: _from_dynamodb(v) for k, v in item.items() if k not in ("PK", "SK")}
            findings.append(_dict_to_dataclass(Finding, data))
        return findings

    # --- Recommendations -------------------------------------------------

    def save_recommendation(self, rec: Recommendation) -> None:
        self._put(pk(rec.run_id), sk_recommendation(rec.rec_id), rec)

    def get_recommendation(self, run_id: str, rec_id: str) -> Recommendation | None:
        item = self._get(pk(run_id), sk_recommendation(rec_id))
        if not item:
            return None
        data = {k: _from_dynamodb(v) for k, v in item.items() if k not in ("PK", "SK")}
        return _dict_to_dataclass(Recommendation, data)

    def list_recommendations(self, run_id: str) -> list[Recommendation]:
        items = self._query(pk(run_id), "REC#")
        recs: list[Recommendation] = []
        for item in items:
            data = {k: _from_dynamodb(v) for k, v in item.items() if k not in ("PK", "SK")}
            recs.append(_dict_to_dataclass(Recommendation, data))
        return recs

    # --- Evidence -------------------------------------------------------

    def save_evidence(self, evidence: Evidence) -> None:
        self._put(pk(evidence.run_id), SK_EVIDENCE, evidence)

    def get_evidence(self, run_id: str) -> Evidence | None:
        item = self._get(pk(run_id), SK_EVIDENCE)
        if not item:
            return None
        data = {k: _from_dynamodb(v) for k, v in item.items() if k not in ("PK", "SK")}
        return _dict_to_dataclass(Evidence, data)

    # --- Custody chain ----------------------------------------------------

    def append_custody_entry(
        self, run_id: str, actor: str, action: CustodyAction, detail: dict
    ) -> None:
        now = datetime.now(timezone.utc)
        sk = sk_custody(now.isoformat(), actor)
        entry = CustodyEntry(
            run_id=run_id,
            actor=actor,
            action=action,
            timestamp=now,
            detail=detail,
        )
        self._client.put_item(
            TableName=self._table,
            Item={
                "PK": {"S": pk(run_id)},
                "SK": {"S": sk},
                **_entity_to_item(entry),
            },
            ConditionExpression="attribute_not_exists(SK)",
        )

    def list_custody(self, run_id: str) -> list[CustodyEntry]:
        items = self._query(pk(run_id), "CUSTODY#")
        entries: list[CustodyEntry] = []
        for item in items:
            data = {k: _from_dynamodb(v) for k, v in item.items() if k not in ("PK", "SK")}
            entries.append(_dict_to_dataclass(CustodyEntry, data))
        return entries

    # --- Attacker decisions -------------------------------------------------

    def save_decision(self, run_id: str, decision: AttackerDecision) -> None:
        self._put(
            pk(run_id),
            sk_decision(decision.phase, decision.step),
            decision,
        )

    def list_decisions(self, run_id: str, phase: str) -> list[AttackerDecision]:
        items = self._query(pk(run_id), f"DECISION#{phase}#")
        decisions: list[AttackerDecision] = []
        for item in items:
            data = {k: _from_dynamodb(v) for k, v in item.items() if k not in ("PK", "SK")}
            decisions.append(_dict_to_dataclass(AttackerDecision, data))
        return decisions
