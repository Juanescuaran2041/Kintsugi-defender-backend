"""Adaptador DynamoDB para RunRepository (G2, tarea 2.1).

Implementa el puerto RunRepository sobre una sola tabla DynamoDB.
Todas las entidades comparten la tabla runs_table con claves PK/SK:

  Runs:         PK=RUN#{run_id}, SK=METADATA
  Técnicas:     PK=RUN#{run_id}, SK=TECNICA#{fase}#{tecnica_id}
  Hallazgos:    PK=RUN#{run_id}, SK=FINDING#{hallazgo_id}
  Recomend.:    PK=RUN#{run_id}, SK=REC#{rec_id}
  Evidencia:    PK=RUN#{run_id}, SK=EVIDENCIA
  Custodia:     PK=RUN#{run_id}, SK=CUSTODY#{timestamp}#{unique}
  Decisiones:   PK=RUN#{run_id}, SK=DECISION#{fase}#{paso:03d}

La custodia usa ConditionExpression attribute_not_exists(SK) para ser
append-only y nunca sobrescribir una entrada existente.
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

from src.domain.entities.decision import DecisionAtacante, DecisionAtacanteOrigen
from src.domain.entities.evidencia import (
    AccionCustodia,
    EntradaCustodia,
    Evidencia,
)
from src.domain.entities.hallazgo import Hallazgo, Hipotesis
from src.domain.entities.recomendacion import (
    AccionRemediacion,
    EstadoRecomendacion,
    NivelRiesgo,
    Recomendacion,
    TipoRecomendacion,
)
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.entities.tecnica_ataque import Fase, TecnicaAtaque, TecnicaID
from src.domain.ports.run_repository import RunRepository
from src.shared.config import (
    Config,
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
    """Serializa un valor de Python al formato de DynamoDB."""
    return serializer.serialize(item)


def _from_dynamodb(item: Any) -> Any:
    """Deserializa un valor de DynamoDB a Python."""
    return deserializer.deserialize(item)


def _entity_to_item(entity: Any) -> dict[str, Any]:
    """Convierte una entidad dataclass a un ítem de DynamoDB (dict plano)."""
    data = _dataclass_to_dict(entity)
    return {k: _to_dynamodb(v) for k, v in data.items()}


def _dataclass_to_dict(obj: Any) -> Any:
    """Valores que TypeSerializer acepta: sin datetime, Enum ni float."""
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
    """Reconstruye un dataclass (y los anidados) desde un dict plano."""
    hints = get_type_hints(cls)
    return cls(**{k: _deserialize_field(v, hints[k]) for k, v in data.items() if k in hints})


def _deserialize_field(value: Any, tp: Any) -> Any:
    """Deserializa un valor según su anotación de tipo."""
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
    """Implementación de RunRepository sobre DynamoDB."""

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

    # --- Técnicas ------------------------------------------------------

    def save_tecnica(self, run_id: str, tecnica: TecnicaAtaque) -> None:
        self._put(
            pk(run_id),
            sk_technique(tecnica.fase.value, tecnica.tecnica_id.value),
            tecnica,
        )

    def list_tecnicas(self, run_id: str, fase: Fase) -> list[TecnicaAtaque]:
        items = self._query(pk(run_id), f"TECNICA#{fase.value}#")
        tecnicas: list[TecnicaAtaque] = []
        for item in items:
            data = {k: _from_dynamodb(v) for k, v in item.items() if k not in ("PK", "SK")}
            tecnicas.append(_dict_to_dataclass(TecnicaAtaque, data))
        return tecnicas

    # --- Hallazgos -----------------------------------------------------

    def save_hallazgo(self, hallazgo: Hallazgo) -> None:
        self._put(pk(hallazgo.run_id), sk_finding(hallazgo.hallazgo_id), hallazgo)

    def list_hallazgos(self, run_id: str) -> list[Hallazgo]:
        items = self._query(pk(run_id), "FINDING#")
        hallazgos: list[Hallazgo] = []
        for item in items:
            data = {k: _from_dynamodb(v) for k, v in item.items() if k not in ("PK", "SK")}
            hallazgos.append(_dict_to_dataclass(Hallazgo, data))
        return hallazgos

    # --- Recomendaciones -----------------------------------------------

    def save_recomendacion(self, rec: Recomendacion) -> None:
        self._put(pk(rec.run_id), sk_recommendation(rec.rec_id), rec)

    def get_recomendacion(self, run_id: str, rec_id: str) -> Recomendacion | None:
        item = self._get(pk(run_id), sk_recommendation(rec_id))
        if not item:
            return None
        data = {k: _from_dynamodb(v) for k, v in item.items() if k not in ("PK", "SK")}
        return _dict_to_dataclass(Recomendacion, data)

    def list_recomendaciones(self, run_id: str) -> list[Recomendacion]:
        items = self._query(pk(run_id), "REC#")
        recs: list[Recomendacion] = []
        for item in items:
            data = {k: _from_dynamodb(v) for k, v in item.items() if k not in ("PK", "SK")}
            recs.append(_dict_to_dataclass(Recomendacion, data))
        return recs

    # --- Evidencia -----------------------------------------------------

    def save_evidencia(self, evidencia: Evidencia) -> None:
        self._put(pk(evidencia.run_id), "EVIDENCIA", evidencia)

    def get_evidencia(self, run_id: str) -> Evidencia | None:
        item = self._get(pk(run_id), "EVIDENCIA")
        if not item:
            return None
        data = {k: _from_dynamodb(v) for k, v in item.items() if k not in ("PK", "SK")}
        return _dict_to_dataclass(Evidencia, data)

    # --- Custodia ------------------------------------------------------

    def append_custody_entry(
        self, run_id: str, actor: str, action: AccionCustodia, detail: dict
    ) -> None:
        now = datetime.now(timezone.utc)
        sk = sk_custody(now.isoformat(), actor)
        entry = EntradaCustodia(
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

    def list_custody(self, run_id: str) -> list[EntradaCustodia]:
        items = self._query(pk(run_id), "CUSTODY#")
        entries: list[EntradaCustodia] = []
        for item in items:
            data = {k: _from_dynamodb(v) for k, v in item.items() if k not in ("PK", "SK")}
            entries.append(_dict_to_dataclass(EntradaCustodia, data))
        return entries

    # --- Decisiones del atacante ---------------------------------------

    def save_decision(self, run_id: str, decision: DecisionAtacante) -> None:
        self._put(
            pk(run_id),
            sk_decision(decision.fase, decision.paso),
            decision,
        )

    def list_decisiones(self, run_id: str, fase: str) -> list[DecisionAtacante]:
        items = self._query(pk(run_id), f"DECISION#{fase}#")
        decisions: list[DecisionAtacante] = []
        for item in items:
            data = {k: _from_dynamodb(v) for k, v in item.items() if k not in ("PK", "SK")}
            decisions.append(_dict_to_dataclass(DecisionAtacante, data))
        return decisions
