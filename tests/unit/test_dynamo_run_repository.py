"""Tests para DynamoRunRepository (G2, tarea 2.1) usando mock de boto3."""

from datetime import datetime, timezone
from decimal import Decimal
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from src.adapters.outbound.dynamo_run_repository import DynamoRunRepository
from src.domain.entities.decision import DecisionAtacante, DecisionAtacanteOrigen
from src.domain.entities.evidencia import AccionCustodia, Evidencia
from src.domain.entities.hallazgo import Hallazgo
from src.domain.entities.recomendacion import (
    AccionRemediacion,
    EstadoRecomendacion,
    NivelRiesgo,
    Recomendacion,
    TipoRecomendacion,
)
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.entities.tecnica_ataque import (
    Fase,
    TecnicaAtaque,
    TecnicaID,
    TecnicaStatus,
)
from src.shared.config import Config


def _make_config() -> Config:
    return Config.from_env({"RUNS_TABLE": "KintsugiRunsTest"})


def _make_repo(mock_client: MagicMock) -> DynamoRunRepository:
    return DynamoRunRepository(_make_config(), client=mock_client)


def _response_items(items: list[dict[str, Any]]) -> dict[str, Any]:
    return {"Items": items}


def test_save_run_and_get_run():
    """Guarda y recupera un run correctamente."""
    mock_client = MagicMock()
    repo = _make_repo(mock_client)

    run = Run(
        run_id="r1",
        mode=RunMode.REPLAY,
        status=RunStatus.PENDING,
        created_at=datetime.now(timezone.utc),
    )
    repo.save_run(run)

    # Verificar que se llamó a put_item con la estructura correcta
    call_args = mock_client.put_item.call_args
    assert call_args is not None
    assert call_args.kwargs["TableName"] == "KintsugiRunsTest"
    item = call_args.kwargs["Item"]
    assert item["PK"]["S"] == "RUN#r1"
    assert item["SK"]["S"] == "METADATA"
    assert item["status"]["S"] == "pending"
    assert item["mode"]["S"] == "replay"

    # Simular respuesta de get_item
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
    """get_run de un run inexistente retorna None."""
    mock_client = MagicMock()
    mock_client.get_item.return_value = {}
    repo = _make_repo(mock_client)

    result = repo.get_run("no-existe")
    assert result is None


def test_update_run_status():
    """Actualiza el estado de un run."""
    mock_client = MagicMock()
    repo = _make_repo(mock_client)

    repo.update_run_status("r1", RunStatus.ATTACKING)

    call_args = mock_client.update_item.call_args
    assert call_args.kwargs["TableName"] == "KintsugiRunsTest"
    assert call_args.kwargs["Key"] == {"PK": {"S": "RUN#r1"}, "SK": {"S": "METADATA"}}
    assert call_args.kwargs["UpdateExpression"] == "SET #s = :s, updated_at = :u"
    assert call_args.kwargs["ExpressionAttributeValues"][":s"]["S"] == "attacking"


def test_update_scores():
    """Actualiza los puntajes de un run."""
    mock_client = MagicMock()
    repo = _make_repo(mock_client)

    repo.update_scores("r1", 23, 44)

    call_args = mock_client.update_item.call_args
    assert call_args.kwargs["ExpressionAttributeValues"][":b"]["N"] == "23"
    assert call_args.kwargs["ExpressionAttributeValues"][":a"]["N"] == "44"


def test_save_and_list_tecnicas():
    """Guarda y lista técnicas de una fase."""
    mock_client = MagicMock()
    repo = _make_repo(mock_client)

    tecnica = TecnicaAtaque(
        tecnica_id=TecnicaID.T1078_004,
        nombre="Clave IAM filtrada",
        descripcion="Usar clave filtrada",
        status=TecnicaStatus.SUCCESS,
        fase=Fase.INITIAL,
        recursos=["arn:aws:iam::123456789012:user/decoy"],
    )
    repo.save_tecnica("r1", tecnica)

    call_args = mock_client.put_item.call_args
    item = call_args.kwargs["Item"]
    assert item["PK"]["S"] == "RUN#r1"
    assert item["SK"]["S"] == "TECNICA#initial#T1078.004"

    # Simular respuesta de query
    mock_client.query.return_value = _response_items([item])
    tecnicas = repo.list_tecnicas("r1", Fase.INITIAL)
    assert len(tecnicas) == 1
    assert tecnicas[0].tecnica_id == TecnicaID.T1078_004
    assert tecnicas[0].status == TecnicaStatus.SUCCESS


def test_save_and_list_hallazgos():
    """Guarda y lista hallazgos."""
    mock_client = MagicMock()
    repo = _make_repo(mock_client)

    hallazgo = Hallazgo(
        hallazgo_id="hal-1",
        run_id="r1",
        event_id="evt-1",
        timestamp=datetime.now(timezone.utc),
        event_name="GetCallerIdentity",
        source_ip="203.0.113.42",
        user_agent="aws-sdk-python",
        tecnica_mitre="T1078.004",
        descripcion="Clave filtrada usada",
    )
    repo.save_hallazgo(hallazgo)

    call_args = mock_client.put_item.call_args
    item = call_args.kwargs["Item"]
    assert item["SK"]["S"] == "FINDING#hal-1"

    mock_client.query.return_value = _response_items([item])
    hallazgos = repo.list_hallazgos("r1")
    assert len(hallazgos) == 1
    assert hallazgos[0].event_id == "evt-1"


def test_save_and_list_recomendaciones():
    """Guarda y lista recomendaciones."""
    mock_client = MagicMock()
    repo = _make_repo(mock_client)

    rec = Recomendacion(
        rec_id="rec-1",
        run_id="r1",
        tipo=TipoRecomendacion.POLITICA_IAM,
        descripcion="Denegar lectura",
        justificacion="Clave filtrada",
        evidencia_event_ids=["evt-1"],
        cambio_concreto='{"Effect": "Deny"}',
        nivel_riesgo=NivelRiesgo.CRITICO,
        accion=AccionRemediacion.DENEGAR_LECTURA_SENUELO,
    )
    repo.save_recomendacion(rec)

    call_args = mock_client.put_item.call_args
    item = call_args.kwargs["Item"]
    assert item["SK"]["S"] == "REC#rec-1"

    mock_client.query.return_value = _response_items([item])
    recs = repo.list_recomendaciones("r1")
    assert len(recs) == 1
    assert recs[0].accion == AccionRemediacion.DENEGAR_LECTURA_SENUELO


def test_get_recomendacion():
    """Obtiene una recomendación específica."""
    mock_client = MagicMock()
    repo = _make_repo(mock_client)

    rec = Recomendacion(
        rec_id="rec-1",
        run_id="r1",
        tipo=TipoRecomendacion.ALARMA,
        descripcion="Alarma",
        justificacion="Test",
        evidencia_event_ids=["evt-1"],
        cambio_concreto="{}",
        nivel_riesgo=NivelRiesgo.MEDIO,
        accion=AccionRemediacion.ALARMA_ESCALADA,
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
                    "tipo": rec.tipo.value,
                    "descripcion": rec.descripcion,
                    "justificacion": rec.justificacion,
                    "evidencia_event_ids": rec.evidencia_event_ids,
                    "cambio_concreto": rec.cambio_concreto,
                    "nivel_riesgo": rec.nivel_riesgo.value,
                    "accion": rec.accion.value,
                    "estado": rec.estado.value,
                    "hallazgo_ids": rec.hallazgo_ids,
                    "operador_id": rec.operador_id,
                    "decision_timestamp": rec.decision_timestamp,
                    "motivo_rechazo": rec.motivo_rechazo,
                }.items()
                if v is not None
            },
        }
    }

    retrieved = repo.get_recomendacion("r1", "rec-1")
    assert retrieved is not None
    assert retrieved.rec_id == "rec-1"


def test_save_and_get_evidencia():
    """Guarda y obtiene evidencia."""
    mock_client = MagicMock()
    repo = _make_repo(mock_client)

    evidencia = Evidencia(
        evidencia_id="ev-1",
        run_id="r1",
        s3_key="r1/evidencia-ev-1.json",
        sha256="abc123",
        sealed_at=datetime.now(timezone.utc),
        archivos=["hallazgos.json"],
        manifiesto_key="r1/manifest.json",
    )
    repo.save_evidencia(evidencia)

    call_args = mock_client.put_item.call_args
    item = call_args.kwargs["Item"]
    assert item["SK"]["S"] == "EVIDENCIA"

    mock_client.get_item.return_value = {"Item": call_args.kwargs["Item"]}
    retrieved = repo.get_evidencia("r1")
    assert retrieved is not None
    assert retrieved.evidencia_id == "ev-1"


def test_append_custody_entry_uses_condition_expression():
    """append_custody_entry usa attribute_not_exists(SK) para ser append-only."""
    mock_client = MagicMock()
    repo = _make_repo(mock_client)

    repo.append_custody_entry(
        "r1", "operador-1", AccionCustodia.APPROVED, {"rec_id": "rec-1"}
    )

    call_args = mock_client.put_item.call_args
    assert call_args.kwargs["ConditionExpression"] == "attribute_not_exists(SK)"
    assert call_args.kwargs["Item"]["PK"]["S"] == "RUN#r1"
    assert call_args.kwargs["Item"]["SK"]["S"].startswith("CUSTODY#")


def test_list_custody():
    """Lista entradas de custodia."""
    mock_client = MagicMock()
    repo = _make_repo(mock_client)

    now = datetime.now(timezone.utc)
    item = {
        "PK": {"S": "RUN#r1"},
        "SK": {"S": f"CUSTODY#{now.isoformat()}#operador-1"},
        "run_id": {"S": "r1"},
        "actor": {"S": "operador-1"},
        "action": {"S": "APPROVED"},
        "timestamp": {"S": now.isoformat()},
        "detail": {"M": {"rec_id": {"S": "rec-1"}}},
    }
    mock_client.query.return_value = _response_items([item])

    entries = repo.list_custody("r1")
    assert len(entries) == 1
    assert entries[0].actor == "operador-1"
    assert entries[0].action == AccionCustodia.APPROVED


def test_save_and_list_decisiones():
    """Guarda y lista decisiones del atacante por fase."""
    mock_client = MagicMock()
    repo = _make_repo(mock_client)

    decision = DecisionAtacante(
        paso=1,
        fase="initial",
        observacion="Vio clave filtrada",
        razonamiento="La clave está activa",
        tecnica_propuesta="T1078.004",
        aceptada=True,
        origen=DecisionAtacanteOrigen.LLM,
        resultado="success",
    )
    repo.save_decision("r1", decision)

    call_args = mock_client.put_item.call_args
    item = call_args.kwargs["Item"]
    assert item["SK"]["S"] == "DECISION#initial#001"

    mock_client.query.return_value = _response_items([item])
    decisiones = repo.list_decisiones("r1", "initial")
    assert len(decisiones) == 1
    assert decisiones[0].tecnica_propuesta == "T1078.004"
    assert decisiones[0].aceptada is True


def test_decimal_serialization():
    """Los valores Decimal se serializan correctamente a DynamoDB N."""
    from src.adapters.outbound.dynamo_run_repository import _to_dynamodb

    result = _to_dynamodb(Decimal("10.5"))
    assert result == {"N": "10.5"}


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main([__file__, "-v"]))
