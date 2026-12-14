"""Tests para ApiHandler (G4, tarea 4.1) con fakes de puertos y casos de uso.

Valida:
- Token de operador requerido (D12): 401 si falta o es invalido.
- Modo live/replay valido: 400 si invalido.
- Run no encontrado: 404.
- Recomendacion ya decidida: 409.
- Score no listo: 422.
- CORS headers presentes.
- OPTIONS sin validar token.
"""

import json
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

from src.application.calcular_puntaje import CalcularPuntaje

from src.adapters.inbound.api_handler import ApiHandler
from src.application.aprobar_recomendacion import (
    RecomendacionYaDecididaError,
    RecomendacionNoEncontradaError,
)
from src.domain.entities.decision import DecisionAtacante, DecisionAtacanteOrigen, Veredicto, VeredictoResultado
from src.domain.entities.recomendacion import (
    AccionRemediacion,
    EstadoRecomendacion,
    NivelRiesgo,
    Recomendacion,
    TipoRecomendacion,
)
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.entities.tecnica_ataque import Fase, TecnicaAtaque, TecnicaID
from src.domain.ports.evidence_store import EvidenceStore
from src.domain.ports.kill_switch_port import KillSwitchPort
from src.domain.ports.log_query_port import LogQueryPort
from src.domain.ports.reasoning_engine import ReasoningEngine
from src.domain.ports.remediation_port import RemediationPort
from src.domain.ports.run_repository import RunRepository
from src.shared.exceptions import ValidationError
from tests.unit.fakes.fake_run_repository import FakeRunRepository


class _FakeKillSwitch(KillSwitchPort):
    def __init__(self) -> None:
        self.activado = False

    def is_active(self) -> bool:
        return self.activado

    def activate(self) -> None:
        self.activado = True

    def deactivate(self) -> None:
        self.activado = False


class _FakeEvidenceStore(EvidenceStore):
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


class _FakeLogQuery(LogQueryPort):
    def query_cloudtrail(self, run_id, start_time, end_time, timeout_seconds):
        from src.domain.ports.log_query_port import ResultadoConsulta
        return __import__("src.domain.ports.log_query_port", fromlist=["ResultadoConsulta"]).ResultadoConsulta(
            [], timeout_expirado=False
        )

    def query_replay_dataset(self, s3_path: str):
        from src.domain.ports.log_query_port import ResultadoConsulta
        return __import__("src.domain.ports.log_query_port", fromlist=["ResultadoConsulta"]).ResultadoConsulta(
            [], timeout_expirado=False
        )


class _FakeReasoning(ReasoningEngine):
    def invoke(self, system_prompt: str, user_message: str, max_tokens: int) -> str:
        return '{"tecnica": "T1078.004", "observacion": "obs", "razonamiento": "raz"}'


class _FakeRemediation(RemediationPort):
    def apply(self, accion, run_id: str) -> None:
        pass

    def reset(self) -> None:
        pass


def _make_handler(
    repo: RunRepository | None = None,
    token_valido: str = "token-operador",
    token_acepta_todo: bool = False,
):
    if repo is None:
        repo = FakeRunRepository()
    kill_switch = _FakeKillSwitch()
    evidence_store = _FakeEvidenceStore()
    log_query = _FakeLogQuery()
    reasoning = _FakeReasoning()
    remediation = _FakeRemediation()

    start_execution_calls = []

    def start_execution(input_data: dict) -> str:
        start_execution_calls.append(input_data)
        return "arn:aws:states:us-east-1:123456789:execution:KintsugiWorkflow:test"

    def validate_token(token: str | None) -> bool:
        if token_acepta_todo:
            return True
        return token == token_valido

    handler = ApiHandler(
        repo, kill_switch, evidence_store, start_execution, validate_token,
        reasoning, log_query, remediation,
    )
    return handler, kill_switch, evidence_store, start_execution_calls


def _event(method, path, body=None, token="token-operador", path_params=None):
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


def _run(run_id="r-1", mode=RunMode.LIVE, status=RunStatus.PENDING):
    return Run(
        run_id=run_id,
        mode=mode,
        status=status,
        created_at=datetime(2026, 1, 1, 10, 30, 0, tzinfo=timezone.utc),
        updated_at=datetime(2026, 1, 1, 10, 30, 0, tzinfo=timezone.utc),
    )


def _tecnica(tecnica_id, fase, status="success", recursos=None):
    return TecnicaAtaque(
        tecnica_id=tecnica_id,
        nombre="Tecnica",
        descripcion="Desc",
        status=status,
        fase=fase,
        recursos=recursos or [],
    )


def _decision(tecnica_id, fase="initial", aceptada=True, paso=1):
    return DecisionAtacante(
        paso=paso,
        fase=fase,
        observacion="Obs",
        razonamiento=f"Razon para {tecnica_id}",
        tecnica_propuesta=tecnica_id,
        aceptada=aceptada,
        origen=DecisionAtacanteOrigen.LLM,
        resultado="ok",
        timestamp=datetime(2026, 1, 1, 10, 31, 0, tzinfo=timezone.utc),
    )


# --- POST /runs -----------------------------------------------------------

def test_post_runs_exitoso_202():
    handler, _, _, start_calls = _make_handler()

    resp = handler.lambda_handler(_event("POST", "/runs", {"mode": "replay"}), None)

    assert resp["statusCode"] == 202
    body = json.loads(resp["body"])
    assert body["status"] == "pending"
    assert body["execution_arn"].startswith("arn:aws:states:")
    assert len(start_calls) == 1
    assert start_calls[0]["mode"] == "replay"
    assert handler._repo.get_run(body["run_id"]) is not None


def test_post_runs_default_mode_live():
    handler, _, _, _ = _make_handler()

    resp = handler.lambda_handler(_event("POST", "/runs"), None)

    assert resp["statusCode"] == 202
    body = json.loads(resp["body"])
    run = handler._repo.get_run(body["run_id"])
    assert run.mode == RunMode.LIVE


def test_post_runs_modo_invalido_400():
    handler, _, _, _ = _make_handler()

    resp = handler.lambda_handler(_event("POST", "/runs", {"mode": "invalido"}), None)

    assert resp["statusCode"] == 400
    body = json.loads(resp["body"])
    assert body["error"] == "VALIDATION_ERROR"
    assert body["field"] == "mode"


def test_post_runs_sin_token_401():
    handler, _, _, _ = _make_handler()

    resp = handler.lambda_handler(_event("POST", "/runs", token=None), None)

    assert resp["statusCode"] == 401
    assert "UNAUTHORIZED" in json.loads(resp["body"])["error"]


def test_post_runs_token_incorrecto_401():
    handler, _, _, _ = _make_handler()

    resp = handler.lambda_handler(_event("POST", "/runs", token="otro-token"), None)

    assert resp["statusCode"] == 401


def test_options_no_valida_token():
    handler, _, _, _ = _make_handler()

    resp = handler.lambda_handler(_event("OPTIONS", "/runs", token=None), None)

    assert resp["statusCode"] == 200


# --- GET /status ----------------------------------------------------------

def test_get_status_existente_200():
    handler, _, _, _ = _make_handler()
    run = _run(status=RunStatus.ATTACKING)
    handler._repo.save_run(run)
    handler._repo.save_tecnica(run.run_id, _tecnica(TecnicaID.T1530, Fase.INITIAL, "success", ["arn:s3"]))
    handler._repo.save_decision(run.run_id, _decision(TecnicaID.T1530.value, "initial"))
    run.veredicto = Veredicto(
        resultado=VeredictoResultado.INTENTO_BLOQUEADO,
        severidad="alta",
        resumen="Resumen",
        tecnicas=["T1530"],
        evidencia_event_ids=["evt-1"],
    )
    handler._repo.save_run(run)

    resp = handler.lambda_handler(_event("GET", f"/runs/{run.run_id}/status"), None)

    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["run_id"] == run.run_id
    assert body["status"] == "attacking"
    assert len(body["tecnicas"]) == 5
    t1530 = next(t for t in body["tecnicas"] if t["id"] == "T1530")
    assert t1530["inicial"] == "success"
    assert t1530["explicacion"] == "Razon para T1530"
    assert body["veredicto"] is not None
    assert body["veredicto"]["resultado"] == "intento_bloqueado"


def test_get_status_no_encontrado_404():
    handler, _, _, _ = _make_handler()

    resp = handler.lambda_handler(_event("GET", "/runs/inexistente/status"), None)

    assert resp["statusCode"] == 404
    assert json.loads(resp["body"])["error"] == "NOT_FOUND"


# --- GET /timeline --------------------------------------------------------

def test_get_timeline():
    from src.domain.entities.hallazgo import Hallazgo

    handler, _, _, _ = _make_handler()
    run = _run()
    handler._repo.save_run(run)

    h = Hallazgo(
        hallazgo_id="hal-1",
        run_id=run.run_id,
        event_id="evt-1",
        timestamp=datetime(2026, 1, 1, 10, 31, 5, tzinfo=timezone.utc),
        event_name="GetObject",
        source_ip="203.0.113.42",
        user_agent="aws-sdk",
        tecnica_mitre="T1530",
        descripcion="Lectura bucket senuelo.",
    )
    handler._repo.save_hallazgo(h)

    resp = handler.lambda_handler(_event("GET", f"/runs/{run.run_id}/timeline"), None)

    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert len(body["timeline"]) == 1
    assert body["timeline"][0]["event_name"] == "GetObject"


# --- GET /recommendations -------------------------------------------------

def test_get_recommendations():
    handler, _, _, _ = _make_handler()
    run = _run()
    handler._repo.save_run(run)
    rec = Recomendacion(
        rec_id="rec-1",
        run_id=run.run_id,
        tipo=TipoRecomendacion.POLITICA_IAM,
        descripcion="Revocar clave",
        justificacion="Just.",
        evidencia_event_ids=["evt-1"],
        cambio_concreto="{}",
        nivel_riesgo=NivelRiesgo.ALTO,
        accion=AccionRemediacion.REVOCAR_CLAVE_FILTRADA,
        estado=EstadoRecomendacion.PENDIENTE,
    )
    handler._repo.save_recomendacion(rec)

    resp = handler.lambda_handler(_event("GET", f"/runs/{run.run_id}/recommendations"), None)

    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert len(body["recommendations"]) == 1
    assert body["recommendations"][0]["rec_id"] == "rec-1"
    assert body["recommendations"][0]["estado"] == "pendiente"


# --- POST /approve --------------------------------------------------------

def test_post_approve_exitoso_200():
    handler, _, _, _ = _make_handler()
    run = _run()
    handler._repo.save_run(run)
    rec = Recomendacion(
        rec_id="rec-1",
        run_id=run.run_id,
        tipo=TipoRecomendacion.POLITICA_IAM,
        descripcion="D",
        justificacion="J",
        evidencia_event_ids=[],
        cambio_concreto="{}",
        nivel_riesgo=NivelRiesgo.ALTO,
        accion=AccionRemediacion.REVOCAR_CLAVE_FILTRADA,
        estado=EstadoRecomendacion.PENDIENTE,
    )
    handler._repo.save_recomendacion(rec)

    resp = handler.lambda_handler(
        _event(
            "POST",
            f"/runs/{run.run_id}/recommendations/rec-1/approve",
            {"operator_id": "ops@empresa.com"},
            path_params={"runId": run.run_id, "recId": "rec-1"},
        ),
        None,
    )

    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["estado"] == "aprobada"
    assert body["operator_id"] == "ops@empresa.com"


def test_post_approve_ya_decidida_409():
    handler, _, _, _ = _make_handler()
    run = _run()
    handler._repo.save_run(run)
    rec = Recomendacion(
        rec_id="rec-1",
        run_id=run.run_id,
        tipo=TipoRecomendacion.POLITICA_IAM,
        descripcion="D",
        justificacion="J",
        evidencia_event_ids=[],
        cambio_concreto="{}",
        nivel_riesgo=NivelRiesgo.ALTO,
        accion=AccionRemediacion.REVOCAR_CLAVE_FILTRADA,
        estado=EstadoRecomendacion.APROBADA,
    )
    handler._repo.save_recomendacion(rec)

    resp = handler.lambda_handler(
        _event(
            "POST",
            f"/runs/{run.run_id}/recommendations/rec-1/approve",
            {"operator_id": "ops@empresa.com"},
            path_params={"runId": run.run_id, "recId": "rec-1"},
        ),
        None,
    )

    assert resp["statusCode"] == 409
    assert json.loads(resp["body"])["error"] == "ALREADY_DECIDED"


# --- POST /reject ---------------------------------------------------------

def test_post_reject_exitoso_200():
    handler, _, _, _ = _make_handler()
    run = _run()
    handler._repo.save_run(run)
    rec = Recomendacion(
        rec_id="rec-1",
        run_id=run.run_id,
        tipo=TipoRecomendacion.ALARMA,
        descripcion="D",
        justificacion="J",
        evidencia_event_ids=[],
        cambio_concreto="{}",
        nivel_riesgo=NivelRiesgo.MEDIO,
        accion=AccionRemediacion.ALARMA_ESCALADA,
        estado=EstadoRecomendacion.PENDIENTE,
    )
    handler._repo.save_recomendacion(rec)

    resp = handler.lambda_handler(
        _event(
            "POST",
            f"/runs/{run.run_id}/recommendations/rec-1/reject",
            {"operator_id": "ops@empresa.com", "reason": "No aplica"},
            path_params={"runId": run.run_id, "recId": "rec-1"},
        ),
        None,
    )

    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["estado"] == "rechazada"


# --- POST /verify-evidence ------------------------------------------------

def test_post_verify_evidence_ok_200():
    handler, _, evidence_store, _ = _make_handler()
    run = _run()
    handler._repo.save_run(run)

    resp = handler.lambda_handler(
        _event("POST", f"/runs/{run.run_id}/verify-evidence", {}, path_params={"runId": run.run_id}),
        None,
    )

    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["integrity"] == "ok"
    assert body["sha256_stored"] == body["sha256_calculated"]
    assert evidence_store.sellado is not None


# --- POST /killswitch -----------------------------------------------------

def test_post_killswitch_200():
    handler, kill_switch, _, _ = _make_handler()

    resp = handler.lambda_handler(
        _event("POST", "/killswitch", {"operator_id": "ops@empresa.com", "reason": "Emergencia"}),
        None,
    )

    assert resp["statusCode"] == 200
    assert kill_switch.activado is True
    body = json.loads(resp["body"])
    assert body["killswitch"] == "activated"
    assert body["operator_id"] == "ops@empresa.com"


# --- GET /score -----------------------------------------------------------

def test_get_score_listo_200():
    handler, _, _, _ = _make_handler()
    run = _run(status=RunStatus.REATTACKING)
    handler._repo.save_run(run)
    handler._repo.save_tecnica(run.run_id, _tecnica(TecnicaID.T1530, Fase.INITIAL, "success", ["arn:s3"]))
    handler._repo.save_tecnica(run.run_id, _tecnica(TecnicaID.T1530, Fase.REATTACK, "blocked", []))
    run.recursos_tocados = ["arn:s3"]
    run.segundos_deteccion = 60.0
    handler._repo.save_run(run)
    CalcularPuntaje(handler._repo).ejecutar(run.run_id)

    resp = handler.lambda_handler(_event("GET", f"/runs/{run.run_id}/score"), None)

    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["score_before"] is not None
    assert body["score_after"] is not None
    assert body["delta"] is not None
    assert "breakdown" in body


def test_get_score_no_listo_422():
    handler, _, _, _ = _make_handler()
    run = _run(status=RunStatus.ATTACKING)
    handler._repo.save_run(run)

    resp = handler.lambda_handler(_event("GET", f"/runs/{run.run_id}/score"), None)

    assert resp["statusCode"] == 422
    assert json.loads(resp["body"])["error"] == "SCORE_NOT_READY"


# --- Endpoint no encontrado -----------------------------------------------

def test_endpoint_no_encontrado_404():
    handler, _, _, _ = _make_handler()

    resp = handler.lambda_handler(_event("GET", "/runs/r-1/otro"), None)

    assert resp["statusCode"] == 404


# --- CORS -----------------------------------------------------------------

def test_response_tiene_cors():
    handler, _, _, _ = _make_handler()
    run = _run()
    handler._repo.save_run(run)

    resp = handler.lambda_handler(_event("GET", f"/runs/{run.run_id}/status"), None)

    assert resp["headers"]["Access-Control-Allow-Origin"] == "*"
    assert resp["headers"]["Access-Control-Allow-Methods"] == "GET, POST, OPTIONS"


if __name__ == "__main__":
    import sys
    sys.exit(pytest.main([__file__, "-v"]))
