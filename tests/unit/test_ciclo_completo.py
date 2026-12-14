"""Test de ciclo completo en memoria (G4, tarea 4.3).

Integra api_handler + task_handler con fakes, simulando el flujo Purple Team
de POST /runs hasta el puntaje, sin tocar AWS real.
"""

import json
from datetime import datetime, timezone

import pytest

from src.adapters.inbound.api_handler import ApiHandler
from src.adapters.inbound.task_handler import TaskHandler
from src.domain.entities.decision import DecisionAtacanteOrigen
from src.domain.entities.recomendacion import (
    AccionRemediacion,
    EstadoRecomendacion,
    NivelRiesgo,
    Recomendacion,
    TipoRecomendacion,
)
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.entities.tecnica_ataque import Fase, TecnicaID
from src.shared.config import Config
from tests.unit.fakes.fake_run_repository import FakeRunRepository


class _FakeKillSwitch:
    def __init__(self) -> None:
        self.activo = False
        self.desactivado = False

    def is_active(self) -> bool:
        return self.activo

    def activate(self) -> None:
        self.activo = True

    def deactivate(self) -> None:
        self.desactivado = True
        self.activo = False


class _FakeReasoning:
    """Retorna recomendación válida para generar_recomendacion; falla para el resto."""

    def __init__(self) -> None:
        self.llamadas = 0

    def invoke(self, system_prompt: str, user_message: str, max_tokens: int) -> str:
        self.llamadas += 1
        if "analista de seguridad" in system_prompt:
            return json.dumps(
                {
                    "recomendaciones": [
                        {
                            "tipo": "politica_iam",
                            "descripcion": "Revocar access key filtrada",
                            "justificacion": "T1530 leyo objeto senuelo",
                            "evidencia_event_ids": ["evt-1"],
                            "cambio_concreto": "{}",
                            "nivel_riesgo": "alto",
                            "accion": "revocar_clave_filtrada",
                        }
                    ]
                }
            )
        # ejecutar_ataque e investigar_incidente: LLM caído → fallback.
        raise RuntimeError("Bedrock caído")


class _FakeAttackTools:
    def target_arn(self, tecnica_id: TecnicaID) -> str:
        return f"arn:aws:{tecnica_id.value}"

    def validate_target_arn(self, arn: str) -> bool:
        return True

    def execute(self, tecnica_id: TecnicaID):
        from src.domain.ports.attack_tools_port import ResultadoTecnica
        from src.domain.entities.tecnica_ataque import TecnicaStatus

        return ResultadoTecnica(
            TecnicaStatus.SUCCESS,
            recursos=[self.target_arn(tecnica_id)],
        )


class _FakeLogQuery:
    def query_cloudtrail(self, run_id, start_time, end_time, timeout_seconds):
        from src.domain.ports.log_query_port import ResultadoConsulta

        return ResultadoConsulta([], timeout_expirado=False)

    def query_replay_dataset(self, s3_path: str):
        from src.domain.ports.log_query_port import ResultadoConsulta

        return ResultadoConsulta([], timeout_expirado=False)


class _FakeRemediation:
    def __init__(self) -> None:
        self.aplicadas = []

    def apply(self, accion, run_id: str) -> None:
        self.aplicadas.append((accion.value, run_id))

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


def _start_execution_calls():
    calls = []

    def start_execution(input_data: dict) -> str:
        calls.append(input_data)
        return "arn:aws:states:us-east-1:123456789:execution:KintsugiWorkflow:test"

    return start_execution, calls


def _validate_token(token_valido="token-operador"):
    def validate(token):
        return token == token_valido

    return validate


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


def test_ciclo_completo_desde_post_runs_hasta_puntaje():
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

    api = ApiHandler(
        repo, kill_switch, evidence_store, start_execution, validate_token,
        reasoning, log_query, remediation,
    )
    task = TaskHandler(
        repo, kill_switch, config, reasoning, attack_tools, log_query, remediation, evidence_store
    )

    # 1. POST /runs → crea el run e inicia Step Functions (202)
    resp = api.lambda_handler(_event("POST", "/runs", {"mode": "live"}), None)
    assert resp["statusCode"] == 202
    body = json.loads(resp["body"])
    run_id = body["run_id"]
    assert body["status"] == "pending"
    assert len(start_calls) == 1

    # 2. task init_run → reinicia kill switch, genera token
    resp = task.lambda_handler(
        {"action": "init_run", "run_id": run_id, "mode": "live"}, None
    )
    assert resp["statusCode"] == 200
    assert kill_switch.desactivado is True

    # 3. task execute_attack (initial) → fallback ejecuta técnicas
    resp = task.lambda_handler(
        {"action": "execute_attack", "run_id": run_id, "fase": "initial"}, None
    )
    assert resp["statusCode"] == 200
    tecnicas_initial = repo.list_tecnicas(run_id, Fase.INITIAL)
    assert len(tecnicas_initial) == 5

    # 4. task investigate → fallback (LLM caído), no cadena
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

    # 5. task recommend → LLM retorna 1 recomendación válida
    resp = task.lambda_handler({"action": "recommend", "run_id": run_id}, None)
    assert resp["statusCode"] == 200
    recoms = repo.list_recomendaciones(run_id)
    assert len(recoms) == 1
    rec_id = recoms[0].rec_id

    # 6. api_handler POST /approve → aprueba la recomendación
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

    # 7. task apply → aplica la recomendación aprobada
    resp = task.lambda_handler({"action": "apply", "run_id": run_id}, None)
    assert resp["statusCode"] == 200
    assert len(remediation.aplicadas) == 1
    assert remediation.aplicadas[0][0] == "revocar_clave_filtrada"

    # 8. task reattack → ejecuta técnicas en fase reattack
    resp = task.lambda_handler(
        {"action": "reattack", "run_id": run_id, "fase": "reattack"}, None
    )
    assert resp["statusCode"] == 200
    tecnicas_reattack = repo.list_tecnicas(run_id, Fase.REATTACK)
    assert len(tecnicas_reattack) == 5

    # 9. task score → calcula puntaje antes/despues
    resp = task.lambda_handler({"action": "score", "run_id": run_id}, None)
    assert resp["statusCode"] == 200
    score_body = json.loads(resp["body"])
    assert score_body["score_before"] is not None
    assert score_body["score_after"] is not None
    assert score_body["delta"] is not None

    # 10. task seal → sella evidencia
    resp = task.lambda_handler({"action": "seal", "run_id": run_id}, None)
    assert resp["statusCode"] == 200
    assert evidence_store.sellado is not None

    # 11. api_handler GET /status → estado final con tecnicas y decisiones
    resp = api.lambda_handler(_event("GET", f"/runs/{run_id}/status"), None)
    assert resp["statusCode"] == 200
    status_body = json.loads(resp["body"])
    assert status_body["run_id"] == run_id
    assert status_body["status"] == "completed"
    assert len(status_body["tecnicas"]) == 5

    # 12. api_handler GET /score → puntaje
    resp = api.lambda_handler(_event("GET", f"/runs/{run_id}/score"), None)
    assert resp["statusCode"] == 200
    score_body2 = json.loads(resp["body"])
    assert score_body2["score_before"] is not None
    assert score_body2["score_after"] is not None

    # Verificar que el reasoning se usó para recommend (1 llamada).
    assert reasoning.llamadas >= 1


if __name__ == "__main__":
    import sys
    sys.exit(pytest.main([__file__, "-v"]))
