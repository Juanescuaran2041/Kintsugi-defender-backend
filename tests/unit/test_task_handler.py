"""Tests para TaskHandler (G4, tarea 4.2) con fakes de todos los puertos."""

import json
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

from src.adapters.inbound.task_handler import TaskHandler
from src.application.ejecutar_ataque import ResultadoTecnica  # noqa: F401
from src.domain.entities.decision import DecisionAtacante, DecisionAtacanteOrigen
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.entities.tecnica_ataque import (
    Fase,
    TecnicaAtaque,
    TecnicaID,
    TecnicaStatus,
)
from src.domain.ports.log_query_port import ResultadoConsulta
from src.shared.config import Config
from tests.unit.fakes.fake_run_repository import FakeRunRepository


class _FakeKillSwitch:
    def __init__(self, activo=False) -> None:
        self.activo = activo
        self.desactivado = False

    def is_active(self) -> bool:
        return self.activo

    def activate(self) -> None:
        self.activo = True

    def deactivate(self) -> None:
        self.desactivado = True
        self.activo = False


class _FakeReasoning:
    def __init__(self, debe_fallar: bool = False) -> None:
        self.debe_fallar = debe_fallar
        self.llamadas = 0

    def invoke(self, system_prompt: str, user_message: str, max_tokens: int) -> str:
        self.llamadas += 1
        if self.debe_fallar:
            raise RuntimeError("Bedrock caido")
        return '{"tecnica": "T1078.004", "observacion": "obs", "razonamiento": "raz"}'


class _FakeAttackTools:
    def __init__(self) -> None:
        self.ejecutadas = []

    def target_arn(self, tecnica_id: TecnicaID) -> str:
        return f"arn:aws:{tecnica_id.value}"

    def validate_target_arn(self, arn: str) -> bool:
        return True

    def execute(self, tecnica_id: TecnicaID):
        self.ejecutadas.append(tecnica_id)
        from src.domain.ports.attack_tools_port import ResultadoTecnica

        return ResultadoTecnica(TecnicaStatus.SUCCESS, recursos=[self.target_arn(tecnica_id)])


class _FakeLogQuery:
    def query_cloudtrail(self, run_id, start_time, end_time, timeout_seconds):
        return ResultadoConsulta([], timeout_expirado=False)

    def query_replay_dataset(self, s3_path: str):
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


def test_init_run_crea_run_y_desactiva_killswitch():
    handler, kill_switch, _, _, _, _ = _make_handler(kill_switch_activo=True)

    resp = handler.lambda_handler(
        {"action": "init_run", "run_id": "r-nuevo", "mode": "replay"}, None
    )

    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["run_id"] == "r-nuevo"
    assert body["status"] == "pending"
    assert body["mode"] == "replay"
    assert "task_token" in body and len(body["task_token"]) > 0
    assert kill_switch.desactivado is True

    run = handler._repo.get_run("r-nuevo")
    assert run is not None
    assert run.status == RunStatus.PENDING
    assert run.task_token == body["task_token"]


def test_check_killswitch_retorna_estado():
    handler, kill_switch, _, _, _, _ = _make_handler(kill_switch_activo=True)
    handler._repo.save_run(_run())

    resp = handler.lambda_handler(
        {"action": "check_killswitch", "run_id": "r-1"}, None
    )

    assert resp["statusCode"] == 200
    assert json.loads(resp["body"])["active"] is True


def test_wait_approval_guarda_token_y_estado():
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


def test_mark_interrupted_cambia_estado():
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


def test_accion_desconocida_400():
    handler, _, _, _, _, _ = _make_handler()

    resp = handler.lambda_handler({"action": "no_existe"}, None)

    assert resp["statusCode"] == 400
    assert json.loads(resp["body"])["error"] == "VALIDATION_ERROR"


def test_run_no_encontrado_404():
    handler, _, _, _, _, _ = _make_handler()

    resp = handler.lambda_handler(
        {"action": "check_killswitch", "run_id": "inexistente"}, None
    )

    assert resp["statusCode"] == 404


def test_execute_attack_con_fallback_ejecuta_tecnicas():
    handler, _, reasoning, attack_tools, _, _ = _make_handler(reasoning_falla=True)
    handler._repo.save_run(_run())

    resp = handler.lambda_handler(
        {"action": "execute_attack", "run_id": "r-1", "fase": "initial"}, None
    )

    assert resp["statusCode"] == 200
    # Fallback ejecuta las 5 tecnicas del catalogo.
    assert len(attack_tools.ejecutadas) == 5
    assert attack_tools.ejecutadas[0] == TecnicaID.T1078_004
    assert reasoning.llamadas == 5  # una por cada tecnica

    tecnicas = handler._repo.list_tecnicas("r-1", Fase.INITIAL)
    assert len(tecnicas) == 5
    assert all(t.status == TecnicaStatus.SUCCESS for t in tecnicas)


def test_score_llama_calcular_puntaje():
    handler, _, _, _, _, _ = _make_handler()
    run = _run(status=RunStatus.REATTACKING)
    handler._repo.save_run(run)

    handler._repo.save_tecnica(
        "r-1",
        TecnicaAtaque(
            tecnica_id=TecnicaID.T1530,
            nombre="T1530",
            descripcion="Desc",
            status=TecnicaStatus.SUCCESS,
            fase=Fase.INITIAL,
            recursos=["arn:s3"],
        ),
    )
    handler._repo.save_tecnica(
        "r-1",
        TecnicaAtaque(
            tecnica_id=TecnicaID.T1530,
            nombre="T1530",
            descripcion="Desc",
            status=TecnicaStatus.BLOCKED,
            fase=Fase.REATTACK,
        ),
    )
    run.recursos_tocados = ["arn:s3"]
    run.segundos_deteccion = 60.0
    handler._repo.save_run(run)

    resp = handler.lambda_handler({"action": "score", "run_id": "r-1"}, None)

    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["score_before"] is not None
    assert body["score_after"] is not None
    assert body["delta"] is not None


def test_apply_sin_aprobadas_lanza_400():
    handler, _, _, _, _, _ = _make_handler()
    handler._repo.save_run(_run())

    resp = handler.lambda_handler({"action": "apply", "run_id": "r-1"}, None)

    assert resp["statusCode"] == 400
    assert json.loads(resp["body"])["error"] == "VALIDATION_ERROR"


def test_seal_retorna_integridad():
    handler, _, _, _, _, evidence_store = _make_handler()
    handler._repo.save_run(_run())

    resp = handler.lambda_handler({"action": "seal", "run_id": "r-1"}, None)

    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["integridad"] == "ok"
    assert evidence_store.sellado is not None


def test_recommend_con_llm_falla_retorna_lista_vacia():
    handler, _, reasoning, _, _, _ = _make_handler(reasoning_falla=True)
    handler._repo.save_run(_run())

    resp = handler.lambda_handler({"action": "recommend", "run_id": "r-1"}, None)

    assert resp["statusCode"] == 200
    assert reasoning.llamadas == 1


def test_investigate_con_llm_falla_no_cadena():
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
    assert reasoning.llamadas >= 1


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main([__file__, "-v"]))
