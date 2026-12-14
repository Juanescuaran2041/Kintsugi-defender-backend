"""Tests para el caso de uso ejecutar_ataque (G1, tarea 1.1)."""

import json
from datetime import datetime, timezone

import pytest

from src.application.ejecutar_ataque import EjecutarAtaque, EjecutarAtaqueResult
from src.domain.entities.decision import DecisionAtacante, DecisionAtacanteOrigen
from src.domain.entities.recomendacion import (
    AccionRemediacion,
    EstadoRecomendacion,
    NivelRiesgo,
    Recomendacion,
    TipoRecomendacion,
)
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.entities.tecnica_ataque import (
    CATALOGO,
    Fase,
    TecnicaAtaque,
    TecnicaID,
    TecnicaStatus,
)
from src.domain.ports.attack_tools_port import ResultadoTecnica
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


def json_valido(tecnica_id: str) -> str:
    return json.dumps({
        "observacion": f"Probando {tecnica_id}",
        "razonamiento": f"La técnica {tecnica_id} es viable",
        "tecnica": tecnica_id,
    })


def test_ejecuta_tecnicas_en_orden_catalogo_con_llm():
    """El LLM propone técnicas válidas y se ejecutan en orden del catálogo."""
    repo = _make_repo(_make_run())
    llm = fakes.FakeReasoningEngine(default=json_valido("T1078.004"))
    tools = fakes.FakeAttackToolsPort()
    kill = fakes.FakeKillSwitchPort(active=False)
    config = _make_config()

    use_case = EjecutarAtaque(repo, llm, tools, kill, config)
    result = use_case.ejecutar("r1", Fase.INITIAL)

    assert isinstance(result, EjecutarAtaqueResult)
    assert result.run.status == RunStatus.ATTACKING
    assert len(result.tecnicas_ejecutadas) >= 1
    assert result.tecnicas_ejecutadas[0].tecnica_id == TecnicaID.T1078_004
    assert result.tecnicas_ejecutadas[0].status == TecnicaStatus.SUCCESS
    assert len(result.decisiones) >= 1
    assert result.decisiones[0].aceptada is True


def test_llm_json_roto_usa_fallback():
    """Si el LLM devuelve JSON inválido, usa fallback (orden del catálogo)."""
    repo = _make_repo(_make_run())
    llm = fakes.FakeReasoningEngine(default="{esto no es json}")
    tools = fakes.FakeAttackToolsPort()
    kill = fakes.FakeKillSwitchPort(active=False)
    config = _make_config()

    use_case = EjecutarAtaque(repo, llm, tools, kill, config)
    result = use_case.ejecutar("r1", Fase.INITIAL)

    assert any(t.tecnica_id == TecnicaID.T1078_004 for t in result.tecnicas_ejecutadas)
    fallbacks = [d for d in result.decisiones if d.origen == DecisionAtacanteOrigen.FALLBACK]
    assert len(fallbacks) >= 1


def test_llm_lanza_excepcion_usa_fallback():
    """Si el LLM lanza excepción, usa fallback."""
    repo = _make_repo(_make_run())
    llm = fakes.FakeReasoningEngine(error=RuntimeError("Bedrock caído"))
    tools = fakes.FakeAttackToolsPort()
    kill = fakes.FakeKillSwitchPort(active=False)
    config = _make_config()

    use_case = EjecutarAtaque(repo, llm, tools, kill, config)
    result = use_case.ejecutar("r1", Fase.INITIAL)

    assert any(t.tecnica_id == TecnicaID.T1078_004 for t in result.tecnicas_ejecutadas)


def test_tecnica_fuera_de_catalogo_es_rechazada():
    """El LLM propone una técnica inexistente: se rechaza."""
    repo = _make_repo(_make_run())
    llm = fakes.FakeReasoningEngine(default=json_valido("T999.999"))
    tools = fakes.FakeAttackToolsPort()
    kill = fakes.FakeKillSwitchPort(active=False)
    config = _make_config()

    use_case = EjecutarAtaque(repo, llm, tools, kill, config)
    result = use_case.ejecutar("r1", Fase.INITIAL)

    rechazadas = [d for d in result.decisiones if d.aceptada is False]
    assert len(rechazadas) >= 1
    assert rechazadas[0].motivo_rechazo == "tecnica_no_en_catalogo"


def test_tecnica_repetida_en_fase_es_rechazada():
    """El LLM propone una técnica ya ejecutada en esta fase: se rechaza."""
    repo = _make_repo(_make_run())
    tecnica_previa = TecnicaAtaque(
        tecnica_id=TecnicaID.T1078_004,
        nombre="Clave IAM filtrada",
        descripcion="Usar la access key filtrada",
        status=TecnicaStatus.SUCCESS,
        fase=Fase.INITIAL,
    )
    repo.save_tecnica("r1", tecnica_previa)

    llm = fakes.FakeReasoningEngine(default=json_valido("T1078.004"))
    tools = fakes.FakeAttackToolsPort()
    kill = fakes.FakeKillSwitchPort(active=False)
    config = _make_config()

    use_case = EjecutarAtaque(repo, llm, tools, kill, config)
    result = use_case.ejecutar("r1", Fase.INITIAL)

    rechazadas = [d for d in result.decisiones if d.aceptada is False]
    assert any(d.motivo_rechazo == "ya_ejecutada_en_fase" for d in rechazadas)


def test_t1078004_debe_ir_primero():
    """En paso 1, si el LLM no propone T1078.004, se rechaza."""
    repo = _make_repo(_make_run())
    llm = fakes.FakeReasoningEngine(default=json_valido("T1526"))
    tools = fakes.FakeAttackToolsPort()
    kill = fakes.FakeKillSwitchPort(active=False)
    config = _make_config()

    use_case = EjecutarAtaque(repo, llm, tools, kill, config)
    result = use_case.ejecutar("r1", Fase.INITIAL)

    rechazadas = [d for d in result.decisiones if d.aceptada is False]
    assert any(d.motivo_rechazo == "t1078004_debe_ir_primero" for d in rechazadas)


def test_kill_switch_activo_lanza_error():
    """Si el kill switch está activo, no se ejecuta nada."""
    repo = _make_repo(_make_run())
    llm = fakes.FakeReasoningEngine(default=json_valido("T1078.004"))
    tools = fakes.FakeAttackToolsPort()
    kill = fakes.FakeKillSwitchPort(active=True)
    config = _make_config()

    use_case = EjecutarAtaque(repo, llm, tools, kill, config)
    with pytest.raises(KillSwitchActiveError):
        use_case.ejecutar("r1", Fase.INITIAL)


def test_limite_de_pasos_excedido():
    """Si se supera attacker_max_steps, lanza StepLimitExceededError."""
    repo = _make_repo(_make_run())
    llm = fakes.FakeReasoningEngine(default=json_valido("T1078.004"))
    tools = fakes.FakeAttackToolsPort()
    kill = fakes.FakeKillSwitchPort(active=False)
    config = Config.from_env({"ATTACKER_MAX_STEPS": "1", "MAX_TOKENS_PER_INVOKE": "4096"})

    use_case = EjecutarAtaque(repo, llm, tools, kill, config)
    with pytest.raises(StepLimitExceededError):
        use_case.ejecutar("r1", Fase.INITIAL)


def test_allowlist_violation_es_rechazada():
    """Si el ARN objetivo no está en la allowlist, se rechaza."""
    repo = _make_repo(_make_run())
    llm = fakes.FakeReasoningEngine(default=json_valido("T1078.004"))
    tools = fakes.FakeAttackToolsPort(denied_arns={"arn:aws:lab:::T1078.004"})
    kill = fakes.FakeKillSwitchPort(active=False)
    config = _make_config()

    use_case = EjecutarAtaque(repo, llm, tools, kill, config)
    result = use_case.ejecutar("r1", Fase.INITIAL)

    rechazadas = [d for d in result.decisiones if d.aceptada is False]
    assert any(d.motivo_rechazo == "not_in_allowlist" for d in rechazadas)


def test_cubre_en_reattack_solo_superpone_detected():
    """Una alarma aplicada convierte el éxito en "detected"."""
    repo = _make_repo(_make_run())

    repo.save_recomendacion(Recomendacion(
        rec_id="rec-1",
        run_id="r1",
        tipo=TipoRecomendacion.POLITICA_IAM,
        descripcion="Revocar clave",
        justificacion="Clave filtrada",
        evidencia_event_ids=["evt-1"],
        cambio_concreto="{}",
        nivel_riesgo=NivelRiesgo.CRITICO,
        accion=AccionRemediacion.ALARMA_CLAVE_FILTRADA,
        estado=EstadoRecomendacion.APLICADA,
    ))

    llm = fakes.FakeReasoningEngine(default=json_valido("T1078.004"))
    tools = fakes.FakeAttackToolsPort(
        results={TecnicaID.T1078_004: ResultadoTecnica(TecnicaStatus.SUCCESS)}
    )
    kill = fakes.FakeKillSwitchPort(active=False)
    config = _make_config()

    use_case = EjecutarAtaque(repo, llm, tools, kill, config)
    result = use_case.ejecutar("r1", Fase.REATTACK)

    tecnica = next(
        (t for t in result.tecnicas_ejecutadas if t.tecnica_id == TecnicaID.T1078_004),
        None,
    )
    assert tecnica is not None
    assert tecnica.status == TecnicaStatus.DETECTED


def test_cubre_en_reattack_no_inventa_bloqueos():
    """Si AWS dejó pasar la técnica, una remediación no la marca como bloqueada."""
    repo = _make_repo(_make_run())

    repo.save_recomendacion(Recomendacion(
        rec_id="rec-1",
        run_id="r1",
        tipo=TipoRecomendacion.POLITICA_IAM,
        descripcion="Revocar clave",
        justificacion="Clave filtrada",
        evidencia_event_ids=["evt-1"],
        cambio_concreto="{}",
        nivel_riesgo=NivelRiesgo.CRITICO,
        accion=AccionRemediacion.REVOCAR_CLAVE_FILTRADA,
        estado=EstadoRecomendacion.APLICADA,
    ))

    llm = fakes.FakeReasoningEngine(default=json_valido("T1078.004"))
    tools = fakes.FakeAttackToolsPort(
        results={TecnicaID.T1078_004: ResultadoTecnica(TecnicaStatus.SUCCESS)}
    )
    kill = fakes.FakeKillSwitchPort(active=False)
    config = _make_config()

    use_case = EjecutarAtaque(repo, llm, tools, kill, config)
    result = use_case.ejecutar("r1", Fase.REATTACK)

    tecnica = next(
        (t for t in result.tecnicas_ejecutadas if t.tecnica_id == TecnicaID.T1078_004),
        None,
    )
    assert tecnica is not None
    assert tecnica.status == TecnicaStatus.SUCCESS


def test_se_intentan_las_cinco_aunque_el_llm_repita():
    repo = _make_repo(_make_run())
    llm = fakes.FakeReasoningEngine(default=json_valido("T1078.004"))
    use_case = EjecutarAtaque(repo, llm, fakes.FakeAttackToolsPort(), fakes.FakeKillSwitchPort(active=False), _make_config())

    result = use_case.ejecutar("r1", Fase.INITIAL)

    assert {t.tecnica_id for t in result.tecnicas_ejecutadas} == set(TecnicaID)
    assert all(d.resultado for d in result.decisiones if d.aceptada)
    pasos = [d.paso for d in result.decisiones]
    assert pasos == sorted(set(pasos)) and pasos[-1] <= 10
