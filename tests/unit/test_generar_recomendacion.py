"""Tests para el caso de uso generar_recomendacion (G1, tarea 1.3)."""

from datetime import datetime, timezone

import pytest

from src.application.generar_recomendacion import GenerarRecomendacion, GenerarRecomendacionResult
from src.domain.entities.decision import Veredicto, VeredictoResultado
from src.domain.entities.hallazgo import Hallazgo
from src.domain.entities.recomendacion import (
    AccionRemediacion,
    EstadoRecomendacion,
    NivelRiesgo,
    Recomendacion,
    TipoRecomendacion,
)
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.ports.run_repository import RunRepository
from tests.unit import fakes


def _make_repo(run: Run | None = None) -> fakes.FakeRunRepository:
    repo = fakes.FakeRunRepository()
    if run is not None:
        repo.save_run(run)
    return repo


def _make_run(run_id: str = "r1", status: RunStatus = RunStatus.INVESTIGATING) -> Run:
    return Run(
        run_id=run_id,
        mode=RunMode.REPLAY,
        status=status,
        created_at=datetime.now(timezone.utc),
    )


def _make_hallazgo(
    hallazgo_id: str = "hal-1",
    run_id: str = "r1",
    event_id: str = "evt-1",
    tecnica_mitre: str = "T1078.004",
    source_ip: str = "203.0.113.42",
) -> Hallazgo:
    return Hallazgo(
        hallazgo_id=hallazgo_id,
        run_id=run_id,
        event_id=event_id,
        timestamp=datetime.now(timezone.utc),
        event_name="GetCallerIdentity",
        source_ip=source_ip,
        user_agent="aws-sdk-python/1.34.0",
        tecnica_mitre=tecnica_mitre,
        descripcion="Clave IAM filtrada usada",
        access_key_id="AKIAEXAMPLE",
        recursos=["arn:aws:s3:::bucket-senuelo/obj1"],
    )


def _make_llm(respuesta: str) -> fakes.FakeReasoningEngine:
    return fakes.FakeReasoningEngine(default=respuesta)


def _recomendaciones_json(lista: list[dict]) -> str:
    import json
    return json.dumps({"recomendaciones": lista})


def test_genera_recomendaciones_validas_ordenadas_por_riesgo():
    """El LLM devuelve recomendaciones válidas, se ordenan por riesgo."""
    repo = _make_repo(_make_run())
    hallazgo = _make_hallazgo()
    repo.save_hallazgo(hallazgo)

    respuesta = _recomendaciones_json([
        {
            "tipo": "alarma",
            "descripcion": "Alarma de bajo riesgo",
            "justificacion": "Solo es informativo",
            "evidencia_event_ids": ["evt-1"],
            "cambio_concreto": '{"EventName": "AttachUserPolicy"}',
            "nivel_riesgo": "bajo",
            "accion": "alarma_escalada",
        },
        {
            "tipo": "politica_iam",
            "descripcion": "Denegar lectura bucket",
            "justificacion": "Clave filtrada leyó objeto",
            "evidencia_event_ids": ["evt-1"],
            "cambio_concreto": '{"Effect": "Deny", "Action": "s3:GetObject"}',
            "nivel_riesgo": "critico",
            "accion": "denegar_lectura_senuelo",
        },
    ])
    llm = _make_llm(respuesta)
    use_case = GenerarRecomendacion(repo, llm)

    result = use_case.ejecutar("r1")

    assert isinstance(result, GenerarRecomendacionResult)
    assert len(result.recomendaciones) == 2
    # Ordenadas por riesgo: critico primero, bajo después
    assert result.recomendaciones[0].nivel_riesgo == NivelRiesgo.CRITICO
    assert result.recomendaciones[1].nivel_riesgo == NivelRiesgo.BAJO
    assert result.recomendaciones[0].accion == AccionRemediacion.DENEGAR_LECTURA_SENUELO
    assert result.recomendaciones[1].accion == AccionRemediacion.ALARMA_ESCALADA
    assert result.run.status == RunStatus.INVESTIGATING

    # Verificar que se guardaron en el repo
    guardadas = repo.list_recomendaciones("r1")
    assert len(guardadas) == 2


def test_run_no_encontrado_lanza_error():
    """Si el run no existe, lanza RunNotFoundError."""
    repo = _make_repo()
    llm = _make_llm("{}")
    use_case = GenerarRecomendacion(repo, llm)
    with pytest.raises(Exception):
        use_case.ejecutar("inexistente")


def test_llm_fallo_usa_el_catalogo():
    """Sin modelo, las recomendaciones salen del catálogo: el flujo no se queda sin qué aprobar."""
    repo = _make_repo(_make_run())
    llm = fakes.FakeReasoningEngine(error=RuntimeError("LLM caído"))
    use_case = GenerarRecomendacion(repo, llm)

    result = use_case.ejecutar("r1")

    assert result.recomendaciones
    assert all(r.justificacion.startswith("Regla del catálogo") for r in result.recomendaciones)


def test_recomendacion_tipo_invalido_es_rechazada():
    """Una recomendación con tipo no válido se descarta."""
    repo = _make_repo(_make_run())
    respuesta = _recomendaciones_json([
        {
            "tipo": "tipo_inexistente",
            "descripcion": "Test",
            "justificacion": "Test",
            "evidencia_event_ids": [],
            "cambio_concreto": "{}",
            "nivel_riesgo": "medio",
            "accion": "alarma_escalada",
        },
        {
            "tipo": "politica_iam",
            "descripcion": "Válida",
            "justificacion": "Test",
            "evidencia_event_ids": [],
            "cambio_concreto": "{}",
            "nivel_riesgo": "medio",
            "accion": "alarma_escalada",
        },
    ])
    llm = _make_llm(respuesta)
    use_case = GenerarRecomendacion(repo, llm)

    result = use_case.ejecutar("r1")

    assert len(result.recomendaciones) == 1
    # El tipo sale del catálogo, no del modelo.
    assert result.recomendaciones[0].tipo == TipoRecomendacion.ALARMA


def test_recomendacion_accion_invalida_es_rechazada():
    """Una recomendación con acción no válida se descarta."""
    repo = _make_repo(_make_run())
    respuesta = _recomendaciones_json([
        {
            "tipo": "politica_iam",
            "descripcion": "Test",
            "justificacion": "Test",
            "evidencia_event_ids": [],
            "cambio_concreto": "{}",
            "nivel_riesgo": "medio",
            "accion": "accion_inexistente",
        },
    ])
    llm = _make_llm(respuesta)
    use_case = GenerarRecomendacion(repo, llm)

    result = use_case.ejecutar("r1")

    assert result.recomendaciones
    assert all(r.justificacion.startswith("Regla del catálogo") for r in result.recomendaciones)


def test_recomendacion_nivel_invalido_es_rechazada():
    """Una recomendación con nivel de riesgo no válido se descarta."""
    repo = _make_repo(_make_run())
    respuesta = _recomendaciones_json([
        {
            "tipo": "politica_iam",
            "descripcion": "Test",
            "justificacion": "Test",
            "evidencia_event_ids": [],
            "cambio_concreto": "{}",
            "nivel_riesgo": "nivel_inexistente",
            "accion": "alarma_escalada",
        },
    ])
    llm = _make_llm(respuesta)
    use_case = GenerarRecomendacion(repo, llm)

    result = use_case.ejecutar("r1")

    assert result.recomendaciones
    assert all(r.justificacion.startswith("Regla del catálogo") for r in result.recomendaciones)


def test_maximo_5_recomendaciones():
    """El LLM puede devolver más de 5, pero solo se toman las primeras 5."""
    repo = _make_repo(_make_run())
    recs = []
    for i, accion in enumerate([a.value for a in AccionRemediacion] * 2):
        recs.append({
            "tipo": "alarma",
            "descripcion": f"Rec {i}",
            "justificacion": "Test",
            "evidencia_event_ids": [],
            "cambio_concreto": "{}",
            "nivel_riesgo": "medio",
            "accion": accion,
        })
    respuesta = _recomendaciones_json(recs)
    llm = _make_llm(respuesta)
    use_case = GenerarRecomendacion(repo, llm)

    result = use_case.ejecutar("r1")

    assert len({r.accion for r in result.recomendaciones}) == 5
    assert len(result.recomendaciones) == 5
    assert not any(r.descripcion.startswith("Rec ") for r in result.recomendaciones)


def test_veredicto_se_incluye_en_llamada():
    """El veredicto del run se incluye en el contexto del LLM."""
    repo = _make_repo(_make_run())
    hallazgo = _make_hallazgo()
    repo.save_hallazgo(hallazgo)

    # Configurar veredicto en el run
    run = repo.get_run("r1")
    run.veredicto = Veredicto(
        resultado=VeredictoResultado.COMPROMISO_CONFIRMADO,
        severidad="critico",
        resumen="Compromiso confirmado",
        tecnicas=["T1078.004"],
        evidencia_event_ids=["evt-1"],
    )
    repo.save_run(run)

    llm = _make_llm(_recomendaciones_json([
        {
            "tipo": "politica_iam",
            "descripcion": "Revocar clave",
            "justificacion": "Compromiso confirmado",
            "evidencia_event_ids": ["evt-1"],
            "cambio_concreto": '{"Effect": "Deny"}',
            "nivel_riesgo": "critico",
            "accion": "revocar_clave_filtrada",
        },
    ]))
    use_case = GenerarRecomendacion(repo, llm)

    result = use_case.ejecutar("r1")

    assert len(result.recomendaciones) == 1
    assert result.recomendaciones[0].accion == AccionRemediacion.REVOCAR_CLAVE_FILTRADA
