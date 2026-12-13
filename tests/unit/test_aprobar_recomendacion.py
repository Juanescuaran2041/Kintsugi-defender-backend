"""Tests para el caso de uso aprobar_recomendacion (G1, tarea 1.4)."""

from datetime import datetime, timezone

import pytest

from src.application.aprobar_recomendacion import (
    AprobarRecomendacion,
    AprobarRecomendacionResult,
    RecomendacionYaDecididaError,
    RecomendacionNoEncontradaError,
)
from src.domain.entities.evidencia import AccionCustodia
from src.domain.entities.recomendacion import (
    AccionRemediacion,
    EstadoRecomendacion,
    NivelRiesgo,
    Recomendacion,
    TipoRecomendacion,
)
from src.domain.entities.run import Run, RunMode, RunStatus
from tests.unit import fakes


def _make_repo(run: Run | None = None) -> fakes.FakeRunRepository:
    repo = fakes.FakeRunRepository()
    if run is not None:
        repo.save_run(run)
    return repo


def _make_run(run_id: str = "r1", status: RunStatus = RunStatus.AWAITING_APPROVAL) -> Run:
    return Run(
        run_id=run_id,
        mode=RunMode.REPLAY,
        status=status,
        created_at=datetime.now(timezone.utc),
    )


def _make_recomendacion(
    rec_id: str = "rec-1",
    run_id: str = "r1",
    estado: EstadoRecomendacion = EstadoRecomendacion.PENDIENTE,
) -> Recomendacion:
    return Recomendacion(
        rec_id=rec_id,
        run_id=run_id,
        tipo=TipoRecomendacion.POLITICA_IAM,
        descripcion="Denegar lectura bucket señuelo",
        justificacion="Clave filtrada leyó objeto",
        evidencia_event_ids=["evt-1"],
        cambio_concreto='{"Effect": "Deny", "Action": "s3:GetObject"}',
        nivel_riesgo=NivelRiesgo.CRITICO,
        accion=AccionRemediacion.DENEGAR_LECTURA_SENUELO,
        estado=estado,
    )


def test_aprobar_recomendacion_pendiente():
    """Aprueba una recomendación pendiente y registra custodia."""
    repo = _make_repo(_make_run())
    rec = _make_recomendacion("rec-1", "r1", EstadoRecomendacion.PENDIENTE)
    repo.save_recomendacion(rec)

    use_case = AprobarRecomendacion(repo)
    result = use_case.aprobar("r1", "rec-1", "operador-1")

    assert isinstance(result, AprobarRecomendacionResult)
    assert result.rec_id == "rec-1"
    assert result.estado == EstadoRecomendacion.APROBADA
    assert result.operador_id == "operador-1"
    assert result.todas_decididas is True  # solo hay una recomendación

    # Verificar custodia
    custody = repo.list_custody("r1")
    assert len(custody) == 1
    assert custody[0].action == AccionCustodia.APPROVED

    # Verificar recomendación guardada
    guardada = repo.get_recomendacion("r1", "rec-1")
    assert guardada.estado == EstadoRecomendacion.APROBADA
    assert guardada.operador_id == "operador-1"


def test_rechazar_recomendacion_pendiente():
    """Rechaza una recomendación pendiente con motivo."""
    repo = _make_repo(_make_run())
    rec = _make_recomendacion("rec-1", "r1", EstadoRecomendacion.PENDIENTE)
    repo.save_recomendacion(rec)

    use_case = AprobarRecomendacion(repo)
    result = use_case.rechazar("r1", "rec-1", "operador-1", motivo="Demasiado riesgoso")

    assert result.estado == EstadoRecomendacion.RECHAZADA
    assert result.todas_decididas is True

    guardada = repo.get_recomendacion("r1", "rec-1")
    assert guardada.motivo_rechazo == "Demasiado riesgoso"

    custody = repo.list_custody("r1")
    assert custody[0].action == AccionCustodia.REJECTED


def test_run_no_encontrado_lanza_error():
    """Si el run no existe, lanza RunNotFoundError."""
    repo = _make_repo()
    use_case = AprobarRecomendacion(repo)
    with pytest.raises(Exception):
        use_case.aprobar("inexistente", "rec-1", "op")


def test_recomendacion_no_encontrada_lanza_error():
    """Si la recomendación no existe, lanza RecomendacionNoEncontradaError."""
    repo = _make_repo(_make_run())
    use_case = AprobarRecomendacion(repo)
    with pytest.raises(RecomendacionNoEncontradaError):
        use_case.aprobar("r1", "rec-inexistente", "op")


def test_recomendacion_ya_decidida_no_se_puede_modificar():
    """Una recomendación ya aprobada no se puede aprobar de nuevo."""
    repo = _make_repo(_make_run())
    rec = _make_recomendacion("rec-1", "r1", EstadoRecomendacion.APROBADA)
    repo.save_recomendacion(rec)

    use_case = AprobarRecomendacion(repo)
    with pytest.raises(RecomendacionYaDecididaError):
        use_case.aprobar("r1", "rec-1", "op")

    with pytest.raises(RecomendacionYaDecididaError):
        use_case.rechazar("r1", "rec-1", "op")


def test_todas_decididas_cuando_ultima_se_decide():
    """Cuando se decide la última recomendación pendiente, todas_decididas=True."""
    repo = _make_repo(_make_run())
    rec1 = _make_recomendacion("rec-1", "r1", EstadoRecomendacion.PENDIENTE)
    rec2 = _make_recomendacion("rec-2", "r1", EstadoRecomendacion.PENDIENTE)
    repo.save_recomendacion(rec1)
    repo.save_recomendacion(rec2)

    use_case = AprobarRecomendacion(repo)

    # Decidir la primera: todavía hay una pendiente
    result1 = use_case.aprobar("r1", "rec-1", "op")
    assert result1.todas_decididas is False

    # Decidir la segunda: ahora todas están decididas
    result2 = use_case.aprobar("r1", "rec-2", "op")
    assert result2.todas_decididas is True

    # El run pasó a APPLYING
    run = repo.get_run("r1")
    assert run.status == RunStatus.APPLYING


def test_multiple_custodia_entries():
    """Cada decisión añade una entrada de custodia."""
    repo = _make_repo(_make_run())
    rec = _make_recomendacion("rec-1", "r1", EstadoRecomendacion.PENDIENTE)
    repo.save_recomendacion(rec)

    use_case = AprobarRecomendacion(repo)
    use_case.aprobar("r1", "rec-1", "op-1")
    # No se puede aprobar dos veces, pero se puede rechazar otra recomendación
    rec2 = _make_recomendacion("rec-2", "r1", EstadoRecomendacion.PENDIENTE)
    repo.save_recomendacion(rec2)
    use_case.rechazar("r1", "rec-2", "op-2", motivo="No aplica")

    custody = repo.list_custody("r1")
    assert len(custody) == 2
    assert custody[0].action == AccionCustodia.APPROVED
    assert custody[1].action == AccionCustodia.REJECTED
