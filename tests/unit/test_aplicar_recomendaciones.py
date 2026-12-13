"""Tests para el caso de uso aplicar_recomendaciones (G1, tarea 1.5)."""

from datetime import datetime, timezone

import pytest

from src.application.aplicar_recomendaciones import (
    AplicarRecomendaciones,
    AplicarRecomendacionesResult,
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
from src.domain.ports.remediation_port import RemediationPort
from src.shared.exceptions import UnapprovedRecommendationError
from tests.unit import fakes


class FakeRemediationPort(RemediationPort):
    """Fake que registra las acciones aplicadas."""

    def __init__(self) -> None:
        self.aplicadas: list[tuple[AccionRemediacion, str]] = []
        self.reset_called = False

    def apply(self, accion: AccionRemediacion, run_id: str) -> None:
        self.aplicadas.append((accion, run_id))

    def reset(self) -> None:
        self.reset_called = True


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
    estado: EstadoRecomendacion = EstadoRecomendacion.APROBADA,
    accion: AccionRemediacion = AccionRemediacion.DENEGAR_LECTURA_SENUELO,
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
        accion=accion,
        estado=estado,
    )


def test_aplica_solo_recomendaciones_aprobadas():
    """Solo las recomendaciones APROBADA se aplican, las PENDIENTE no."""
    repo = _make_repo(_make_run())
    rec_aprobada = _make_recomendacion("rec-1", "r1", EstadoRecomendacion.APROBADA)
    rec_pendiente = _make_recomendacion("rec-2", "r1", EstadoRecomendacion.PENDIENTE)
    rec_rechazada = _make_recomendacion("rec-3", "r1", EstadoRecomendacion.RECHAZADA)
    repo.save_recomendacion(rec_aprobada)
    repo.save_recomendacion(rec_pendiente)
    repo.save_recomendacion(rec_rechazada)

    remediation = FakeRemediationPort()
    use_case = AplicarRecomendaciones(repo, remediation)

    result = use_case.ejecutar("r1")

    assert isinstance(result, AplicarRecomendacionesResult)
    assert result.aplicadas == ["rec-1"]
    assert len(remediation.aplicadas) == 1
    assert remediation.aplicadas[0] == (AccionRemediacion.DENEGAR_LECTURA_SENUELO, "r1")

    # Verificar estados
    guardada = repo.get_recomendacion("r1", "rec-1")
    assert guardada.estado == EstadoRecomendacion.APLICADA

    pendiente = repo.get_recomendacion("r1", "rec-2")
    assert pendiente.estado == EstadoRecomendacion.PENDIENTE

    rechazada = repo.get_recomendacion("r1", "rec-3")
    assert rechazada.estado == EstadoRecomendacion.RECHAZADA

    # Verificar custodia APPLIED
    custody = repo.list_custody("r1")
    applied = [c for c in custody if c.action == AccionCustodia.APPLIED]
    assert len(applied) == 1


def test_sin_aprobadas_lanza_error():
    """Si no hay recomendaciones aprobadas, lanza UnapprovedRecommendationError."""
    repo = _make_repo(_make_run())
    rec = _make_recomendacion("rec-1", "r1", EstadoRecomendacion.PENDIENTE)
    repo.save_recomendacion(rec)

    remediation = FakeRemediationPort()
    use_case = AplicarRecomendaciones(repo, remediation)

    with pytest.raises(UnapprovedRecommendationError):
        use_case.ejecutar("r1")

    # No se debió llamar al remediation port
    assert len(remediation.aplicadas) == 0


def test_run_no_encontrado_lanza_error():
    """Si el run no existe, lanza RunNotFoundError."""
    repo = _make_repo()
    remediation = FakeRemediationPort()
    use_case = AplicarRecomendaciones(repo, remediation)
    with pytest.raises(Exception):
        use_case.ejecutar("inexistente")


def test_run_pasa_a_reattacking():
    """Después de aplicar, el run pasa a REATTACKING."""
    repo = _make_repo(_make_run())
    rec = _make_recomendacion("rec-1", "r1", EstadoRecomendacion.APROBADA)
    repo.save_recomendacion(rec)

    remediation = FakeRemediationPort()
    use_case = AplicarRecomendaciones(repo, remediation)

    result = use_case.ejecutar("r1")

    assert result.run.status == RunStatus.REATTACKING


def test_multiple_aprobadas():
    """Se aplican múltiples recomendaciones aprobadas."""
    repo = _make_repo(_make_run())
    rec1 = _make_recomendacion("rec-1", "r1", EstadoRecomendacion.APROBADA, AccionRemediacion.REVOCAR_CLAVE_FILTRADA)
    rec2 = _make_recomendacion("rec-2", "r1", EstadoRecomendacion.APROBADA, AccionRemediacion.ALARMA_ESCALADA)
    repo.save_recomendacion(rec1)
    repo.save_recomendacion(rec2)

    remediation = FakeRemediationPort()
    use_case = AplicarRecomendaciones(repo, remediation)

    result = use_case.ejecutar("r1")

    assert set(result.aplicadas) == {"rec-1", "rec-2"}
    assert len(remediation.aplicadas) == 2
    assert (AccionRemediacion.REVOCAR_CLAVE_FILTRADA, "r1") in remediation.aplicadas
    assert (AccionRemediacion.ALARMA_ESCALADA, "r1") in remediation.aplicadas
