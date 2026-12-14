"""Tests para el caso de uso verificar_evidencia (G1, tarea 1.7)."""

from datetime import datetime, timezone

import pytest

from src.application.verificar_evidencia import (
    VerificarEvidencia,
    VerificarEvidenciaResult,
)
from src.domain.entities.evidencia import AccionCustodia
from src.domain.entities.run import Run, RunMode, RunStatus
from tests.unit import fakes


def _make_repo(run: Run | None = None) -> fakes.FakeRunRepository:
    repo = fakes.FakeRunRepository()
    if run is not None:
        repo.save_run(run)
    return repo


def _make_run(run_id: str = "r1", status: RunStatus = RunStatus.SCORING) -> Run:
    return Run(
        run_id=run_id,
        mode=RunMode.REPLAY,
        status=status,
        created_at=datetime.now(timezone.utc),
    )


def test_sella_y_verifica_evidencia_integridad_ok():
    """Sella evidencia, calcula SHA-256, integridad es 'ok'."""
    repo = _make_repo(_make_run())
    store = fakes.FakeEvidenceStore()
    use_case = VerificarEvidencia(repo, store)

    result = use_case.ejecutar("r1")

    assert isinstance(result, VerificarEvidenciaResult)
    assert result.integridad == "ok"
    assert result.sha256_stored == result.sha256_calculated
    assert len(result.sha256_stored) == 64  # SHA-256 hex

    # Verificar evidencia guardada en repo
    evidencia = repo.get_evidencia("r1")
    assert evidencia is not None
    assert evidencia.sha256 == result.sha256_stored
    assert evidencia.manifiesto_key is not None
    assert len(evidencia.archivos) > 0

    # Verificar custodia: SEALED y VERIFIED
    custody = repo.list_custody("r1")
    acciones = [c.action for c in custody]
    assert AccionCustodia.SEALED in acciones
    assert AccionCustodia.VERIFIED in acciones


def test_run_no_encontrado_lanza_error():
    """Si el run no existe, lanza RunNotFoundError."""
    repo = _make_repo()
    store = fakes.FakeEvidenceStore()
    use_case = VerificarEvidencia(repo, store)
    with pytest.raises(Exception):
        use_case.ejecutar("inexistente")


def test_evidencia_tiene_manifiesto_y_s3_key():
    """La evidencia tiene s3_key y manifiesto_key válidos."""
    repo = _make_repo(_make_run())
    store = fakes.FakeEvidenceStore()
    use_case = VerificarEvidencia(repo, store)

    result = use_case.ejecutar("r1")

    evidencia = repo.get_evidencia("r1")
    assert evidencia.s3_key.startswith("r1/")
    assert evidencia.manifiesto_key.startswith("r1/")
    assert "manifest" in evidencia.manifiesto_key


def test_custodia_sellado_y_verificado_orden():
    """La custodia registra SEALED primero, luego VERIFIED."""
    repo = _make_repo(_make_run())
    store = fakes.FakeEvidenceStore()
    use_case = VerificarEvidencia(repo, store)

    use_case.ejecutar("r1")

    custody = repo.list_custody("r1")
    sealed_idx = next(i for i, c in enumerate(custody) if c.action == AccionCustodia.SEALED)
    verificado_idx = next(i for i, c in enumerate(custody) if c.action == AccionCustodia.VERIFIED)
    assert sealed_idx < verificado_idx  # SEALED antes que VERIFIED


def test_detecta_evidencia_alterada_despues_de_sellar():
    repo = _make_repo(_make_run())
    store = fakes.FakeEvidenceStore()
    use_case = VerificarEvidencia(repo, store)
    sellada = use_case.ejecutar("r1", sellar=True)

    store.objects[sellada.evidencia.s3_key] = b"alterada"

    assert use_case.ejecutar("r1").integridad == "alterada"
