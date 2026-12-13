"""Tests para el caso de uso calcular_puntaje (G1, tarea 1.6)."""

from datetime import datetime, timezone, timedelta

import pytest

from src.application.calcular_puntaje import (
    CalcularPuntaje,
    CalcularPuntajeResult,
    PuntajeBreakdown,
)
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.entities.tecnica_ataque import (
    Fase,
    TecnicaAtaque,
    TecnicaID,
    TecnicaStatus,
)
from tests.unit import fakes


def _make_repo(run: Run | None = None) -> fakes.FakeRunRepository:
    repo = fakes.FakeRunRepository()
    if run is not None:
        repo.save_run(run)
    return repo


def _make_run(
    run_id: str = "r1",
    status: RunStatus = RunStatus.APPLYING,
    segundos_deteccion: float | None = 60.0,
    recursos_tocados: list[str] | None = None,
) -> Run:
    return Run(
        run_id=run_id,
        mode=RunMode.REPLAY,
        status=status,
        created_at=datetime.now(timezone.utc),
        segundos_deteccion=segundos_deteccion,
        recursos_tocados=recursos_tocados or [],
    )


def _make_tecnica(
    tecnica_id: TecnicaID,
    status: TecnicaStatus,
    fase: Fase,
    recursos: list[str] | None = None,
) -> TecnicaAtaque:
    return TecnicaAtaque(
        tecnica_id=tecnica_id,
        nombre=f"Técnica {tecnica_id}",
        descripcion="Descripción",
        status=status,
        fase=fase,
        recursos=recursos or [],
    )


def test_calcula_puntaje_sin_reattack():
    """Sin técnicas de reattack, solo hay score_before."""
    repo = _make_repo(_make_run())
    # Técnicas iniciales: 2 success, 1 blocked, 2 error
    tecnicas_initial = [
        _make_tecnica(TecnicaID.T1078_004, TecnicaStatus.SUCCESS, Fase.INITIAL),
        _make_tecnica(TecnicaID.T1087_004, TecnicaStatus.BLOCKED, Fase.INITIAL),
        _make_tecnica(TecnicaID.T1526, TecnicaStatus.DETECTED, Fase.INITIAL),
        _make_tecnica(TecnicaID.T1530, TecnicaStatus.ERROR, Fase.INITIAL),
        _make_tecnica(TecnicaID.IAM_ESCALATION, TecnicaStatus.SUCCESS, Fase.INITIAL),
    ]
    for t in tecnicas_initial:
        repo.save_tecnica("r1", t)

    use_case = CalcularPuntaje(repo)
    result = use_case.ejecutar("r1")

    assert result.score_before is not None
    assert result.score_after is None
    assert result.delta is None
    assert result.run.status == RunStatus.SCORING
    # Cobertura: 2 bloqueadas/detectadas de 5 = 40%
    assert result.breakdown.cobertura == 0.0  # No reattack techniques


def test_calcula_puntaje_con_reattack():
    """Con técnicas de reattack, calcula score_before y score_after."""
    repo = _make_repo(_make_run(recursos_tocados=["arn:aws:s3:::bucket-senuelo/obj1"]))

    # Initial: todas success (ninguna bloqueada)
    tecnicas_initial = [
        _make_tecnica(TecnicaID.T1078_004, TecnicaStatus.SUCCESS, Fase.INITIAL,
                      recursos=["arn:aws:s3:::bucket-senuelo/obj1"]),
        _make_tecnica(TecnicaID.T1087_004, TecnicaStatus.SUCCESS, Fase.INITIAL),
        _make_tecnica(TecnicaID.T1526, TecnicaStatus.SUCCESS, Fase.INITIAL),
        _make_tecnica(TecnicaID.T1530, TecnicaStatus.SUCCESS, Fase.INITIAL),
        _make_tecnica(TecnicaID.IAM_ESCALATION, TecnicaStatus.SUCCESS, Fase.INITIAL),
    ]
    for t in tecnicas_initial:
        repo.save_tecnica("r1", t)

    # Reattack: 3 blocked/detected (CUBRE aplicado), 2 success
    tecnicas_reattack = [
        _make_tecnica(TecnicaID.T1078_004, TecnicaStatus.BLOCKED, Fase.REATTACK),
        _make_tecnica(TecnicaID.T1087_004, TecnicaStatus.SUCCESS, Fase.REATTACK),
        _make_tecnica(TecnicaID.T1526, TecnicaStatus.BLOCKED, Fase.REATTACK),
        _make_tecnica(TecnicaID.T1530, TecnicaStatus.DETECTED, Fase.REATTACK),
        _make_tecnica(TecnicaID.IAM_ESCALATION, TecnicaStatus.SUCCESS, Fase.REATTACK),
    ]
    for t in tecnicas_reattack:
        repo.save_tecnica("r1", t)

    use_case = CalcularPuntaje(repo)
    result = use_case.ejecutar("r1")

    assert result.score_before is not None
    assert result.score_after is not None
    assert result.delta is not None
    assert result.score_after > result.score_before  # Mejoró con remediaciones
    # Cobertura after: 3 de 5 = 60%
    assert result.breakdown.cobertura == 60.0


def test_run_no_encontrado_lanza_error():
    """Si el run no existe, lanza RunNotFoundError."""
    repo = _make_repo()
    use_case = CalcularPuntaje(repo)
    with pytest.raises(Exception):
        use_case.ejecutar("inexistente")


def test_deteccion_con_segundos_deteccion():
    """La puntuación de detección usa segundos_deteccion del run."""
    run = _make_run(segundos_deteccion=30.0)  # 30s de 300s timeout = 0.9
    repo = _make_repo(run)
    use_case = CalcularPuntaje(repo, deteccion_timeout_seconds=300)

    tecnicas_initial = [
        _make_tecnica(TecnicaID.T1078_004, TecnicaStatus.SUCCESS, Fase.INITIAL),
    ]
    for t in tecnicas_initial:
        repo.save_tecnica("r1", t)

    result = use_case.ejecutar("r1")
    # deteccion = max(0, 1 - 30/300) * 100 = 90%
    assert result.breakdown.deteccion == 90.0


def test_deteccion_sin_segundos():
    """Sin segundos_deteccion, la puntuación de detección es 0."""
    run = _make_run(segundos_deteccion=None)
    repo = _make_repo(run)
    use_case = CalcularPuntaje(repo)

    tecnicas_initial = [
        _make_tecnica(TecnicaID.T1078_004, TecnicaStatus.SUCCESS, Fase.INITIAL),
    ]
    for t in tecnicas_initial:
        repo.save_tecnica("r1", t)

    result = use_case.ejecutar("r1")
    assert result.breakdown.deteccion == 0.0


def test_reduccion_sin_recursos():
    """Sin recursos tocados, la reducción es 0."""
    run = _make_run(recursos_tocados=[])
    repo = _make_repo(run)
    use_case = CalcularPuntaje(repo)

    tecnicas_initial = [
        _make_tecnica(TecnicaID.T1078_004, TecnicaStatus.SUCCESS, Fase.INITIAL),
    ]
    for t in tecnicas_initial:
        repo.save_tecnica("r1", t)

    result = use_case.ejecutar("r1")
    assert result.breakdown.reduccion == 0.0
