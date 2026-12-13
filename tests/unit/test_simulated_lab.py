"""Tests para SimulatedLab (G2, tarea 2.3)."""

from unittest.mock import MagicMock

import pytest

from src.adapters.outbound.simulated_lab import SimulatedLab
from src.domain.entities.recomendacion import (
    AccionRemediacion,
    EstadoRecomendacion,
    NivelRiesgo,
    Recomendacion,
    TipoRecomendacion,
)
from src.domain.entities.tecnica_ataque import TecnicaID, TecnicaStatus
from src.domain.ports.attack_tools_port import ResultadoTecnica
from src.shared.config import Config


def _make_config() -> Config:
    return Config.from_env({"SIMULATED_LAB": "1"})


def _make_repo_with_recomendaciones(
    aplicadas: list[AccionRemediacion],
) -> MagicMock:
    """Crea un FakeRunRepository mock con recomendaciones aplicadas."""
    repo = MagicMock()
    recs = []
    for i, accion in enumerate(aplicadas):
        recs.append(
            Recomendacion(
                rec_id=f"rec-{i + 1}",
                run_id="r1",
                tipo=TipoRecomendacion.POLITICA_IAM,
                descripcion=f"Rec {i + 1}",
                justificacion="Test",
                evidencia_event_ids=["evt-1"],
                cambio_concreto="{}",
                nivel_riesgo=NivelRiesgo.CRITICO,
                accion=accion,
                estado=EstadoRecomendacion.APLICADA,
            )
        )
    repo.list_recomendaciones.return_value = recs
    return repo


def _make_lab(
    config: Config | None = None, repo: MagicMock | None = None
) -> SimulatedLab:
    if config is None:
        config = _make_config()
    return SimulatedLab(config, run_repository=repo)


def test_target_arn():
    """target_arn retorna ARN simulado para cada técnica."""
    lab = _make_lab()
    assert lab.target_arn(TecnicaID.T1078_004) == "arn:aws:sts::*:get-caller-identity"
    assert lab.target_arn(TecnicaID.T1087_004) == "arn:aws:iam::*:user"
    assert lab.target_arn(TecnicaID.T1526) == "arn:aws:s3:::*"
    assert lab.target_arn(TecnicaID.T1530) == "arn:aws:s3:::decoy/*"
    assert lab.target_arn(TecnicaID.IAM_ESCALATION) == "arn:aws:iam::*:policy"


def test_validate_target_arn_siempre_valido():
    """En modo simulado, todos los ARNs son válidos."""
    lab = _make_lab()
    assert lab.validate_target_arn("arn:aws:cualquier:::cosa") is True


def test_ejecutar_sin_remediaciones_es_success():
    """Sin recomendaciones aplicadas, todas las técnicas son SUCCESS."""
    lab = _make_lab()
    for tecnica in TecnicaID:
        resultado = lab.execute(tecnica)
        assert resultado.status == TecnicaStatus.SUCCESS, (
            f"{tecnica} debería ser SUCCESS sin remediaciones"
        )


def test_revocar_clave_bloquea_todas():
    """REVOCAR_CLAVE_FILTRADA bloquea todas las técnicas (CUBRE)."""
    repo = _make_repo_with_recomendaciones([AccionRemediacion.REVOCAR_CLAVE_FILTRADA])
    lab = _make_lab(repo=repo)
    lab.set_run_id("r1")

    for tecnica in TecnicaID:
        resultado = lab.execute(tecnica)
        assert resultado.status == TecnicaStatus.BLOCKED, (
            f"{tecnica} debería ser BLOCKED con REVOCAR_CLAVE_FILTRADA"
        )


def test_denegar_enumeracion_bloquea_t1087():
    """DENEGAR_ENUMERACION_USUARIOS bloquea solo T1087.004."""
    repo = _make_repo_with_recomendaciones(
        [AccionRemediacion.DENEGAR_ENUMERACION_USUARIOS]
    )
    lab = _make_lab(repo=repo)
    lab.set_run_id("r1")

    resultado = lab.execute(TecnicaID.T1087_004)
    assert resultado.status == TecnicaStatus.BLOCKED

    # Otras técnicas no afectadas
    for tecnica in [
        TecnicaID.T1078_004,
        TecnicaID.T1526,
        TecnicaID.T1530,
        TecnicaID.IAM_ESCALATION,
    ]:
        resultado = lab.execute(tecnica)
        assert resultado.status == TecnicaStatus.SUCCESS, (
            f"{tecnica} debería ser SUCCESS sin remediación que lo cubra"
        )


def test_denegar_listado_bloquea_t1526():
    """DENEGAR_LISTADO_BUCKETS bloquea solo T1526."""
    repo = _make_repo_with_recomendaciones(
        [AccionRemediacion.DENEGAR_LISTADO_BUCKETS]
    )
    lab = _make_lab(repo=repo)
    lab.set_run_id("r1")

    resultado = lab.execute(TecnicaID.T1526)
    assert resultado.status == TecnicaStatus.BLOCKED


def test_denegar_lectura_bloquea_t1530():
    """DENEGAR_LECTURA_SENUELO bloquea solo T1530."""
    repo = _make_repo_with_recomendaciones(
        [AccionRemediacion.DENEGAR_LECTURA_SENUELO]
    )
    lab = _make_lab(repo=repo)
    lab.set_run_id("r1")

    resultado = lab.execute(TecnicaID.T1530)
    assert resultado.status == TecnicaStatus.BLOCKED


def test_alarma_clave_detecta_t1078():
    """ALARMA_CLAVE_FILTRADA detecta T1078.004 (DETECTED, no BLOCKED)."""
    repo = _make_repo_with_recomendaciones(
        [AccionRemediacion.ALARMA_CLAVE_FILTRADA]
    )
    lab = _make_lab(repo=repo)
    lab.set_run_id("r1")

    resultado = lab.execute(TecnicaID.T1078_004)
    assert resultado.status == TecnicaStatus.DETECTED


def test_alarma_escalada_detecta_iam_escalation():
    """ALARMA_ESCALADA detecta IAM_ESCALATION (T1098.001)."""
    repo = _make_repo_with_recomendaciones([AccionRemediacion.ALARMA_ESCALADA])
    lab = _make_lab(repo=repo)
    lab.set_run_id("r1")

    resultado = lab.execute(TecnicaID.IAM_ESCALATION)
    assert resultado.status == TecnicaStatus.DETECTED


def test_multiple_acciones():
    """Varias acciones aplicadas se combinan según CUBRE."""
    repo = _make_repo_with_recomendaciones(
        [
            AccionRemediacion.DENEGAR_ENUMERACION_USUARIOS,
            AccionRemediacion.DENEGAR_LISTADO_BUCKETS,
        ]
    )
    lab = _make_lab(repo=repo)
    lab.set_run_id("r1")

    assert lab.execute(TecnicaID.T1087_004).status == TecnicaStatus.BLOCKED
    assert lab.execute(TecnicaID.T1526).status == TecnicaStatus.BLOCKED
    assert lab.execute(TecnicaID.T1078_004).status == TecnicaStatus.SUCCESS


def test_set_applied_actions_directo():
    """set_applied_actions permite establecer acciones directamente para tests."""
    lab = _make_lab()
    lab.set_applied_actions({AccionRemediacion.REVOCAR_CLAVE_FILTRADA})

    for tecnica in TecnicaID:
        resultado = lab.execute(tecnica)
        assert resultado.status == TecnicaStatus.BLOCKED


def test_reset_limpiar_estado():
    """reset limpia el run_id y las acciones aplicadas."""
    repo = _make_repo_with_recomendaciones([AccionRemediacion.REVOCAR_CLAVE_FILTRADA])
    lab = _make_lab(repo=repo)
    lab.set_run_id("r1")

    assert lab.execute(TecnicaID.T1078_004).status == TecnicaStatus.BLOCKED

    lab.reset()
    assert lab.execute(TecnicaID.T1078_004).status == TecnicaStatus.SUCCESS


def test_sin_repo_es_siempre_success():
    """Sin RunRepository, todas las técnicas son SUCCESS."""
    lab = SimulatedLab(_make_config(), run_repository=None)
    for tecnica in TecnicaID:
        resultado = lab.execute(tecnica)
        assert resultado.status == TecnicaStatus.SUCCESS


if __name__ == "__main__":
    import sys
    sys.exit(pytest.main([__file__, "-v"]))
