"""Caso de uso: aplicar_recomendaciones (G1, tarea 1.5).

Aplica solo las recomendaciones `aprobada`, las marca `aplicada`,
registra `APPLIED` en custodia. Sin aprobaciones lanza
`UnapprovedRecommendationError` (R7.1).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from src.domain.entities.evidencia import AccionCustodia
from src.domain.entities.recomendacion import (
    AccionRemediacion,
    EstadoRecomendacion,
)
from src.domain.entities.run import Run, RunStatus
from src.domain.ports.remediation_port import RemediationPort
from src.domain.ports.run_repository import RunRepository
from src.shared.exceptions import RunNotFoundError, UnapprovedRecommendationError


@dataclass
class AplicarRecomendacionesResult:
    run: Run
    aplicadas: list[str]  # rec_ids aplicadas


class AplicarRecomendaciones:
    """Caso de uso: aplica las recomendaciones aprobadas."""

    def __init__(
        self,
        run_repository: RunRepository,
        remediation_port: RemediationPort,
    ) -> None:
        self._repo = run_repository
        self._remediation = remediation_port

    def ejecutar(self, run_id: str) -> AplicarRecomendacionesResult:
        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        recomendaciones = self._repo.list_recomendaciones(run_id)
        aprobadas = [
            r for r in recomendaciones
            if r.estado == EstadoRecomendacion.APROBADA
        ]

        if not aprobadas:
            raise UnapprovedRecommendationError(
                f"No hay recomendaciones aprobadas para aplicar en el run {run_id}"
            )

        aplicadas_ids: list[str] = []
        ahora = datetime.now(timezone.utc)

        for rec in aprobadas:
            # Aplicar la acción de remediación en la cuenta.
            self._remediation.apply(rec.accion, run_id)

            # Marcar como aplicada.
            rec.estado = EstadoRecomendacion.APLICADA
            rec.decision_timestamp = ahora.isoformat()
            self._repo.save_recomendacion(rec)

            # Registrar custodia APPLIED.
            self._repo.append_custody_entry(
                run_id,
                "sistema",
                AccionCustodia.APPLIED,
                {"rec_id": rec.rec_id, "accion": rec.accion.value},
            )
            aplicadas_ids.append(rec.rec_id)

        # Actualizar el run.
        run.status = RunStatus.REATTACKING
        run.updated_at = ahora
        self._repo.save_run(run)

        return AplicarRecomendacionesResult(
            run=run,
            aplicadas=aplicadas_ids,
        )
