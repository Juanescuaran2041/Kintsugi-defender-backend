"""Caso de uso: aprobar_recomendacion (G1, tarea 1.4).

Aprueba o rechaza una recomendación de remediación, registra custodia y
avisa cuando todas las recomendaciones de un run están decididas (D8).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal

from src.domain.entities.evidencia import AccionCustodia, EntradaCustodia
from src.domain.entities.recomendacion import (
    EstadoRecomendacion,
    Recomendacion,
)
from src.domain.entities.run import Run, RunStatus
from src.domain.ports.run_repository import RunRepository
from src.shared.exceptions import RunNotFoundError

Decision = Literal["aprobar", "rechazar"]


class RecomendacionYaDecididaError(Exception):
    """La recomendación ya tiene una decisión (aprobada o rechazada)."""


class RecomendacionNoEncontradaError(Exception):
    """La recomendación no existe en este run."""


@dataclass
class AprobarRecomendacionResult:
    rec_id: str
    estado: EstadoRecomendacion
    operador_id: str
    decision_timestamp: str
    todas_decididas: bool


class AprobarRecomendacion:
    """Caso de uso: aprueba o rechaza una recomendación."""

    def __init__(self, run_repository: RunRepository) -> None:
        self._repo = run_repository

    def ejecutar(
        self,
        run_id: str,
        rec_id: str,
        decision: Decision,
        operador_id: str,
        motivo_rechazo: str | None = None,
    ) -> AprobarRecomendacionResult:
        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        recomendacion = self._repo.get_recomendacion(run_id, rec_id)
        if recomendacion is None:
            raise RecomendacionNoEncontradaError(rec_id)

        if recomendacion.estado != EstadoRecomendacion.PENDIENTE:
            raise RecomendacionYaDecididaError(rec_id)

        ahora = datetime.now(timezone.utc)
        timestamp_iso = ahora.isoformat()

        if decision == "aprobar":
            recomendacion.estado = EstadoRecomendacion.APROBADA
            recomendacion.operador_id = operador_id
            recomendacion.decision_timestamp = timestamp_iso
            accion_custodia = AccionCustodia.APPROVED
            detalle = {"operador_id": operador_id, "rec_id": rec_id}
        else:
            recomendacion.estado = EstadoRecomendacion.RECHAZADA
            recomendacion.operador_id = operador_id
            recomendacion.decision_timestamp = timestamp_iso
            recomendacion.motivo_rechazo = motivo_rechazo
            accion_custodia = AccionCustodia.REJECTED
            detalle = {
                "operador_id": operador_id,
                "rec_id": rec_id,
                "motivo": motivo_rechazo,
            }

        # Guardar la recomendación actualizada.
        self._repo.save_recomendacion(recomendacion)

        # Registrar entrada de custodia.
        self._repo.append_custody_entry(
            run_id,
            operador_id,
            accion_custodia,
            detalle,
        )

        # Verificar si todas las recomendaciones están decididas.
        todas = self._repo.list_recomendaciones(run_id)
        todas_decididas = all(
            r.estado != EstadoRecomendacion.PENDIENTE for r in todas
        )

        if todas_decididas:
            # Marcar el run como listo para pasar al siguiente paso (D8).
            run.status = RunStatus.APPLYING
            run.updated_at = ahora
            self._repo.save_run(run)

        return AprobarRecomendacionResult(
            rec_id=rec_id,
            estado=recomendacion.estado,
            operador_id=operador_id,
            decision_timestamp=timestamp_iso,
            todas_decididas=todas_decididas,
        )

    def aprobar(
        self,
        run_id: str,
        rec_id: str,
        operador_id: str,
    ) -> AprobarRecomendacionResult:
        return self.ejecutar(run_id, rec_id, "aprobar", operador_id)

    def rechazar(
        self,
        run_id: str,
        rec_id: str,
        operador_id: str,
        motivo: str | None = None,
    ) -> AprobarRecomendacionResult:
        return self.ejecutar(run_id, rec_id, "rechazar", operador_id, motivo)
