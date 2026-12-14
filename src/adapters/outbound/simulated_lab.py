"""Adaptador simulado para AttackToolsPort (G2, tarea 2.3).

Cuando `SIMULATED_LAB=1`, simula el laboratorio en lugar de hacer llamadas
reales a AWS. Una técnica devuelve `AccessDenied` (BLOCKED/DETECTED) **solo si**
se aplicó la acción de remediación que la cubre, según el mapeo `CUBRE` (D13).

Implementa `AttackToolsPort`. Necesita un `RunRepository` para consultar qué
recomendaciones están aplicadas en el run actual.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from src.domain.entities.recomendacion import (
    AccionRemediacion,
    CUBRE,
    EstadoRecomendacion,
)
from src.domain.entities.tecnica_ataque import TecnicaID, TecnicaStatus
from src.domain.ports.attack_tools_port import AttackToolsPort, ResultadoTecnica
from src.domain.ports.run_repository import RunRepository
from src.shared.config import Config

logger = logging.getLogger(__name__)

# ARN objetivo por técnica (simulado).
TECNICA_TARGET_ARN: dict[TecnicaID, str] = {
    TecnicaID.T1078_004: "arn:aws:sts::*:get-caller-identity",
    TecnicaID.T1087_004: "arn:aws:iam::*:user",
    TecnicaID.T1526: "arn:aws:s3:::*",
    TecnicaID.T1530: "arn:aws:s3:::decoy/*",
    TecnicaID.IAM_ESCALATION: "arn:aws:iam::*:policy",
}


class SimulatedLab(AttackToolsPort):
    """Implementación simulada de AttackToolsPort para desarrollo/local."""

    def __init__(
        self,
        config: Config,
        run_repository: RunRepository | None = None,
    ) -> None:
        self._config = config
        self._repo = run_repository
        self._run_id: str | None = None
        self._applied_actions: set[AccionRemediacion] = set()

    # --- Configuración del run actual ----------------------------------

    def set_run_id(self, run_id: str) -> None:
        """Establece el run actual y recalcula las acciones aplicadas."""
        self._run_id = run_id
        self._recalcular_aplicadas()

    def _recalcular_aplicadas(self) -> None:
        """Recupera las recomendaciones aplicadas del run actual."""
        if self._repo is None:
            return
        self._applied_actions = set()
        if self._run_id is None:
            return
        for rec in self._repo.list_recomendaciones(self._run_id):
            if rec.estado == EstadoRecomendacion.APLICADA:
                self._applied_actions.add(rec.accion)

    # --- AttackToolsPort ----------------------------------------------

    def target_arn(self, tecnica_id: TecnicaID) -> str:
        """Retorna el ARN objetivo simulado para una técnica."""
        return TECNICA_TARGET_ARN.get(
            tecnica_id, f"arn:aws:simulado::*:{tecnica_id.value}"
        )

    def validate_target_arn(self, arn: str) -> bool:
        """En modo simulado, todos los ARNs son válidos."""
        return True

    def execute(self, tecnica_id: TecnicaID) -> ResultadoTecnica:
        """Ejecuta una técnica simulada.

        Retorna BLOCKED o DETECTED si una acción aplicada cubre esta técnica
        (según CUBRE). De lo contrario, retorna SUCCESS.
        """
        # Recalcar acciones aplicadas por si cambió el estado del run.
        self._recalcular_aplicadas()

        # Verificar si alguna acción aplicada cubre esta técnica.
        for accion in self._applied_actions:
            cobertura = CUBRE.get(accion, {})
            if tecnica_id in cobertura:
                estado = cobertura[tecnica_id]
                logger.info(
                    "Técnica %s en run %s: %s por acción aplicada %s",
                    tecnica_id,
                    self._run_id,
                    estado.value,
                    accion.value,
                )
                return ResultadoTecnica(
                    status=estado,
                    raw_response=json.dumps(
                        {
                            "Error": {
                                "Code": "AccessDenied"
                                if estado == TecnicaStatus.BLOCKED
                                else "Detected",
                                "Message": f"Acceso denegado por política aplicada: {accion.value}",
                            }
                        }
                    ),
                    error_detail=f"Bloqueado por remediación aplicada: {accion.value}",
                    recursos=[],
                )

        # Sin remediación aplicada que lo cubra: éxito.
        return ResultadoTecnica(
            status=TecnicaStatus.SUCCESS,
            raw_response=json.dumps(
                {"simulado": True, "tecnica": tecnica_id.value, "resultado": "success"}
            ),
            recursos=[self.target_arn(tecnica_id)],
        )

    # --- RemediationPort -----------------------------------------------

    def apply(self, accion: AccionRemediacion, run_id: str) -> None:
        """No hay nada que cambiar: execute() lee del repositorio lo ya aplicado."""

    # --- API adicional para pruebas -----------------------------------

    def set_applied_actions(self, acciones: set[AccionRemediacion]) -> None:
        """Establece directamente las acciones aplicadas (para tests)."""
        self._applied_actions = set(acciones)

    def reset(self) -> None:
        """Limpia el estado del run actual."""
        self._run_id = None
        self._applied_actions = set()
