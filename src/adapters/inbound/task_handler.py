"""Task handler para Step Functions (G4, tarea 4.2).

Despacha por ``action`` el caso de uso correspondiente del workflow
Purple Team (design.md):

- ``init_run``      -> crea el Run, reinicia kill switch y laboratorio (D8, D10, D16)
- ``check_killswitch`` -> consulta estado del kill switch
- ``execute_attack``  -> ejecuta una fase de ataque (initial / reattack)
- ``investigate``     -> investiga el incidente (CloudTrail, hallazgos, veredicto)
- ``recommend``       -> genera recomendaciones de remediacion
- ``wait_approval``   -> guarda task_token y deja el run esperando aprobacion (D8)
- ``apply``           -> aplica las recomendaciones aprobadas
- ``reattack``        -> ejecuta la fase de reataque
- ``score``           -> calcula puntaje antes/despues
- ``seal``            -> sella y verifica la evidencia
- ``mark_interrupted`` -> marca el run como interrumpido

Todas las dependencias (puertos y casos de uso) se inyectan para testing.
Nunca expone stack traces al cliente.
"""

from __future__ import annotations

import json
import logging
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from typing import Any

from src.application.aplicar_recomendaciones import (
    AplicarRecomendaciones,
    UnapprovedRecommendationError,
)
from src.application.aprobar_recomendacion import AprobarRecomendacion
from src.application.calcular_puntaje import CalcularPuntaje
from src.application.ejecutar_ataque import EjecutarAtaque
from src.application.generar_recomendacion import GenerarRecomendacion
from src.application.investigar_incidente import InvestigarIncidente
from src.application.verificar_evidencia import VerificarEvidencia
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.entities.tecnica_ataque import Fase
from src.domain.ports.kill_switch_port import KillSwitchPort
from src.domain.ports.log_query_port import LogQueryPort
from src.domain.ports.reasoning_engine import ReasoningEngine
from src.domain.ports.remediation_port import RemediationPort
from src.domain.ports.run_repository import RunRepository
from src.shared.config import Config
from src.shared.exceptions import (
    InfrastructureError,
    RunNotFoundError,
    TokenLimitExceededError,
)

logger = logging.getLogger(__name__)


def _serializar(obj: Any) -> Any:
    """Convierte dataclasses, enums y datetime a estructuras JSON-serializables."""
    if isinstance(obj, datetime):
        return obj.isoformat()
    if hasattr(obj, "value") and isinstance(obj.value, (str, int, float, bool)):
        return obj.value
    if is_dataclass(obj):
        return {k: _serializar(v) for k, v in asdict(obj).items()}
    if isinstance(obj, dict):
        return {k: _serializar(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_serializar(v) for v in obj]
    return obj


class TaskHandler:
    """Handler de tareas de Step Functions. Inyecta todos los puertos."""

    def __init__(
        self,
        run_repository: RunRepository,
        kill_switch: KillSwitchPort,
        config: Config,
        reasoning_engine: ReasoningEngine,
        attack_tools: Any,
        log_query: LogQueryPort,
        remediation_port: RemediationPort,
        evidence_store: Any,
    ) -> None:
        self._repo = run_repository
        self._kill_switch = kill_switch
        self._config = config

        # Casos de uso (inyección de puertos).
        self._ejecutar_ataque = EjecutarAtaque(
            run_repository, reasoning_engine, attack_tools, kill_switch, config
        )
        self._investigar_incidente = InvestigarIncidente(
            run_repository, log_query, reasoning_engine, config.replay_dataset_s3_path
        )
        self._remediation = remediation_port
        self._generar_recomendacion = GenerarRecomendacion(
            run_repository, reasoning_engine
        )
        self._aprobar_recomendacion = AprobarRecomendacion(run_repository)
        self._aplicar_recomendaciones = AplicarRecomendaciones(
            run_repository, remediation_port
        )
        self._calcular_puntaje = CalcularPuntaje(run_repository)
        self._verificar_evidencia = VerificarEvidencia(
            run_repository, evidence_store
        )

    # --- Punto de entrada Lambda ------------------------------------------

    def lambda_handler(self, event: dict[str, Any], context: Any) -> dict[str, Any]:
        """Entry point de AWS Lambda (Step Functions). Despacha por ``action``."""
        try:
            action = event.get("action")
            if not action:
                return self._error(400, "VALIDATION_ERROR", "Falta el campo 'action'.")
            return self._dispatch(action, event)
        except RunNotFoundError as exc:
            return self._error(404, "NOT_FOUND", f"Run '{exc.args[0] if exc.args else exc}' no encontrado.")
        except UnapprovedRecommendationError:
            return self._error(400, "VALIDATION_ERROR", "No hay recomendaciones aprobadas para aplicar en este run.")
        except TokenLimitExceededError as exc:
            return self._error(400, "VALIDATION_ERROR", str(exc))
        except Exception as exc:  # noqa: BLE001 - nunca filtrar stack trace
            logger.exception("Error no controlado en task handler (action=%s)", action)
            return self._error(500, "INTERNAL_ERROR", "Error interno del servidor.")

    def _error(self, status_code: int, error: str, message: str) -> dict[str, Any]:
        return {
            "statusCode": status_code,
            "body": json.dumps({"error": error, "message": message}, default=str),
        }

    def _ok(self, body: dict[str, Any]) -> dict[str, Any]:
        return {
            "statusCode": 200,
            "body": json.dumps(body, default=str),
        }

    # --- Dispatch ----------------------------------------------------------

    def _dispatch(self, action: str, event: dict[str, Any]) -> dict[str, Any]:
        if action == "init_run":
            return self._handle_init_run(event)
        if action == "check_killswitch":
            return self._handle_check_killswitch(event)
        if action == "execute_attack":
            return self._handle_execute_attack(event)
        if action == "investigate":
            return self._handle_investigate(event)
        if action == "recommend":
            return self._handle_recommend(event)
        if action == "wait_approval":
            return self._handle_wait_approval(event)
        if action == "apply":
            return self._handle_apply(event)
        if action == "reattack":
            return self._handle_reattack(event)
        if action == "score":
            return self._handle_score(event)
        if action == "seal":
            return self._handle_seal(event)
        if action == "mark_interrupted":
            return self._handle_mark_interrupted(event)
        return self._error(400, "VALIDATION_ERROR", f"Accion desconocida: {action}")

    # --- Acciones ----------------------------------------------------------

    def _handle_init_run(self, event: dict[str, Any]) -> dict[str, Any]:
        """Reinicia kill switch y laboratorio; crea el Run si no lo creó la API (D10, D16)."""
        run_id = event["run_id"]
        mode_str = event.get("mode", "live")
        ahora = datetime.now(timezone.utc)

        mode = RunMode.LIVE if mode_str == "live" else RunMode.REPLAY

        if self._repo.get_run(run_id) is None:
            self._repo.save_run(
                Run(
                    run_id=run_id,
                    mode=mode,
                    status=RunStatus.PENDING,
                    created_at=ahora,
                    updated_at=ahora,
                )
            )

        self._kill_switch.deactivate()
        self._remediation.reset()

        return self._ok(
            {
                "run_id": run_id,
                "status": "pending",
                "mode": mode_str,
                "created_at": ahora.isoformat(),
            }
        )

    def _handle_check_killswitch(self, event: dict[str, Any]) -> dict[str, Any]:
        run_id = event["run_id"]
        if self._repo.get_run(run_id) is None:
            raise RunNotFoundError(run_id)
        active = self._kill_switch.is_active()
        return self._ok({"run_id": run_id, "active": active})

    def _handle_execute_attack(self, event: dict[str, Any]) -> dict[str, Any]:
        run_id = event["run_id"]
        fase_str = event.get("fase", "initial")
        fase = Fase.INITIAL if fase_str == "initial" else Fase.REATTACK

        resultado = self._ejecutar_ataque.ejecutar(run_id, fase)
        return self._ok(_serializar(resultado))

    def _handle_investigate(self, event: dict[str, Any]) -> dict[str, Any]:
        run_id = event["run_id"]
        start_time = event.get("start_time", "")
        end_time = event.get("end_time", "")
        timeout_seconds = int(event.get("timeout_seconds", 300))

        resultado = self._investigar_incidente.ejecutar(
            run_id, start_time, end_time, timeout_seconds
        )
        return self._ok(_serializar(resultado))

    def _handle_recommend(self, event: dict[str, Any]) -> dict[str, Any]:
        run_id = event["run_id"]
        resultado = self._generar_recomendacion.ejecutar(run_id)
        return self._ok(_serializar(resultado))

    def _handle_wait_approval(self, event: dict[str, Any]) -> dict[str, Any]:
        """Guarda el task_token y deja al run esperando aprobacion (D8)."""
        run_id = event["run_id"]
        task_token = event["task_token"]
        ahora = datetime.now(timezone.utc)

        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        run.task_token = task_token
        run.status = RunStatus.AWAITING_APPROVAL
        run.updated_at = ahora
        self._repo.save_run(run)

        return self._ok(
            {
                "run_id": run_id,
                "task_token": task_token,
                "status": "awaiting_approval",
                "updated_at": ahora.isoformat(),
            }
        )

    def _handle_apply(self, event: dict[str, Any]) -> dict[str, Any]:
        run_id = event["run_id"]
        try:
            resultado = self._aplicar_recomendaciones.ejecutar(run_id)
        except UnapprovedRecommendationError:
            # Rechazarlo todo es una decisión válida: se reataca sin cambios (R7.4).
            return self._ok({"run_id": run_id, "aplicadas": []})
        return self._ok(_serializar(resultado))

    def _handle_reattack(self, event: dict[str, Any]) -> dict[str, Any]:
        run_id = event["run_id"]
        resultado = self._ejecutar_ataque.ejecutar(run_id, Fase.REATTACK)
        return self._ok(_serializar(resultado))

    def _handle_score(self, event: dict[str, Any]) -> dict[str, Any]:
        run_id = event["run_id"]
        resultado = self._calcular_puntaje.ejecutar(run_id)
        return self._ok(_serializar(resultado))

    def _handle_seal(self, event: dict[str, Any]) -> dict[str, Any]:
        run_id = event["run_id"]
        resultado = self._verificar_evidencia.ejecutar(run_id, sellar=True)
        resultado.run.status = RunStatus.COMPLETED
        self._repo.save_run(resultado.run)
        return self._ok(_serializar(resultado))

    def _handle_mark_interrupted(self, event: dict[str, Any]) -> dict[str, Any]:
        run_id = event["run_id"]
        reason = event.get("reason", "Kill switch activado")
        ahora = datetime.now(timezone.utc)

        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        status = RunStatus(event.get("status", "interrupted"))
        run.status = status
        run.interrupted_reason = reason
        run.updated_at = ahora
        self._repo.save_run(run)

        return self._ok(
            {
                "run_id": run_id,
                "status": status.value,
                "reason": reason,
                "updated_at": ahora.isoformat(),
            }
        )
