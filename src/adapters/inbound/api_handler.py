"""API handler HTTP para Kintsugi Defender (G4, tarea 4.1).

Expone los 9 endpoints del contrato de design.md sobre API Gateway:
- POST /runs                      -> crea Run e inicia Step Functions (202)
- GET  /runs/{runId}/status       -> polling de estado (tecnicas, decisiones, veredicto)
- GET  /runs/{runId}/timeline     -> lista de hallazgos
- GET  /runs/{runId}/recommendations -> lista de recomendaciones
- POST /runs/{runId}/recommendations/{recId}/approve  -> aprobar (200 / 409)
- POST /runs/{runId}/recommendations/{recId}/reject   -> rechazar (200)
- POST /runs/{runId}/verify-evidence                  -> sellar + verificar (200 / 422)
- POST /killswitch                          -> activar kill switch (200)
- GET  /runs/{runId}/score                  -> puntaje antes/despues (200 / 422)

Valida el token de operador en Authorization: Bearer (D12).
Nunca expone stack traces al cliente (D4: 400/401/404/409/422 sin traces).
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Callable

from src.application.aplicar_recomendaciones import (
    AplicarRecomendaciones,
    UnapprovedRecommendationError,
)
from src.application.aprobar_recomendacion import (
    AprobarRecomendacion,
    RecomendacionNoEncontradaError,
    RecomendacionYaDecididaError,
)
from src.application.verificar_evidencia import VerificarEvidencia
from src.domain.entities.decision import DecisionAtacante, DecisionAtacanteOrigen, Veredicto, VeredictoResultado
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.entities.tecnica_ataque import CATALOGO, Fase, TecnicaID
from src.domain.ports.evidence_store import EvidenceStore
from src.domain.ports.kill_switch_port import KillSwitchPort
from src.domain.ports.log_query_port import LogQueryPort
from src.domain.ports.reasoning_engine import ReasoningEngine
from src.domain.ports.remediation_port import RemediationPort
from src.domain.ports.run_repository import RunRepository
from src.shared.exceptions import (
    InfrastructureError,
    RunNotFoundError,
    TokenLimitExceededError,
    ValidationError,
)

logger = logging.getLogger(__name__)

CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Content-Type": "application/json",
}

VALID_MODES = {"live", "replay"}


class _ApiError(Exception):
    """Error controlado de la API: se traduce a HTTP sin stack trace."""

    def __init__(
        self,
        status_code: int,
        error: str,
        message: str,
        field: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.extra = extra or {}
        self.status_code = status_code
        self.error = error
        self.message = message
        self.field = field


class ApiHandler:
    """Handler de la API HTTP. Todas las dependencias se inyectan para testing."""

    def __init__(
        self,
        run_repository: RunRepository,
        kill_switch: KillSwitchPort,
        evidence_store: EvidenceStore,
        start_execution: Callable[[dict], str],
        validate_token: Callable[[str | None], bool],
        reasoning_engine: ReasoningEngine,
        log_query: LogQueryPort,
        remediation_port: RemediationPort,
        resume_workflow: Callable[[str], None] = lambda task_token: None,
    ) -> None:
        self._repo = run_repository
        self._kill_switch = kill_switch
        self._evidence_store = evidence_store
        self._start_execution = start_execution
        self._validate_token = validate_token
        self._resume_workflow = resume_workflow

        # Casos de uso (inyección de puertos).
        self._aprobar = AprobarRecomendacion(run_repository)
        self._aplicar = AplicarRecomendaciones(run_repository, remediation_port)
        self._verificar_evidencia = VerificarEvidencia(run_repository, evidence_store)
        self._ejecutar_ataque = None  # type: ignore[assignment]
        self._investigar_incidente = None  # type: ignore[assignment]
        self._generar_recomendacion = None  # type: ignore[assignment]

        self._reasoning_engine = reasoning_engine
        self._log_query = log_query

    # --- Punto de entrada Lambda -------------------------------------------

    def lambda_handler(self, event: dict[str, Any], context: Any) -> dict[str, Any]:
        """Entry point de AWS Lambda (API Gateway HTTP API, formato 1.0 o 2.0)."""
        try:
            method, path, headers, body, path_params = self._parse_event(event)
        except Exception as exc:  # noqa: BLE001 - evento mal formado
            logger.warning("Evento no parseable: %s", exc)
            return self._response(400, {
                "error": "VALIDATION_ERROR",
                "message": "Evento de entrada inválido",
            })

        # CORS preflight: nunca valida token.
        if method == "OPTIONS":
            return self._response(200, {})

        # Validacion de token de operador (D12).
        auth = headers.get("authorization") or headers.get("Authorization")
        token = self._extraer_token_bearer(auth)
        if not self._validate_token(token):
            return self._response(401, {
                "error": "UNAUTHORIZED",
                "message": "Falta o es inválido el token de operador",
            })

        try:
            return self._dispatch(method, path, headers, body, path_params)
        except _ApiError as exc:
            body_err: dict[str, Any] = {"error": exc.error, "message": exc.message}
            body_err.update(exc.extra)
            if exc.field is not None:
                body_err["field"] = exc.field
            return self._response(exc.status_code, body_err)
        except RunNotFoundError as exc:
            run_id = exc.args[0] if exc.args else str(exc)
            return self._response(404, {
                "error": "NOT_FOUND",
                "message": f"Run '{run_id}' no encontrado.",
            })
        except UnapprovedRecommendationError:
            return self._response(400, {
                "error": "VALIDATION_ERROR",
                "message": "No hay recomendaciones aprobadas para aplicar en este run.",
            })
        except RecomendacionYaDecididaError as exc:
            rec_id = exc.args[0] if exc.args else str(exc)
            return self._response(409, {
                "error": "ALREADY_DECIDED",
                "message": f"La recomendacion '{rec_id}' ya tiene una decisión registrada.",
            })
        except RecomendacionNoEncontradaError as exc:
            rec_id = exc.args[0] if exc.args else str(exc)
            return self._response(404, {
                "error": "NOT_FOUND",
                "message": f"Recomendacion '{rec_id}' no encontrada.",
            })
        except ValidationError as exc:
            return self._response(400, {
                "error": "VALIDATION_ERROR",
                "message": str(exc),
                "field": exc.field,
            })
        except Exception as exc:  # noqa: BLE001 - nunca filtrar stack trace al cliente
            logger.exception("Error no controlado en API handler")
            return self._response(500, {
                "error": "INTERNAL_ERROR",
                "message": "Error interno del servidor.",
            })

    # --- Dispatch -----------------------------------------------------------

    def _dispatch(
        self,
        method: str,
        path: str,
        headers: dict[str, str],
        body: Any,
        path_params: dict[str, str] | None,
    ) -> dict[str, Any]:
        path_params = path_params or {}

        if method == "POST" and path == "/runs":
            return self._handle_post_runs(body)
        if method == "POST" and path == "/killswitch":
            return self._handle_post_killswitch(body)

        run_id = path_params.get("runId")
        rec_id = path_params.get("recId")

        # Fallback: extraer run_id del path si API Gateway no lo inserto en pathParameters.
        if run_id is None and path.startswith("/runs/"):
            partes = path.strip("/").split("/")
            if len(partes) >= 2:
                run_id = partes[1]

        if run_id:
            if method == "GET" and path == f"/runs/{run_id}/status":
                return self._handle_get_status(run_id)
            if method == "GET" and path == f"/runs/{run_id}/timeline":
                return self._handle_get_timeline(run_id)
            if method == "GET" and path == f"/runs/{run_id}/recommendations":
                return self._handle_get_recommendations(run_id)
            if (
                method == "POST"
                and rec_id
                and path == f"/runs/{run_id}/recommendations/{rec_id}/approve"
            ):
                return self._handle_post_approve(run_id, rec_id, body)
            if (
                method == "POST"
                and rec_id
                and path == f"/runs/{run_id}/recommendations/{rec_id}/reject"
            ):
                return self._handle_post_reject(run_id, rec_id, body)
            if method == "POST" and path == f"/runs/{run_id}/verify-evidence":
                return self._handle_post_verify_evidence(run_id)
            if method == "GET" and path == f"/runs/{run_id}/score":
                return self._handle_get_score(run_id)

        raise _ApiError(404, "NOT_FOUND", "Endpoint no encontrado.")

    # --- Endpoints ----------------------------------------------------------

    def _handle_post_runs(self, body: Any) -> dict[str, Any]:
        """POST /runs - Crea un run e inicia Step Functions (202)."""
        mode_str = "live"
        if isinstance(body, dict):
            mode_str = str(body.get("mode", "live")).strip().lower()
        elif isinstance(body, str):
            try:
                parsed = json.loads(body)
                mode_str = str(parsed.get("mode", "live")).strip().lower()
            except json.JSONDecodeError:
                mode_str = body.strip().lower()

        if mode_str not in VALID_MODES:
            raise _ApiError(400, "VALIDATION_ERROR",
                "El campo 'mode' debe ser 'live' o 'replay'.", field="mode")

        run_id = str(uuid.uuid4())
        ahora = datetime.now(timezone.utc)
        mode = RunMode.LIVE if mode_str == "live" else RunMode.REPLAY

        run = Run(
            run_id=run_id,
            mode=mode,
            status=RunStatus.PENDING,
            created_at=ahora,
            updated_at=ahora,
        )
        self._repo.save_run(run)

        execution_arn = self._start_execution({"run_id": run_id, "mode": mode_str})
        run.execution_arn = execution_arn
        run.updated_at = ahora
        self._repo.save_run(run)

        return self._response(202, {
            "run_id": run_id,
            "execution_arn": execution_arn,
            "status": "pending",
            "created_at": ahora.isoformat(),
        })

    def _handle_get_status(self, run_id: str) -> dict[str, Any]:
        """GET /runs/{runId}/status - Polling de estado."""
        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        tecnicas = self._construir_tecnicas(run_id)
        decisiones = self._serializar_decisiones(run_id)
        veredicto = self._serializar_veredicto(run)

        return self._response(200, {
            "run_id": run.run_id,
            "execution_arn": run.execution_arn,
            "status": run.status.value,
            "mode": run.mode.value,
            "created_at": run.created_at.isoformat() if run.created_at else None,
            "updated_at": run.updated_at.isoformat() if run.updated_at else None,
            "score_before": run.score_before,
            "score_after": run.score_after,
            "tecnicas": tecnicas,
            "decisiones": decisiones,
            "veredicto": veredicto,
        })

    def _handle_get_timeline(self, run_id: str) -> dict[str, Any]:
        """GET /runs/{runId}/timeline - Linea de tiempo de hallazgos."""
        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        hallazgos = self._repo.list_hallazgos(run_id)
        timeline = [
            {
                "hallazgo_id": h.hallazgo_id,
                "event_id": h.event_id,
                "timestamp": h.timestamp,
                "event_name": h.event_name,
                "source_ip": h.source_ip,
                "user_agent": h.user_agent,
                "tecnica_mitre": h.tecnica_mitre,
                "descripcion": h.descripcion,
            }
            for h in hallazgos
        ]
        timeline.sort(key=lambda e: e["timestamp"] or "")
        return self._response(200, {"run_id": run_id, "timeline": timeline})

    def _handle_get_recommendations(self, run_id: str) -> dict[str, Any]:
        """GET /runs/{runId}/recommendations - Lista de recomendaciones."""
        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        recomendaciones = self._repo.list_recomendaciones(run_id)
        data = [
            {
                "rec_id": r.rec_id,
                "tipo": r.tipo.value,
                "descripcion": r.descripcion,
                "justificacion": r.justificacion,
                "evidencia_event_ids": r.evidencia_event_ids,
                "cambio_concreto": r.cambio_concreto,
                "nivel_riesgo": r.nivel_riesgo.value,
                "estado": r.estado.value,
            }
            for r in recomendaciones
        ]
        return self._response(200, {"run_id": run_id, "recommendations": data})

    def _handle_post_approve(self, run_id: str, rec_id: str, body: Any) -> dict[str, Any]:
        """POST /runs/{runId}/recommendations/{recId}/approve."""
        operator_id = self._obtener_operator_id(body)
        resultado = self._aprobar.aprobar(run_id, rec_id, operator_id)
        self._reanudar_si_completo(run_id, resultado.todas_decididas)
        return self._response(200, {
            "rec_id": resultado.rec_id,
            "estado": resultado.estado.value,
            "operator_id": resultado.operador_id,
            "decision_timestamp": resultado.decision_timestamp,
        })

    def _handle_post_reject(self, run_id: str, rec_id: str, body: Any) -> dict[str, Any]:
        """POST /runs/{runId}/recommendations/{recId}/reject."""
        operator_id = self._obtener_operator_id(body)
        motivo = body.get("reason") if isinstance(body, dict) else None
        resultado = self._aprobar.rechazar(run_id, rec_id, operator_id, motivo)
        self._reanudar_si_completo(run_id, resultado.todas_decididas)
        return self._response(200, {
            "rec_id": resultado.rec_id,
            "estado": resultado.estado.value,
            "operator_id": resultado.operador_id,
            "decision_timestamp": resultado.decision_timestamp,
        })

    def _handle_post_verify_evidence(self, run_id: str) -> dict[str, Any]:
        """POST /runs/{runId}/verify-evidence - Sellar y verificar evidencia."""
        resultado = self._verificar_evidencia.ejecutar(run_id)
        if resultado.integridad == "alterada":
            raise _ApiError(
                422, "EVIDENCE_TAMPERED",
                "El hash recalculado no coincide con el manifiesto.",
                extra={
                    "sha256_stored": resultado.sha256_stored,
                    "sha256_calculated": resultado.sha256_calculated,
                },
            )
        return self._response(200, {
            "run_id": run_id,
            "evidencia_id": resultado.evidencia.evidencia_id,
            "sha256_stored": resultado.sha256_stored,
            "sha256_calculated": resultado.sha256_calculated,
            "integrity": resultado.integridad,
            "sealed_at": resultado.sealed_at,
        })

    def _handle_post_killswitch(self, body: Any) -> dict[str, Any]:
        """POST /killswitch - Activar Kill Switch."""
        operator_id = self._obtener_operator_id(body)
        self._kill_switch.activate()
        ahora = datetime.now(timezone.utc)
        return self._response(200, {
            "killswitch": "activated",
            "activated_at": ahora.isoformat(),
            "operator_id": operator_id,
        })

    def _handle_get_score(self, run_id: str) -> dict[str, Any]:
        """GET /runs/{runId}/score - Puntaje antes/despues."""
        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        if run.score_after is None or run.score_before is None:
            raise _ApiError(
                422, "SCORE_NOT_READY",
                "El Run aun no ha completado el ciclo completo.",
            )
        detalle = run.score_breakdown or {}
        return self._response(200, {
            "run_id": run_id,
            "score_before": run.score_before,
            "score_after": run.score_after,
            "delta": run.score_after - run.score_before,
            "breakdown": {
                clave: detalle.get(f"{clave}_after", 0.0)
                for clave in ("cobertura", "reduccion", "deteccion")
            },
        })

    # --- Helpers internos ---------------------------------------------------

    def _reanudar_si_completo(self, run_id: str, todas_decididas: bool) -> None:
        """Con la última decisión se reanuda el workflow en WaitApproval (D8)."""
        run = self._repo.get_run(run_id) if todas_decididas else None
        if run is not None and run.task_token:
            self._resume_workflow(run.task_token)

    def _construir_tecnicas(self, run_id: str) -> list[dict[str, Any]]:
        """Mapea tecnicas initial/reattack + decisiones al formato D15."""
        tecnicas_initial = self._repo.list_tecnicas(run_id, Fase.INITIAL)
        tecnicas_reattack = self._repo.list_tecnicas(run_id, Fase.REATTACK)

        estado_por_tecnica: dict[str, dict[str, str | None]] = {}
        for tecnica_id, _, _ in CATALOGO:
            estado_por_tecnica[tecnica_id.value] = {"inicial": None, "reataque": None}

        for t in tecnicas_initial:
            estado_por_tecnica[t.tecnica_id]["inicial"] = (
                t.status.value if hasattr(t.status, "value") else t.status
            )
        for t in tecnicas_reattack:
            estado_por_tecnica[t.tecnica_id]["reataque"] = (
                t.status.value if hasattr(t.status, "value") else t.status
            )

        decisiones_initial = {
            d.tecnica_propuesta: d
            for d in self._repo.list_decisiones(run_id, "initial")
        }
        decisiones_reattack = {
            d.tecnica_propuesta: d
            for d in self._repo.list_decisiones(run_id, "reattack")
        }

        resultado: list[dict[str, Any]] = []
        for tecnica_id, nombre, descripcion in CATALOGO:
            clave = tecnica_id.value
            estados = estado_por_tecnica[clave]
            decision = decisiones_reattack.get(clave) or decisiones_initial.get(clave)
            explicacion = decision.razonamiento if decision else None
            resultado.append({
                "id": clave,
                "inicial": estados["inicial"],
                "reataque": estados["reataque"],
                "explicacion": explicacion,
            })
        return resultado

    def _serializar_decisiones(self, run_id: str) -> list[dict[str, Any]]:
        """Serializa las decisiones del atacante (bitacora)."""
        decisiones: list[dict[str, Any]] = []
        for fase in ("initial", "reattack"):
            for d in self._repo.list_decisiones(run_id, fase):
                decisiones.append({
                    "paso": d.paso,
                    "fase": d.fase,
                    "observacion": d.observacion,
                    "razonamiento": d.razonamiento,
                    "tecnica_propuesta": d.tecnica_propuesta,
                    "aceptada": d.aceptada,
                    "motivo_rechazo": d.motivo_rechazo,
                    "origen": d.origen.value if d.origen else None,
                    "resultado": d.resultado,
                    "timestamp": d.timestamp.isoformat() if d.timestamp else None,
                })
        decisiones.sort(key=lambda d: (d["fase"], d["paso"]))
        return decisiones

    @staticmethod
    def _serializar_veredicto(run: Any) -> dict[str, Any] | None:
        """Serializa el veredicto del defensor."""
        if run.veredicto is None:
            return None
        v = run.veredicto
        return {
            "resultado": v.resultado.value if v.resultado else None,
            "severidad": v.severidad,
            "resumen": v.resumen,
            "tecnicas": list(v.tecnicas),
            "evidencia_event_ids": list(v.evidencia_event_ids),
        }

    @staticmethod
    def _obtener_operator_id(body: Any) -> str:
        """Extrae operator_id del cuerpo de la petición."""
        if isinstance(body, dict):
            return str(body.get("operator_id", ""))
        return ""

    @staticmethod
    def _extraer_token_bearer(auth: str | None) -> str | None:
        """Extrae el token Bearer del header Authorization."""
        if not auth:
            return None
        partes = auth.strip().split()
        if len(partes) == 2 and partes[0].lower() == "bearer":
            return partes[1]
        return None

    # --- Parseo de evento API Gateway --------------------------------------

    @staticmethod
    def _parse_event(event: dict[str, Any]) -> tuple[str, str, dict[str, str], Any, dict[str, str]]:
        """Parsea un evento de API Gateway (formato 1.0 o 2.0)."""
        if "requestContext" in event and "http" in event.get("requestContext", {}):
            method = event["requestContext"]["http"].get("method", "")
            path = event.get("rawPath", "")
            headers = event.get("headers", {}) or {}
            body_raw = event.get("body")
            is_b64 = event.get("isBase64Encoded", False)
            path_params = event.get("pathParameters") or {}
        else:
            method = event.get("httpMethod", "")
            path = event.get("path", "")
            headers = event.get("headers", {}) or {}
            body_raw = event.get("body")
            is_b64 = event.get("isBase64Encoded", False)
            path_params = event.get("pathParameters") or {}

        body = ApiHandler._decode_body(body_raw, is_b64)
        headers_norm = {str(k).lower(): v for k, v in headers.items()}
        return method.upper(), path, headers_norm, body, path_params

    @staticmethod
    def _decode_body(body_raw: Any, is_b64: bool) -> Any:
        """Decodifica el cuerpo de la petición (base64 opcional, JSON o texto)."""
        if body_raw is None:
            return None
        if is_b64:
            import base64

            body_raw = base64.b64decode(body_raw).decode("utf-8")
        if isinstance(body_raw, str):
            if not body_raw.strip():
                return None
            try:
                return json.loads(body_raw)
            except json.JSONDecodeError:
                return body_raw
        return body_raw

    # --- Respuesta ----------------------------------------------------------

    @staticmethod
    def _response(status_code: int, body: Any) -> dict[str, Any]:
        """Construye una respuesta HTTP con headers CORS."""
        return {
            "statusCode": status_code,
            "headers": dict(CORS_HEADERS),
            "body": json.dumps(body, default=str),
        }
