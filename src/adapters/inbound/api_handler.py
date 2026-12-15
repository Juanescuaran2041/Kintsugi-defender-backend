"""HTTP API handler for Kintsugi Defender (G4, task 4.1).

Exposes the 9 endpoints of the design.md contract over API Gateway:
- POST /runs                         -> create a Run and start Step Functions (202)
- GET  /runs/{runId}/status          -> status polling (techniques, decisions, verdict)
- GET  /runs/{runId}/timeline        -> list of findings
- GET  /runs/{runId}/recommendations -> list of recommendations
- POST /runs/{runId}/recommendations/{recId}/approve  -> approve (200 / 409)
- POST /runs/{runId}/recommendations/{recId}/reject   -> reject (200)
- POST /runs/{runId}/verify-evidence                  -> seal + verify (200 / 422)
- POST /killswitch                   -> engage the kill switch (200)
- GET  /runs/{runId}/score           -> score before/after (200 / 422)

Validates the operator token in Authorization: Bearer (D12).
It never exposes a stack trace to the client (D4: 400/401/404/409/422, no traces).

The response body keys stay in Spanish: they are the wire contract the dashboard
already consumes.
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Callable

from src.application.apply_recommendations import (
    ApplyRecommendations,
    UnapprovedRecommendationError,
)
from src.application.approve_recommendation import (
    ApproveRecommendation,
    RecommendationNotFoundError,
    RecommendationAlreadyDecidedError,
)
from src.application.consult_assistant import ConsultAssistant
from src.application.predict_review import predict_review
from src.application.verify_evidence import VerifyEvidence
from src.domain.entities.decision import AttackerDecision, AttackerDecisionSource, Verdict, VerdictResult
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.entities.attack_technique import CATALOG, Phase, TechniqueID
from src.domain.ports.chat_engine import ChatEngine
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
    """A handled API error: it maps to an HTTP status with no stack trace."""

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
    """HTTP API handler. Every dependency is injected for testing."""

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
        chat_engine: ChatEngine,
        resume_workflow: Callable[[str], None] = lambda task_token: None,
        review_explainer: ReasoningEngine | None = None,
    ) -> None:
        self._review_explainer = review_explainer
        self._repo = run_repository
        self._kill_switch = kill_switch
        self._evidence_store = evidence_store
        self._start_execution = start_execution
        self._validate_token = validate_token
        self._resume_workflow = resume_workflow

        # Use cases (ports injected).
        self._approve = ApproveRecommendation(run_repository)
        self._apply = ApplyRecommendations(run_repository, remediation_port)
        self._verify_evidence = VerifyEvidence(run_repository, evidence_store)
        self._assistant = ConsultAssistant(run_repository, chat_engine)
        self._execute_attack = None  # type: ignore[assignment]
        self._investigate_incident = None  # type: ignore[assignment]
        self._generate_recommendation = None  # type: ignore[assignment]

        self._reasoning_engine = reasoning_engine
        self._log_query = log_query

    # --- Lambda entry point --------------------------------------------------

    def lambda_handler(self, event: dict[str, Any], context: Any) -> dict[str, Any]:
        """AWS Lambda entry point (API Gateway HTTP API, format 1.0 or 2.0)."""
        try:
            method, path, headers, body, path_params = self._parse_event(event)
        except Exception as exc:  # noqa: BLE001 - malformed event
            logger.warning("Could not parse the event: %s", exc)
            return self._response(400, {
                "error": "VALIDATION_ERROR",
                "message": "Evento de entrada inválido",
            })

        # CORS preflight: never validates the token.
        if method == "OPTIONS":
            return self._response(200, {})

        # Operator token validation (D12).
        auth = headers.get("authorization") or headers.get("Authorization")
        token = self._extract_bearer_token(auth)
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
        except RecommendationAlreadyDecidedError as exc:
            rec_id = exc.args[0] if exc.args else str(exc)
            return self._response(409, {
                "error": "ALREADY_DECIDED",
                "message": f"La recomendación '{rec_id}' ya tiene una decisión registrada.",
            })
        except RecommendationNotFoundError as exc:
            rec_id = exc.args[0] if exc.args else str(exc)
            return self._response(404, {
                "error": "NOT_FOUND",
                "message": f"La recomendación '{rec_id}' no fue encontrada.",
            })
        except ValidationError as exc:
            return self._response(400, {
                "error": "VALIDATION_ERROR",
                "message": str(exc),
                "field": exc.field,
            })
        except Exception as exc:  # noqa: BLE001 - never leak a stack trace to the client
            logger.exception("Unhandled error in the API handler")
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

        if method == "POST" and path == "/review":
            return self._response(200, predict_review(body, self._review_explainer))
        if method == "POST" and path == "/runs":
            return self._handle_post_runs(body)
        if method == "POST" and path == "/killswitch":
            return self._handle_post_killswitch(body)

        run_id = path_params.get("runId")
        rec_id = path_params.get("recId")

        # Fallback: pull run_id out of the path when API Gateway did not put it in pathParameters.
        if run_id is None and path.startswith("/runs/"):
            parts = path.strip("/").split("/")
            if len(parts) >= 2:
                run_id = parts[1]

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
            if method == "POST" and path == f"/runs/{run_id}/chat":
                return self._handle_post_chat(run_id, body)
            if method == "GET" and path == f"/runs/{run_id}/score":
                return self._handle_get_score(run_id)

        raise _ApiError(404, "NOT_FOUND", "Endpoint no encontrado.")

    # --- Endpoints ----------------------------------------------------------

    def _handle_post_runs(self, body: Any) -> dict[str, Any]:
        """POST /runs - creates a run and starts Step Functions (202)."""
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
        now = datetime.now(timezone.utc)
        mode = RunMode.LIVE if mode_str == "live" else RunMode.REPLAY

        run = Run(
            run_id=run_id,
            mode=mode,
            status=RunStatus.PENDING,
            created_at=now,
            updated_at=now,
        )
        self._repo.save_run(run)

        execution_arn = self._start_execution({"run_id": run_id, "mode": mode_str})
        run.execution_arn = execution_arn
        run.updated_at = now
        self._repo.save_run(run)

        return self._response(202, {
            "run_id": run_id,
            "execution_arn": execution_arn,
            "status": "pending",
            "created_at": now.isoformat(),
        })

    def _handle_get_status(self, run_id: str) -> dict[str, Any]:
        """GET /runs/{runId}/status - status polling."""
        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        techniques = self._build_techniques(run_id)
        decisions = self._serialize_decisions(run_id)
        verdict = self._serialize_verdict(run)

        return self._response(200, {
            "run_id": run.run_id,
            "execution_arn": run.execution_arn,
            "status": run.status.value,
            "mode": run.mode.value,
            "created_at": run.created_at.isoformat() if run.created_at else None,
            "updated_at": run.updated_at.isoformat() if run.updated_at else None,
            "score_before": run.score_before,
            "score_after": run.score_after,
            "tecnicas": techniques,
            "decisiones": decisions,
            "veredicto": verdict,
        })

    def _handle_get_timeline(self, run_id: str) -> dict[str, Any]:
        """GET /runs/{runId}/timeline - timeline of findings."""
        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        findings = self._repo.list_findings(run_id)
        timeline = [
            {
                "hallazgo_id": h.finding_id,
                "event_id": h.event_id,
                "timestamp": h.timestamp,
                "event_name": h.event_name,
                "source_ip": h.source_ip,
                "user_agent": h.user_agent,
                "tecnica_mitre": h.mitre_technique,
                "descripcion": h.description,
            }
            for h in findings
        ]
        timeline.sort(key=lambda e: e["timestamp"] or "")
        return self._response(200, {"run_id": run_id, "timeline": timeline})

    def _handle_get_recommendations(self, run_id: str) -> dict[str, Any]:
        """GET /runs/{runId}/recommendations - list of recommendations."""
        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        recommendations = self._repo.list_recommendations(run_id)
        data = [
            {
                "rec_id": r.rec_id,
                "tipo": r.type.value,
                "descripcion": r.description,
                "justificacion": r.justification,
                "evidencia_event_ids": r.evidence_event_ids,
                "cambio_concreto": r.concrete_change,
                "nivel_riesgo": r.risk_level.value,
                "estado": r.status.value,
            }
            for r in recommendations
        ]
        return self._response(200, {"run_id": run_id, "recommendations": data})

    def _handle_post_approve(self, run_id: str, rec_id: str, body: Any) -> dict[str, Any]:
        """POST /runs/{runId}/recommendations/{recId}/approve."""
        operator_id = self._extract_operator_id(body)
        result = self._approve.approve(run_id, rec_id, operator_id)
        self._resume_if_complete(run_id, result.all_decided)
        return self._response(200, {
            "rec_id": result.rec_id,
            "estado": result.status.value,
            "operator_id": result.operator_id,
            "decision_timestamp": result.decision_timestamp,
        })

    def _handle_post_reject(self, run_id: str, rec_id: str, body: Any) -> dict[str, Any]:
        """POST /runs/{runId}/recommendations/{recId}/reject."""
        operator_id = self._extract_operator_id(body)
        reason = body.get("reason") if isinstance(body, dict) else None
        result = self._approve.reject(run_id, rec_id, operator_id, reason)
        self._resume_if_complete(run_id, result.all_decided)
        return self._response(200, {
            "rec_id": result.rec_id,
            "estado": result.status.value,
            "operator_id": result.operator_id,
            "decision_timestamp": result.decision_timestamp,
        })

    def _handle_post_chat(self, run_id: str, body: Any) -> dict[str, Any]:
        """POST /runs/{runId}/chat - answers a question about the run.

        The only trust boundary of the chat: the adapter sends whatever it is
        given to a provider billed per token, and the run context is built
        server-side, so nothing here may widen what the model sees.
        """
        def invalid() -> None:
            raise _ApiError(400, "VALIDATION_ERROR", "El cuerpo de la petición del chat es inválido.", field="body")

        if not isinstance(body, dict) or body.keys() - {"message", "history"}:
            invalid()
        message = body.get("message")
        if not isinstance(message, str) or not 1 <= len(message.strip()) <= 1000:
            invalid()

        # The dashboard sends at most the last three turns, oldest first.
        history = body.get("history", [])
        if not isinstance(history, list) or len(history) > 6 or len(history) % 2:
            invalid()
        contents = []
        for index, item in enumerate(history):
            role, limit = ("user", 1000) if index % 2 == 0 else ("assistant", 2000)
            # An extra key, or role "system", is how a prompt injection arrives.
            if not isinstance(item, dict) or set(item) != {"role", "content"}:
                invalid()
            content = item["content"]
            if item["role"] != role or not isinstance(content, str) or not 1 <= len(content.strip()) <= limit:
                invalid()
            contents.append(content.strip())
        pairs = tuple(zip(contents[::2], contents[1::2]))

        try:
            answer = self._assistant.execute(run_id, message.strip(), pairs)
        except InfrastructureError as exc:
            # The operator only sees "unavailable", so the reason has to be logged
            # or a provider quota looks the same as a timeout.
            logger.warning("Chat unavailable for run %s: %s", run_id, exc)
            # Not mapped in handle(), so without this the operator gets a 500.
            raise _ApiError(503, "CHAT_UNAVAILABLE", "El asistente no está disponible.") from None
        return self._response(200, {"answer": answer})

    def _handle_post_verify_evidence(self, run_id: str) -> dict[str, Any]:
        """POST /runs/{runId}/verify-evidence - seal and verify the evidence."""
        result = self._verify_evidence.execute(run_id)
        if result.integrity == "tampered":
            raise _ApiError(
                422, "EVIDENCE_TAMPERED",
                "El hash recalculado no coincide con el manifiesto.",
                extra={
                    "sha256_stored": result.sha256_stored,
                    "sha256_calculated": result.sha256_calculated,
                },
            )
        return self._response(200, {
            "run_id": run_id,
            "evidencia_id": result.evidence.evidence_id,
            "sha256_stored": result.sha256_stored,
            "sha256_calculated": result.sha256_calculated,
            "integrity": result.integrity,
            "sealed_at": result.sealed_at,
        })

    def _handle_post_killswitch(self, body: Any) -> dict[str, Any]:
        """POST /killswitch - engage the kill switch."""
        operator_id = self._extract_operator_id(body)
        self._kill_switch.activate()
        now = datetime.now(timezone.utc)
        return self._response(200, {
            "killswitch": "activated",
            "activated_at": now.isoformat(),
            "operator_id": operator_id,
        })

    def _handle_get_score(self, run_id: str) -> dict[str, Any]:
        """GET /runs/{runId}/score - score before/after."""
        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        if run.score_after is None or run.score_before is None:
            raise _ApiError(
                422, "SCORE_NOT_READY",
                "El Run aún no ha completado el ciclo completo.",
            )
        detail = run.score_breakdown or {}
        return self._response(200, {
            "run_id": run_id,
            "score_before": run.score_before,
            "score_after": run.score_after,
            "delta": run.score_after - run.score_before,
            "breakdown": {
                key: detail.get(f"{key}_after", 0.0)
                for key in ("cobertura", "reduccion", "deteccion")
            },
        })

    # --- Internal helpers -----------------------------------------------------

    def _resume_if_complete(self, run_id: str, all_decided: bool) -> None:
        """The last decision resumes the workflow at WaitApproval (D8)."""
        run = self._repo.get_run(run_id) if all_decided else None
        if run is not None and run.task_token:
            self._resume_workflow(run.task_token)

    def _build_techniques(self, run_id: str) -> list[dict[str, Any]]:
        """Maps the initial/reattack techniques plus decisions into the D15 shape."""
        initial_techniques = self._repo.list_techniques(run_id, Phase.INITIAL)
        reattack_techniques = self._repo.list_techniques(run_id, Phase.REATTACK)

        status_by_technique: dict[str, dict[str, str | None]] = {}
        for technique_id, _, _ in CATALOG:
            status_by_technique[technique_id.value] = {"inicial": None, "reataque": None}

        for t in initial_techniques:
            status_by_technique[t.technique_id]["inicial"] = (
                t.status.value if hasattr(t.status, "value") else t.status
            )
        for t in reattack_techniques:
            status_by_technique[t.technique_id]["reataque"] = (
                t.status.value if hasattr(t.status, "value") else t.status
            )

        initial_decisions = {
            d.proposed_technique: d
            for d in self._repo.list_decisions(run_id, "initial")
        }
        reattack_decisions = {
            d.proposed_technique: d
            for d in self._repo.list_decisions(run_id, "reattack")
        }

        result: list[dict[str, Any]] = []
        for technique_id, name, description in CATALOG:
            key = technique_id.value
            statuses = status_by_technique[key]
            decision = reattack_decisions.get(key) or initial_decisions.get(key)
            explanation = decision.reasoning if decision else None
            result.append({
                "id": key,
                "inicial": statuses["inicial"],
                "reataque": statuses["reataque"],
                "explicacion": explanation,
            })
        return result

    def _serialize_decisions(self, run_id: str) -> list[dict[str, Any]]:
        """Serializes the attacker decisions (the log book)."""
        decisions: list[dict[str, Any]] = []
        for phase in ("initial", "reattack"):
            for d in self._repo.list_decisions(run_id, phase):
                decisions.append({
                    "paso": d.step,
                    "fase": d.phase,
                    "observacion": d.observation,
                    "razonamiento": d.reasoning,
                    "tecnica_propuesta": d.proposed_technique,
                    "aceptada": d.accepted,
                    "motivo_rechazo": d.rejection_reason,
                    "origen": d.source.value if d.source else None,
                    "resultado": d.result,
                    "timestamp": d.timestamp.isoformat() if d.timestamp else None,
                })
        decisions.sort(key=lambda d: (d["fase"], d["paso"]))
        return decisions

    @staticmethod
    def _serialize_verdict(run: Any) -> dict[str, Any] | None:
        """Serializes the defender verdict."""
        if run.verdict is None:
            return None
        v = run.verdict
        return {
            "resultado": v.result.value if v.result else None,
            "severidad": v.severity,
            "resumen": v.summary,
            "tecnicas": list(v.techniques),
            "evidencia_event_ids": list(v.evidence_event_ids),
        }

    @staticmethod
    def _extract_operator_id(body: Any) -> str:
        """Pulls operator_id out of the request body."""
        if isinstance(body, dict):
            return str(body.get("operator_id", ""))
        return ""

    @staticmethod
    def _extract_bearer_token(auth: str | None) -> str | None:
        """Pulls the Bearer token out of the Authorization header."""
        if not auth:
            return None
        parts = auth.strip().split()
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return parts[1]
        return None

    # --- API Gateway event parsing --------------------------------------------

    @staticmethod
    def _parse_event(event: dict[str, Any]) -> tuple[str, str, dict[str, str], Any, dict[str, str]]:
        """Parses an API Gateway event (format 1.0 or 2.0)."""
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
        """Decodes the request body (optional base64, then JSON or plain text)."""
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

    # --- Response --------------------------------------------------------------

    @staticmethod
    def _response(status_code: int, body: Any) -> dict[str, Any]:
        """Builds an HTTP response with the CORS headers."""
        return {
            "statusCode": status_code,
            "headers": dict(CORS_HEADERS),
            "body": json.dumps(body, default=str),
        }
