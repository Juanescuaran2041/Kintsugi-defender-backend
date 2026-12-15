"""Task handler for Step Functions (G4, task 4.2).

Dispatches on ``action`` to the matching use case of the Purple Team workflow
(design.md):

- ``init_run``         -> creates the Run, resets the kill switch and the lab (D8, D10, D16)
- ``check_killswitch`` -> reads the kill switch state
- ``execute_attack``   -> runs one attack phase (initial / reattack)
- ``investigate``      -> investigates the incident (CloudTrail, findings, verdict)
- ``recommend``        -> generates remediation recommendations
- ``wait_approval``    -> stores task_token and leaves the run awaiting approval (D8)
- ``apply``            -> applies the approved recommendations
- ``reattack``         -> runs the reattack phase
- ``score``            -> computes the score before/after
- ``seal``             -> seals and verifies the evidence
- ``mark_interrupted`` -> marks the run as interrupted

Every dependency (ports and use cases) is injected for testing.
It never exposes a stack trace to the client.
"""

from __future__ import annotations

import json
import logging
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from typing import Any

from src.application.apply_recommendations import (
    ApplyRecommendations,
    UnapprovedRecommendationError,
)
from src.application.approve_recommendation import ApproveRecommendation
from src.application.calculate_score import CalculateScore
from src.application.execute_attack import ExecuteAttack
from src.application.generate_recommendation import GenerateRecommendation
from src.application.investigate_incident import InvestigateIncident
from src.application.verify_evidence import VerifyEvidence
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.entities.attack_technique import Phase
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


def _serialize(obj: Any) -> Any:
    """Turns dataclasses, enums and datetimes into JSON-serializable structures."""
    if isinstance(obj, datetime):
        return obj.isoformat()
    if hasattr(obj, "value") and isinstance(obj.value, (str, int, float, bool)):
        return obj.value
    if is_dataclass(obj):
        return {k: _serialize(v) for k, v in asdict(obj).items()}
    if isinstance(obj, dict):
        return {k: _serialize(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_serialize(v) for v in obj]
    return obj


class TaskHandler:
    """Step Functions task handler. Every port is injected."""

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

        # Use cases (ports injected).
        self._execute_attack = ExecuteAttack(
            run_repository, reasoning_engine, attack_tools, kill_switch, config
        )
        self._investigate_incident = InvestigateIncident(
            run_repository, log_query, reasoning_engine, config.replay_dataset_s3_path
        )
        self._remediation = remediation_port
        self._generate_recommendation = GenerateRecommendation(
            run_repository, reasoning_engine
        )
        self._approve_recommendation = ApproveRecommendation(run_repository)
        self._apply_recommendations = ApplyRecommendations(
            run_repository, remediation_port
        )
        self._calculate_score = CalculateScore(run_repository)
        self._verify_evidence = VerifyEvidence(
            run_repository, evidence_store
        )

    # --- Lambda entry point ------------------------------------------------

    def lambda_handler(self, event: dict[str, Any], context: Any) -> dict[str, Any]:
        """AWS Lambda entry point (Step Functions). Dispatches on ``action``."""
        try:
            action = event.get("action")
            if not action:
                return self._error(400, "VALIDATION_ERROR", "The 'action' field is missing.")
            return self.dispatch(action, event)
        except RunNotFoundError as exc:
            return self._error(404, "NOT_FOUND", f"Run '{exc.args[0] if exc.args else exc}' not found.")
        except UnapprovedRecommendationError:
            return self._error(400, "VALIDATION_ERROR", "There are no approved recommendations to apply on this run.")
        except TokenLimitExceededError as exc:
            return self._error(400, "VALIDATION_ERROR", str(exc))
        except Exception as exc:  # noqa: BLE001 - never leak a stack trace
            logger.exception("Unhandled error in the task handler (action=%s)", action)
            return self._error(500, "INTERNAL_ERROR", "Internal server error.")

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

    def dispatch(self, action: str, event: dict[str, Any]) -> dict[str, Any]:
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
        return self._error(400, "VALIDATION_ERROR", f"Unknown action: {action}")

    # --- Actions ------------------------------------------------------------

    def _handle_init_run(self, event: dict[str, Any]) -> dict[str, Any]:
        """Resets the kill switch and the lab; creates the Run if the API did not (D10, D16)."""
        run_id = event["run_id"]
        mode_str = event.get("mode", "live")
        now = datetime.now(timezone.utc)

        mode = RunMode.LIVE if mode_str == "live" else RunMode.REPLAY

        if self._repo.get_run(run_id) is None:
            self._repo.save_run(
                Run(
                    run_id=run_id,
                    mode=mode,
                    status=RunStatus.PENDING,
                    created_at=now,
                    updated_at=now,
                )
            )

        self._kill_switch.deactivate()
        self._remediation.reset()

        return self._ok(
            {
                "run_id": run_id,
                "status": "pending",
                "mode": mode_str,
                "created_at": now.isoformat(),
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
        phase_str = event.get("phase", "initial")
        phase = Phase.INITIAL if phase_str == "initial" else Phase.REATTACK

        result = self._execute_attack.execute(run_id, phase)
        return self._ok(_serialize(result))

    def _handle_investigate(self, event: dict[str, Any]) -> dict[str, Any]:
        run_id = event["run_id"]
        start_time = event.get("start_time", "")
        end_time = event.get("end_time", "")
        timeout_seconds = int(event.get("timeout_seconds", 780))

        result = self._investigate_incident.execute(
            run_id, start_time, end_time, timeout_seconds
        )
        return self._ok(_serialize(result))

    def _handle_recommend(self, event: dict[str, Any]) -> dict[str, Any]:
        run_id = event["run_id"]
        result = self._generate_recommendation.execute(run_id)
        return self._ok(_serialize(result))

    def _handle_wait_approval(self, event: dict[str, Any]) -> dict[str, Any]:
        """Stores the task_token and leaves the run awaiting approval (D8)."""
        run_id = event["run_id"]
        task_token = event["task_token"]
        now = datetime.now(timezone.utc)

        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        run.task_token = task_token
        run.status = RunStatus.AWAITING_APPROVAL
        run.updated_at = now
        self._repo.save_run(run)

        return self._ok(
            {
                "run_id": run_id,
                "task_token": task_token,
                "status": "awaiting_approval",
                "updated_at": now.isoformat(),
            }
        )

    def _handle_apply(self, event: dict[str, Any]) -> dict[str, Any]:
        run_id = event["run_id"]
        try:
            result = self._apply_recommendations.execute(run_id)
        except UnapprovedRecommendationError:
            # Rejecting everything is a valid decision: the reattack runs unchanged (R7.4).
            return self._ok({"run_id": run_id, "applied": []})
        return self._ok(_serialize(result))

    def _handle_reattack(self, event: dict[str, Any]) -> dict[str, Any]:
        run_id = event["run_id"]
        result = self._execute_attack.execute(run_id, Phase.REATTACK)
        return self._ok(_serialize(result))

    def _handle_score(self, event: dict[str, Any]) -> dict[str, Any]:
        run_id = event["run_id"]
        result = self._calculate_score.execute(run_id)
        return self._ok(_serialize(result))

    def _handle_seal(self, event: dict[str, Any]) -> dict[str, Any]:
        run_id = event["run_id"]
        result = self._verify_evidence.execute(run_id, seal=True)
        result.run.status = RunStatus.COMPLETED
        self._repo.save_run(result.run)
        return self._ok(_serialize(result))

    def _handle_mark_interrupted(self, event: dict[str, Any]) -> dict[str, Any]:
        run_id = event["run_id"]
        reason = event.get("reason", "Kill switch engaged")
        now = datetime.now(timezone.utc)

        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        status = RunStatus(event.get("status", "interrupted"))
        run.status = status
        run.interrupted_reason = reason
        run.updated_at = now
        self._repo.save_run(run)

        return self._ok(
            {
                "run_id": run_id,
                "status": status.value,
                "reason": reason,
                "updated_at": now.isoformat(),
            }
        )
