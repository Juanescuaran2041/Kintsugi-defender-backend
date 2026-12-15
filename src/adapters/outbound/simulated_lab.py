"""Simulated adapter for AttackToolsPort (G2, task 2.3).

With `SIMULATED_LAB=1` the lab is simulated instead of calling AWS for real. A
technique returns `AccessDenied` (BLOCKED/DETECTED) **only if** the remediation
action that covers it has been applied, per the `COVERS` map (D13).

Implements `AttackToolsPort`. It needs a `RunRepository` to look up which
recommendations are applied on the current run.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from src.domain.entities.recommendation import (
    RemediationAction,
    COVERS,
    RecommendationStatus,
)
from src.domain.entities.attack_technique import TechniqueID, TechniqueStatus
from src.domain.ports.attack_tools_port import AttackToolsPort, TechniqueResult
from src.domain.ports.run_repository import RunRepository
from src.shared.config import Config

logger = logging.getLogger(__name__)

# Target ARN per technique (simulated).
TECHNIQUE_TARGET_ARN: dict[TechniqueID, str] = {
    TechniqueID.T1078_004: "arn:aws:sts::*:get-caller-identity",
    TechniqueID.T1087_004: "arn:aws:iam::*:user",
    TechniqueID.T1526: "arn:aws:s3:::*",
    TechniqueID.T1530: "arn:aws:s3:::decoy/*",
    TechniqueID.IAM_ESCALATION: "arn:aws:iam::*:policy",
}


class SimulatedLab(AttackToolsPort):
    """Simulated AttackToolsPort implementation for local development."""

    def __init__(
        self,
        config: Config,
        run_repository: RunRepository | None = None,
    ) -> None:
        self._config = config
        self._repo = run_repository
        self._run_id: str | None = None
        self._applied_actions: set[RemediationAction] = set()

    # --- Current run setup ----------------------------------------------

    def set_run_id(self, run_id: str) -> None:
        """Sets the current run and recomputes the applied actions."""
        self._run_id = run_id
        self._refresh_applied()

    def _refresh_applied(self) -> None:
        """Reloads the applied recommendations of the current run."""
        if self._repo is None:
            return
        self._applied_actions = set()
        if self._run_id is None:
            return
        for rec in self._repo.list_recommendations(self._run_id):
            if rec.status == RecommendationStatus.APPLIED:
                self._applied_actions.add(rec.action)

    # --- AttackToolsPort ----------------------------------------------

    def target_arn(self, technique_id: TechniqueID) -> str:
        """Returns the simulated target ARN of a technique."""
        return TECHNIQUE_TARGET_ARN.get(
            technique_id, f"arn:aws:simulated::*:{technique_id.value}"
        )

    def validate_target_arn(self, arn: str) -> bool:
        """In simulated mode every ARN is valid."""
        return True

    def execute(self, technique_id: TechniqueID) -> TechniqueResult:
        """Runs a simulated technique.

        Returns BLOCKED or DETECTED when an applied action covers this technique
        (per COVERS). Otherwise it returns SUCCESS.
        """
        # Reload the applied actions in case the run state changed.
        self._refresh_applied()

        # Check whether any applied action covers this technique.
        for action in self._applied_actions:
            coverage = COVERS.get(action, {})
            if technique_id in coverage:
                status = coverage[technique_id]
                logger.info(
                    "Technique %s on run %s: %s because of applied action %s",
                    technique_id,
                    self._run_id,
                    status.value,
                    action.value,
                )
                return TechniqueResult(
                    status=status,
                    raw_response=json.dumps(
                        {
                            "Error": {
                                "Code": "AccessDenied"
                                if status == TechniqueStatus.BLOCKED
                                else "Detected",
                                "Message": f"Access denied by the applied policy: {action.value}",
                            }
                        }
                    ),
                    error_detail=f"Blocked by the applied remediation: {action.value}",
                    resources=[],
                )

        # No applied remediation covers it: success.
        return TechniqueResult(
            status=TechniqueStatus.SUCCESS,
            raw_response=json.dumps(
                {"simulated": True, "technique": technique_id.value, "result": "success"}
            ),
            resources=[self.target_arn(technique_id)],
        )

    # --- RemediationPort -----------------------------------------------

    def apply(self, action: RemediationAction, run_id: str) -> None:
        """Nothing to change: execute() reads what is applied from the repository."""

    # --- Extra test-only API ---------------------------------------------

    def set_applied_actions(self, actions: set[RemediationAction]) -> None:
        """Sets the applied actions directly (test helper)."""
        self._applied_actions = set(actions)

    def reset(self) -> None:
        """Clears the state of the current run."""
        self._run_id = None
        self._applied_actions = set()
