"""Use case: calculate_score (G1, task 1.6).

Computes the score before and after the reattack with the D13 formula:
  coverage  = blocked/detected techniques / 5
  reduction = 1 - resources_touched_after / before (0 on the initial attack)
  detection = max(0, 1 - seconds_until_detected / timeout)
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from src.domain.entities.run import Run, RunStatus
from src.domain.entities.attack_technique import Phase, TechniqueStatus
from src.domain.ports.run_repository import RunRepository
from src.shared.exceptions import RunNotFoundError

TOTAL_TECHNIQUES = 5


@dataclass
class ScoreBreakdown:
    coverage: float  # 0-100
    reduction: float  # 0-100
    detection: float  # 0-100


@dataclass
class CalculateScoreResult:
    run: Run
    score_before: int | None
    score_after: int | None
    delta: int | None
    breakdown: ScoreBreakdown | None


class CalculateScore:
    """Use case: computes the score before and after the reattack."""

    def __init__(
        self,
        run_repository: RunRepository,
        detection_timeout_seconds: int = 300,
    ) -> None:
        self._repo = run_repository
        self._detection_timeout = detection_timeout_seconds

    def execute(self, run_id: str) -> CalculateScoreResult:
        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        # Techniques of the initial phase (the original attack).
        initial_techniques = self._repo.list_techniques(run_id, Phase.INITIAL)

        # Techniques of the reattack phase (COVERS already applied by execute_attack).
        reattack_techniques = self._repo.list_techniques(run_id, Phase.REATTACK)

        # --- Score before (initial attack) ---
        coverage_before = self._coverage(initial_techniques)
        reduction_before = 0.0  # no reduction yet on the initial attack
        detection_before = self._detection(run)

        score_before = self._average(coverage_before, reduction_before, detection_before)

        # --- Score after (reattack with the remediations applied) ---
        if reattack_techniques:
            coverage_after = self._coverage(reattack_techniques)
            reduction_after = self._reduction(initial_techniques, reattack_techniques)
            detection_after = detection_before
            score_after = self._average(coverage_after, reduction_after, detection_after)
        else:
            score_after = None
            coverage_after = 0.0
            reduction_after = 0.0
            detection_after = detection_before

        delta = None
        if score_before is not None and score_after is not None:
            delta = int(round(score_after - score_before))

        # Persist it on the run.
        run.score_before = score_before
        run.score_after = score_after
        run.score_breakdown = {
            "cobertura_before": coverage_before,
            "reduccion_before": reduction_before,
            "deteccion_before": detection_before,
            "cobertura_after": coverage_after,
            "reduccion_after": reduction_after,
            "deteccion_after": detection_after,
        }
        run.status = RunStatus.SCORING
        run.updated_at = datetime.now(timezone.utc)
        self._repo.save_run(run)

        return CalculateScoreResult(
            run=run,
            score_before=score_before,
            score_after=score_after,
            delta=delta,
            breakdown=ScoreBreakdown(
                coverage=coverage_after,
                reduction=reduction_after,
                detection=detection_after,
            ),
        )

    def _coverage(self, techniques: list) -> float:
        """Percentage of techniques whose status is blocked or detected."""
        if not techniques:
            return 0.0
        protected = sum(
            1 for t in techniques
            if t.status in (TechniqueStatus.BLOCKED, TechniqueStatus.DETECTED)
        )
        return (protected / TOTAL_TECHNIQUES) * 100.0

    def _reduction(self, initial_techniques: list, reattack_techniques: list) -> float:
        """1 - resources reached on the reattack / on the initial attack (D13)."""
        before = {r for t in initial_techniques for r in t.resources}
        if not before:
            return 0.0
        after = {r for t in reattack_techniques for r in t.resources}
        return max(0.0, 1.0 - len(after) / len(before)) * 100.0

    def _detection(self, run: Run) -> float:
        """max(0, 1 - seconds_until_detected / timeout)."""
        if run.detection_seconds is None:
            return 0.0
        value = max(0.0, 1.0 - (run.detection_seconds / self._detection_timeout))
        return value * 100.0

    @staticmethod
    def _average(coverage: float, reduction: float, detection: float) -> int:
        return int(round((coverage + reduction + detection) / 3.0))
