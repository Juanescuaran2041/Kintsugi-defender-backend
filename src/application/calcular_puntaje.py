"""Caso de uso: calcular_puntaje (G1, tarea 1.6).

Calcula el puntaje antes y después del reataque usando la fórmula de D13:
  cobertura   = técnicas blocked/detected ÷ 5
  reducción   = 1 − recursos_tocados_después ÷ antes (0 en ataque inicial)
  detección   = max(0, 1 − segundos_hasta_detectar ÷ timeout)
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from src.domain.entities.run import Run, RunStatus
from src.domain.entities.tecnica_ataque import Fase, TecnicaStatus
from src.domain.ports.run_repository import RunRepository
from src.shared.exceptions import RunNotFoundError

TOTAL_TECNICAS = 5


@dataclass
class PuntajeBreakdown:
    cobertura: float  # 0-100
    reduccion: float  # 0-100
    deteccion: float  # 0-100


@dataclass
class CalcularPuntajeResult:
    run: Run
    score_before: int | None
    score_after: int | None
    delta: int | None
    breakdown: PuntajeBreakdown | None


class CalcularPuntaje:
    """Caso de uso: calcula puntaje antes y después del reataque."""

    def __init__(
        self,
        run_repository: RunRepository,
        deteccion_timeout_seconds: int = 300,
    ) -> None:
        self._repo = run_repository
        self._deteccion_timeout = deteccion_timeout_seconds

    def ejecutar(self, run_id: str) -> CalcularPuntajeResult:
        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        # Técnicas de la fase initial (ataque original).
        tecnicas_initial = self._repo.list_tecnicas(run_id, Fase.INITIAL)

        # Técnicas de la fase reattack (ya con CUBRE aplicado por ejecutar_ataque).
        tecnicas_reattack = self._repo.list_tecnicas(run_id, Fase.REATTACK)

        # --- Puntaje antes (ataque inicial) ---
        cobertura_before = self._calcular_cobertura(tecnicas_initial)
        reduccion_before = 0.0  # En ataque inicial no hay reducción aún
        deteccion_before = self._calcular_deteccion(run)

        score_before = self._promediar(cobertura_before, reduccion_before, deteccion_before)

        # --- Puntaje después (reataque con remediaciones aplicadas) ---
        if tecnicas_reattack:
            cobertura_after = self._calcular_cobertura(tecnicas_reattack)
            reduccion_after = self._calcular_reduccion(
                run.recursos_tocados or [],
                tecnicas_initial,
                tecnicas_reattack,
            )
            deteccion_after = deteccion_before
            score_after = self._promediar(cobertura_after, reduccion_after, deteccion_after)
        else:
            score_after = None
            cobertura_after = 0.0
            reduccion_after = 0.0
            deteccion_after = deteccion_before

        delta = None
        if score_before is not None and score_after is not None:
            delta = int(round(score_after - score_before))

        # Guardar en el run.
        run.score_before = score_before
        run.score_after = score_after
        run.score_breakdown = {
            "cobertura_before": cobertura_before,
            "reduccion_before": reduccion_before,
            "deteccion_before": deteccion_before,
            "cobertura_after": cobertura_after,
            "reduccion_after": reduccion_after,
            "deteccion_after": deteccion_after,
        }
        run.status = RunStatus.SCORING
        run.updated_at = datetime.now(timezone.utc)
        self._repo.save_run(run)

        return CalcularPuntajeResult(
            run=run,
            score_before=score_before,
            score_after=score_after,
            delta=delta,
            breakdown=PuntajeBreakdown(
                cobertura=cobertura_after,
                reduccion=reduccion_after,
                deteccion=deteccion_after,
            ),
        )

    def _calcular_cobertura(self, tecnicas: list) -> float:
        """Porcentaje de técnicas con estado blocked o detected."""
        if not tecnicas:
            return 0.0
        protegidas = sum(
            1 for t in tecnicas
            if t.status in (TecnicaStatus.BLOCKED, TecnicaStatus.DETECTED)
        )
        return (protegidas / TOTAL_TECNICAS) * 100.0

    def _calcular_reduccion(
        self,
        recursos_tocados: list[str],
        tecnicas_initial: list,
        tecnicas_reattack: list,
    ) -> float:
        """1 − recursos_tocados_después ÷ antes."""
        if not recursos_tocados:
            return 0.0
        # En la fase initial, todos los recursos que se tocaron son el "antes".
        recursos_antes = set()
        for t in tecnicas_initial:
            recursos_antes.update(t.recursos or [])

        if not recursos_antes:
            return 0.0

        recursos_despues = set(recursos_tocados)
        # Recursos que todavía están expuestos después del reataque
        expuestos = recursos_despues - recursos_antes  # nuevos (no debería pasar)
        # En realidad: reducción = cuántos de los originales ya no se tocaron
        restantes = recursos_antes & recursos_despues
        reduccion = 1.0 - (len(restantes) / len(recursos_antes))
        return max(0.0, min(1.0, reduccion)) * 100.0

    def _calcular_deteccion(self, run: Run) -> float:
        """max(0, 1 − segundos_hasta_detectar ÷ timeout)."""
        if run.segundos_deteccion is None:
            return 0.0
        valor = max(0.0, 1.0 - (run.segundos_deteccion / self._deteccion_timeout))
        return valor * 100.0

    @staticmethod
    def _promediar(cobertura: float, reduccion: float, deteccion: float) -> int:
        return int(round((cobertura + reduccion + deteccion) / 3.0))
