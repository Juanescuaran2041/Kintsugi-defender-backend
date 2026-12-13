"""Caso de uso: generar_recomendacion (G1, tarea 1.3).

Genera 1–5 recomendaciones de remediación ordenadas por riesgo, ligadas a
eventIDs de CloudTrail, con acciones del catálogo cerrado (D7).
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from src.domain.entities.decision import Veredicto
from src.domain.entities.hallazgo import Hallazgo
from src.domain.entities.recomendacion import (
    AccionRemediacion,
    EstadoRecomendacion,
    NivelRiesgo,
    Recomendacion,
    TipoRecomendacion,
)
from src.domain.entities.run import Run, RunStatus
from src.domain.ports.run_repository import RunRepository
from src.domain.ports.reasoning_engine import ReasoningEngine
from src.shared.exceptions import RunNotFoundError

logger = logging.getLogger(__name__)

# Acciones del catálogo cerrado (D7) como strings para validación.
ACCIONES_VALIDAS = {a.value for a in AccionRemediacion}
TIPOS_VALIDOS = {t.value for t in TipoRecomendacion}
NIVELES_VALIDOS = {n.value for n in NivelRiesgo}


@dataclass
class GenerarRecomendacionResult:
    run: Run
    recomendaciones: list[Recomendacion]


class GenerarRecomendacion:
    """Caso de uso: genera recomendaciones de remediación para un run."""

    def __init__(
        self,
        run_repository: RunRepository,
        reasoning_engine: ReasoningEngine,
    ) -> None:
        self._repo = run_repository
        self._llm = reasoning_engine

    def ejecutar(self, run_id: str) -> GenerarRecomendacionResult:
        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        # Obtener hallazgos de la investigación.
        hallazgos = self._repo.list_hallazgos(run_id)

        # Obtener veredicto si existe.
        veredicto = run.veredicto

        # Pedir recomendaciones al LLM.
        recomendaciones_llm = self._pedir_recomendaciones_llm(run_id, hallazgos, veredicto)

        # Validar y construir objetos Recomendacion.
        recomendaciones: list[Recomendacion] = []
        for i, rec_data in enumerate(recomendaciones_llm[:5]):
            try:
                rec = self._construir_recomendacion(run_id, i + 1, rec_data, hallazgos)
                recomendaciones.append(rec)
            except (ValueError, KeyError) as e:
                logger.warning("Recomendación %d inválida: %s", i + 1, e)
                continue

        # Ordenar por nivel de riesgo (critico > alto > medio > bajo).
        orden_riesgo = {
            NivelRiesgo.CRITICO: 0,
            NivelRiesgo.ALTO: 1,
            NivelRiesgo.MEDIO: 2,
            NivelRiesgo.BAJO: 3,
        }
        recomendaciones.sort(key=lambda r: orden_riesgo.get(r.nivel_riesgo, 99))

        # Guardar recomendaciones.
        for rec in recomendaciones:
            self._repo.save_recomendacion(rec)

        # Actualizar estado del run.
        run.status = RunStatus.AWAITING_APPROVAL
        run.updated_at = datetime.now(timezone.utc)
        self._repo.save_run(run)

        return GenerarRecomendacionResult(
            run=run,
            recomendaciones=recomendaciones,
        )

    def _pedir_recomendaciones_llm(
        self,
        run_id: str,
        hallazgos: list[Hallazgo],
        veredicto: Veredicto | None,
    ) -> list[dict[str, Any]]:
        """Pide al LLM que genere recomendaciones. Retorna lista de dicts."""
        hallazgos_resumen = "\n".join(
            f"- {h.event_id}: {h.event_name} ({h.tecnica_mitre}) desde {h.source_ip}"
            for h in hallazgos[:20]
        ) or "(ninguno)"

        veredicto_texto = ""
        if veredicto:
            veredicto_texto = (
                f"\nVeredicto del defensor: {veredicto.resultado.value} "
                f"(severidad: {veredicto.severidad}) - {veredicto.resumen}"
            )

        system_prompt = (
            "Eres un analista de seguridad en un laboratorio de ciberseguridad aislado. "
            "Dado los hallazgos de CloudTrail y el veredicto del defensor, genera 1-5 "
            "recomendaciones de remediación. Cada recomendación debe tener: "
            '"tipo" (politica_iam, regla_deteccion, alarma), '
            '"descripcion", "justificacion", "evidencia_event_ids", '
            '"cambio_concreto" (JSON con la acción IAM/S3), '
            '"nivel_riesgo" (critico, alto, medio, bajo), '
            '"accion" (una de: revocar_clave_filtrada, denegar_enumeracion_usuarios, '
            'denegar_listado_buckets, denegar_lectura_senuelo, alarma_clave_filtrada, alarma_escalada). '
            "Responde SOLO con JSON válido con la clave 'recomendaciones': una lista."
        )
        user_message = (
            f"Run: {run_id}\n"
            f"Hallazgos:\n{hallazgos_resumen}\n"
            f"{veredicto_texto}\n"
            "Genera 1-5 recomendaciones de remediación ordenadas por riesgo."
        )

        try:
            respuesta = self._llm.invoke(system_prompt, user_message, 2048)
            data = json.loads(respuesta)
            recs = data.get("recomendaciones", [])
            if not isinstance(recs, list):
                return []
            return recs
        except Exception:
            logger.exception("LLM falló generando recomendaciones")
            return []

    def _construir_recomendacion(
        self,
        run_id: str,
        index: int,
        data: dict[str, Any],
        hallazgos: list[Hallazgo],
    ) -> Recomendacion:
        tipo_str = str(data.get("tipo", ""))
        if tipo_str not in TIPOS_VALIDOS:
            raise ValueError(f"tipo inválido: {tipo_str}")

        nivel_str = str(data.get("nivel_riesgo", ""))
        if nivel_str not in NIVELES_VALIDOS:
            raise ValueError(f"nivel_riesgo inválido: {nivel_str}")

        accion_str = str(data.get("accion", ""))
        if accion_str not in ACCIONES_VALIDAS:
            raise ValueError(f"accion inválida: {accion_str}")

        evidencia_ids = data.get("evidencia_event_ids", [])
        if not isinstance(evidencia_ids, list):
            evidencia_ids = []

        # Vincular hallazgos por event_id.
        hallazgo_ids = [
            h.hallazgo_id for h in hallazgos if h.event_id in evidencia_ids
        ]

        return Recomendacion(
            rec_id=f"rec-{index}",
            run_id=run_id,
            tipo=TipoRecomendacion(tipo_str),
            descripcion=str(data.get("descripcion", "")),
            justificacion=str(data.get("justificacion", "")),
            evidencia_event_ids=evidencia_ids,
            cambio_concreto=str(data.get("cambio_concreto", "")),
            nivel_riesgo=NivelRiesgo(nivel_str),
            accion=AccionRemediacion(accion_str),
            hallazgo_ids=hallazgo_ids,
            estado=EstadoRecomendacion.PENDIENTE,
        )
