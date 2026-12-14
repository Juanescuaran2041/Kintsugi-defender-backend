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


# (accion, tipo, riesgo, técnica que motiva, descripción, cambio)
_BASE = (
    ("revocar_clave_filtrada", "politica_iam", "critico", "T1078.004",
     "Desactivar la clave de acceso filtrada", {"iam:UpdateAccessKey": "Inactive"}),
    ("denegar_lectura_senuelo", "politica_iam", "alto", "T1530",
     "Denegar la lectura del bucket señuelo", {"Effect": "Deny", "Action": "s3:GetObject"}),
    ("denegar_enumeracion_usuarios", "politica_iam", "medio", "T1087.004",
     "Denegar la enumeración de usuarios IAM", {"Effect": "Deny", "Action": "iam:ListUsers"}),
    ("denegar_listado_buckets", "politica_iam", "medio", "T1526",
     "Denegar el listado de buckets", {"Effect": "Deny", "Action": "s3:ListAllMyBuckets"}),
    ("alarma_escalada", "alarma", "medio", "T1098.001",
     "Alarmar los intentos de escalar privilegios", {"eventName": "AttachUserPolicy"}),
)


# La persona aprueba lo que de verdad se ejecuta: estos textos no los escribe el modelo.
_APLICADO = {accion: (tipo, descripcion, cambio) for accion, tipo, _, _, descripcion, cambio in _BASE}
_APLICADO["alarma_clave_filtrada"] = (
    "alarma", "Alarmar el uso de la clave filtrada", {"eventName": "GetCallerIdentity"},
)


def _recomendaciones_base(hallazgos: list[Hallazgo]) -> list[dict[str, Any]]:
    """Recomendaciones del catálogo para las técnicas observadas (todas si no hay registros)."""
    vistas = {h.tecnica_mitre for h in hallazgos}
    return [
        {
            "accion": accion, "tipo": tipo, "nivel_riesgo": riesgo, "descripcion": descripcion,
            "justificacion": f"Regla del catálogo para la técnica {tecnica}.",
            "evidencia_event_ids": [h.event_id for h in hallazgos if h.tecnica_mitre == tecnica],
            "cambio_concreto": cambio,
        }
        for accion, tipo, riesgo, tecnica, descripcion, cambio in _BASE
        if not vistas or tecnica in vistas
    ][:5]


def _como_texto(valor: Any) -> str:
    return valor if isinstance(valor, str) else json.dumps(valor, ensure_ascii=False)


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
            if any(r.accion.value == rec_data.get("accion") for r in recomendaciones):
                continue
            try:
                rec = self._construir_recomendacion(run_id, i + 1, rec_data, hallazgos)
                recomendaciones.append(rec)
            except (ValueError, KeyError) as e:
                logger.warning("Recomendación %d inválida: %s", i + 1, e)
                continue

        # Sin propuesta válida del modelo el flujo no puede quedarse sin qué aprobar.
        if not recomendaciones:
            recomendaciones = [
                self._construir_recomendacion(run_id, i + 1, datos, hallazgos)
                for i, datos in enumerate(_recomendaciones_base(hallazgos))
            ]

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

        # AWAITING_APPROVAL lo pone wait_approval, cuando ya existe el task token.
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

        tipo_str, descripcion, cambio = _APLICADO[accion_str]

        return Recomendacion(
            rec_id=f"rec-{index}",
            run_id=run_id,
            tipo=TipoRecomendacion(tipo_str),
            descripcion=descripcion,
            justificacion=str(data.get("justificacion", "")),
            evidencia_event_ids=evidencia_ids,
            cambio_concreto=_como_texto(cambio),
            nivel_riesgo=NivelRiesgo(nivel_str),
            accion=AccionRemediacion(accion_str),
            hallazgo_ids=hallazgo_ids,
            estado=EstadoRecomendacion.PENDIENTE,
        )
