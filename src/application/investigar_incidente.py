"""Caso de uso: investigar_incidente (G1, tarea 1.2).

Investiga un run consultando CloudTrail, construye la línea de tiempo,
calcula el radio de explosión, extrae IOCs, genera hipótesis y veredicto.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
import json
import logging
from datetime import datetime, timezone, timedelta
from typing import Any

from src.domain.entities.decision import Veredicto, VeredictoResultado
from src.domain.entities.hallazgo import Hallazgo, Hipotesis
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.ports.log_query_port import LogQueryPort, ResultadoConsulta
from src.domain.ports.reasoning_engine import ReasoningEngine
from src.domain.ports.run_repository import RunRepository
from src.shared.exceptions import RunNotFoundError

logger = logging.getLogger(__name__)


# Mapeo de nombres de eventos CloudTrail a técnicas MITRE ATT&CK.
EVENTO_A_TECNICA: dict[str, str] = {
    "GetCallerIdentity": "T1078.004",
    "ListUsers": "T1087.004",
    "ListBuckets": "T1526",
    "GetObject": "T1530",
    "AttachUserPolicy": "T1098.001",
}


@dataclass
class InvestigarIncidenteResult:
    run: Run
    hallazgos: list[Hallazgo]
    hipotesis: list[Hipotesis]
    veredicto: Veredicto | None
    timeline: list[dict[str, Any]]
    radio_explosion: list[str]
    iocs: dict[str, list[str]]


class InvestigarIncidente:
    """Caso de uso: investiga un incidente contra un run."""

    def __init__(
        self,
        run_repository: RunRepository,
        log_query: LogQueryPort,
        reasoning_engine: ReasoningEngine,
        replay_s3_path: str = "",
    ) -> None:
        self._repo = run_repository
        self._replay_s3_path = replay_s3_path
        self._logs = log_query
        self._llm = reasoning_engine

    def ejecutar(
        self,
        run_id: str,
        start_time: str | None = None,
        end_time: str | None = None,
        timeout_seconds: int = 300,
    ) -> InvestigarIncidenteResult:
        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        run.status = RunStatus.INVESTIGATING
        run.updated_at = datetime.now(timezone.utc)
        self._repo.save_run(run)

        # 1. Consultar CloudTrail: en replay, el dataset grabado (D11).
        resultado: ResultadoConsulta
        if run.mode == RunMode.REPLAY:
            resultado = self._logs.query_replay_dataset(self._replay_s3_path)
        else:
            resultado = self._logs.query_cloudtrail(
                run_id,
                start_time or run.created_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                end_time or "",
                timeout_seconds,
            )

        # 2. Construir hallazgos a partir de los eventos.
        hallazgos: list[Hallazgo] = []
        for evento in resultado.eventos:
            hallazgo = self._evento_a_hallazgo(run_id, evento)
            self._repo.save_hallazgo(hallazgo)
            hallazgos.append(hallazgo)

        # 3. Calcular radio de explosión (recursos únicos tocados).
        radio_explosion: list[str] = []
        for h in hallazgos:
            for recurso in h.recursos:
                if recurso not in radio_explosion:
                    radio_explosion.append(recurso)

        # 4. Extraer IOCs.
        iocs = self._extraer_iocs(hallazgos)

        # 5. Construir timeline.
        timeline = self._construir_timeline(hallazgos)

        # 6. Generar hipótesis con el LLM.
        hipotesis = self._generar_hipotesis(run_id, hallazgos, timeline, iocs)

        # 7. Generar veredicto (LLM con fallback calculado).
        fallidos = {str(e.get("eventID", "")) for e in resultado.eventos if e.get("errorCode") or e.get("errorcode")}
        veredicto = self._generar_veredicto(run_id, hallazgos, hipotesis, iocs, fallidos)

        # 8. Actualizar el run.
        run.veredicto = veredicto
        run.recursos_tocados = radio_explosion
        run.iocs = iocs
        run.segundos_deteccion = self._calcular_segundos_deteccion(hallazgos)
        run.updated_at = datetime.now(timezone.utc)
        self._repo.save_run(run)

        return InvestigarIncidenteResult(
            run=run,
            hallazgos=hallazgos,
            hipotesis=hipotesis,
            veredicto=veredicto,
            timeline=timeline,
            radio_explosion=radio_explosion,
            iocs=iocs,
        )

    def _evento_a_hallazgo(self, run_id: str, evento: dict[str, Any]) -> Hallazgo:
        event_id = str(evento.get("eventID", ""))
        event_time = evento.get("eventTime", "")
        timestamp = self._parsear_fecha(event_time)
        event_name = str(evento.get("eventName", ""))
        source_ip = str(evento.get("sourceIPAddress", ""))
        user_agent = str(evento.get("userAgent", ""))
        tecnica_mitre = EVENTO_A_TECNICA.get(event_name, "desconocida")
        descripcion = evento.get("errorMessage", "") or f"{event_name} en {source_ip}"

        # Extraer access key si está en userIdentity.
        access_key_id: str | None = None
        user_identity = evento.get("userIdentity", {})
        if isinstance(user_identity, dict):
            access_key_id = user_identity.get("accessKeyId") or user_identity.get("accesskeyid")

        # Extraer recursos.
        recursos: list[str] = []
        recursos_raw = evento.get("resources", [])
        if isinstance(recursos_raw, list):
            for r in recursos_raw:
                if isinstance(r, dict):
                    arn = r.get("ARN", "")
                    if arn:
                        recursos.append(arn)

        hallazgo_id = f"hal-{hashlib.sha1((run_id + event_id).encode()).hexdigest()[:8]}"

        return Hallazgo(
            hallazgo_id=hallazgo_id,
            run_id=run_id,
            event_id=event_id,
            timestamp=timestamp,
            event_name=event_name,
            source_ip=source_ip,
            user_agent=user_agent,
            tecnica_mitre=tecnica_mitre,
            descripcion=descripcion,
            access_key_id=access_key_id,
            recursos=recursos,
        )

    def _extraer_iocs(self, hallazgos: list[Hallazgo]) -> dict[str, list[str]]:
        ips: set[str] = set()
        user_agents: set[str] = set()
        access_keys: set[str] = set()

        for h in hallazgos:
            if h.source_ip:
                ips.add(h.source_ip)
            if h.user_agent:
                user_agents.add(h.user_agent)
            if h.access_key_id:
                access_keys.add(h.access_key_id)

        return {
            "source_ips": sorted(ips),
            "user_agents": sorted(user_agents),
            "access_keys": sorted(access_keys),
        }

    def _construir_timeline(self, hallazgos: list[Hallazgo]) -> list[dict[str, Any]]:
        ordenados = sorted(hallazgos, key=lambda h: h.timestamp or datetime.min.replace(tzinfo=timezone.utc))
        return [
            {
                "hallazgo_id": h.hallazgo_id,
                "event_id": h.event_id,
                "timestamp": h.timestamp.isoformat() if h.timestamp else None,
                "event_name": h.event_name,
                "tecnica_mitre": h.tecnica_mitre,
                "source_ip": h.source_ip,
                "descripcion": h.descripcion,
            }
            for h in ordenados
        ]

    def _generar_hipotesis(
        self,
        run_id: str,
        hallazgos: list[Hallazgo],
        timeline: list[dict[str, Any]],
        iocs: dict[str, list[str]],
    ) -> list[Hipotesis]:
        tecnicas = sorted({h.tecnica_mitre for h in hallazgos if h.tecnica_mitre != "desconocida"})

        system_prompt = (
            "Eres un analista de seguridad en un laboratorio de ciberseguridad aislado. "
            "Dado un conjunto de hallazgos de CloudTrail, genera 2 o 3 hipótesis sobre "
            "qué intentó el atacante. Responde SOLO con JSON válido con la clave "
            '"hipotesis": [{"texto": "...", "evidencia_event_ids": ["evt-1", ...]}].'
        )
        eventos_resumen = "\n".join(
            f"- {e['timestamp']} {e['event_name']} ({e['tecnica_mitre']}) desde {e['source_ip']}"
            for e in timeline[:20]
        )
        user_message = (
            f"Run: {run_id}\n"
            f"Técnicas detectadas: {', '.join(tecnicas) if tecnicas else '(ninguna)'}\n"
            f"IOCs: {json.dumps(iocs)}\n"
            f"Eventos (primeros 20):\n{eventos_resumen}\n"
            "Genera 2-3 hipótesis sobre el objetivo del atacante."
        )

        hipotesis: list[Hipotesis] = []
        try:
            respuesta = self._llm.invoke(system_prompt, user_message, 1024)
            data = json.loads(respuesta)
            for i, h in enumerate(data.get("hipotesis", [])[:3]):
                hipotesis.append(Hipotesis(
                    hipotesis_id=f"hip-{i + 1}",
                    texto=h.get("texto", ""),
                    confirmada=False,
                    evidencia_event_ids=h.get("evidencia_event_ids", []),
                ))
        except Exception:
            logger.exception("LLM falló generando hipótesis")
            # Hipótesis por defecto basada en técnicas detectadas.
            for i, tecnica in enumerate(tecnicas[:3]):
                hipotesis.append(Hipotesis(
                    hipotesis_id=f"hip-{i + 1}",
                    texto=f"El atacante intentó la técnica {tecnica}.",
                    confirmada=False,
                    evidencia_event_ids=[
                        h.event_id for h in hallazgos if h.tecnica_mitre == tecnica
                    ][:5],
                ))

        for h in hipotesis:
            self._repo.save_decision(
                run_id,
                self._hipotesis_a_decision(run_id, h),
            )

        return hipotesis

    def _hipotesis_a_decision(self, run_id: str, h: Hipotesis):
        from src.domain.entities.decision import DecisionAtacante, DecisionAtacanteOrigen
        return DecisionAtacante(
            paso=0,
            fase="investigacion",
            observacion=h.texto,
            razonamiento="Hipótesis generada durante la investigación",
            tecnica_propuesta="",
            aceptada=True,
            origen=DecisionAtacanteOrigen.LLM,
        )

    def _generar_veredicto(
        self,
        run_id: str,
        hallazgos: list[Hallazgo],
        hipotesis: list[Hipotesis],
        iocs: dict[str, list[str]],
        fallidos: set[str],
    ) -> Veredicto | None:
        tecnicas_detectadas = sorted({h.tecnica_mitre for h in hallazgos if h.tecnica_mitre != "desconocida"})
        evento_ids = [h.event_id for h in hallazgos]

        system_prompt = (
            "Eres un analista de seguridad. Dado los hallazgos de CloudTrail, "
            "determina si hubo un compromiso de seguridad. Responde SOLO con JSON "
            'con las claves: "resultado" (compromiso_confirmado, intento_bloqueado, sin_evidencia), '
            '"severidad" (critico, alto, medio, bajo), "resumen", "tecnicas", "evidencia_event_ids".'
        )
        user_message = (
            f"Run: {run_id}\n"
            f"Técnicas detectadas: {', '.join(tecnicas_detectadas) if tecnicas_detectadas else '(ninguna)'}\n"
            f"Número de hallazgos: {len(hallazgos)}\n"
            f"IOCs: {json.dumps(iocs)}\n"
            "Eventos del usuario señuelo (un evento sin ERROR tuvo éxito):\n"
            + "".join(
                f"- {h.event_id} {h.event_name} ({h.tecnica_mitre})"
                f"{' ERROR' if h.event_id in fallidos else ''}\n"
                for h in hallazgos[:20]
            ) +
            "Determina el veredicto del incidente."
        )

        try:
            respuesta = self._llm.invoke(system_prompt, user_message, 1024)
            data = json.loads(respuesta)
            logro = any(
                h.event_id not in fallidos and h.tecnica_mitre not in ("desconocida", "T1078.004")
                for h in hallazgos
            )
            if logro and data.get("resultado") != "compromiso_confirmado":
                raise ValueError("el veredicto del modelo contradice los registros")
            return Veredicto(
                resultado=VeredictoResultado(data.get("resultado", "sin_evidencia")),
                severidad=data.get("severidad", "bajo"),
                resumen=data.get("resumen", "Sin veredicto disponible"),
                tecnicas=data.get("tecnicas", tecnicas_detectadas),
                # D21: se descartan los eventIDs que no estén en los registros.
                evidencia_event_ids=[
                    e for e in data.get("evidencia_event_ids", evento_ids) if e in evento_ids
                ],
            )
        except Exception:
            logger.exception("LLM falló generando veredicto")
            # Veredicto calculado desde los hallazgos.
            # Una lectura de datos o de usuarios que AWS no rechazó es un compromiso.
            logrados = [
                h for h in hallazgos
                if h.event_id not in fallidos and h.tecnica_mitre not in ("desconocida", "T1078.004")
            ]
            if logrados:
                return Veredicto(
                    resultado=VeredictoResultado.COMPROMISO_CONFIRMADO,
                    severidad="alto",
                    resumen=f"{len(logrados)} acciones del atacante terminaron sin error en los registros.",
                    tecnicas=sorted({h.tecnica_mitre for h in logrados}),
                    evidencia_event_ids=[h.event_id for h in logrados],
                )
            if tecnicas_detectadas:
                return Veredicto(
                    resultado=VeredictoResultado.INTENTO_BLOQUEADO,
                    severidad="medio",
                    resumen=f"Se detectaron {len(tecnicas_detectadas)} técnicas MITRE sin confirmación de compromiso.",
                    tecnicas=tecnicas_detectadas,
                    evidencia_event_ids=evento_ids,
                )
            return Veredicto(
                resultado=VeredictoResultado.SIN_EVIDENCIA,
                severidad="bajo",
                resumen="No se encontró evidencia de compromiso.",
                tecnicas=[],
                evidencia_event_ids=[],
            )

    def _calcular_segundos_deteccion(self, hallazgos: list[Hallazgo]) -> float | None:
        if not hallazgos:
            return None
        primero = min(
            (h.timestamp for h in hallazgos if h.timestamp),
            default=None,
        )
        ultimo = max(
            (h.timestamp for h in hallazgos if h.timestamp),
            default=None,
        )
        if primero and ultimo:
            return (ultimo - primero).total_seconds()
        return None

    def _parsear_fecha(self, valor: str) -> datetime | None:
        if not valor:
            return None
        try:
            return datetime.fromisoformat(valor.replace("Z", "+00:00"))
        except Exception:
            return None
