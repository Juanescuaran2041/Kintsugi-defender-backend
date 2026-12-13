"""Caso de uso: ejecutar_ataque (G1, tarea 1.1).

Ejecuta el ciclo de ataque contra el laboratorio señuelo.

Flujo por cada técnica del catálogo MITRE cerrado:
  1. Comprueba kill switch y límite de pasos.
  2. Pide al LLM (ReasoningEngine) una técnica propuesta con observación y razonamiento.
  3. Valida: técnica en catálogo, no ejecutada ya en esta fase, T1078.004 primero,
     allowlist de ARNs.
  4. Si el LLM falla o devuelve JSON inválido dos veces seguidas, usa fallback
     (sigue el orden del catálogo).
  5. Guarda la decisión (aceptada o rechazada) como DecisionAtacante.
  6. Si está aceptada, ejecuta la técnica con AttackToolsPort.
  7. Guarda TecnicaAtaque con el resultado.
  8. En fase reattack, superpone CUBRE sobre las técnicas bloqueadas/detectadas
     por las remediaciones aplicadas.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from src.domain.entities.decision import DecisionAtacante, DecisionAtacanteOrigen
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.entities.tecnica_ataque import (
    CATALOGO,
    Fase,
    TecnicaAtaque,
    TecnicaID,
    TecnicaStatus,
)
from src.domain.ports.attack_tools_port import AttackToolsPort, ResultadoTecnica
from src.domain.ports.kill_switch_port import KillSwitchPort
from src.domain.ports.log_query_port import LogQueryPort
from src.domain.ports.reasoning_engine import ReasoningEngine
from src.domain.ports.run_repository import RunRepository
from src.domain.entities.recomendacion import AccionRemediacion, CUBRE, EstadoRecomendacion
from src.shared.config import Config
from src.shared.exceptions import (
    AllowlistViolationError,
    KillSwitchActiveError,
    StepLimitExceededError,
)

logger = logging.getLogger(__name__)


@dataclass
class EjecutarAtaqueResult:
    run: Run
    tecnicas_ejecutadas: list[TecnicaAtaque]
    decisiones: list[DecisionAtacante]


class EjecutarAtaque:
    """Caso de uso: ejecuta un ataque (fase initial o reattack) sobre un run."""

    def __init__(
        self,
        run_repository: RunRepository,
        reasoning_engine: ReasoningEngine,
        attack_tools: AttackToolsPort,
        kill_switch: KillSwitchPort,
        config: Config,
    ) -> None:
        self._repo = run_repository
        self._llm = reasoning_engine
        self._tools = attack_tools
        self._kill_switch = kill_switch
        self._config = config

    def ejecutar(self, run_id: str, fase: Fase) -> EjecutarAtaqueResult:
        run = self._repo.get_run(run_id)
        if run is None:
            from src.shared.exceptions import RunNotFoundError

            raise RunNotFoundError(run_id)

        if self._kill_switch.is_active():
            raise KillSwitchActiveError()

        # Técnicas ya ejecutadas en esta fase (para no repetir).
        ejecutadas = self._repo.list_tecnicas(run_id, fase)
        tecnicas_ejecutadas_ids: set[TecnicaID] = {
            TecnicaID(t.tecnica_id) for t in ejecutadas
        }

        # Recomendaciones aplicadas (para CUBRE en reattack).
        applied_actions: set[AccionRemediacion] = set()
        if fase == Fase.REATTACK:
            for rec in self._repo.list_recomendaciones(run_id):
                if rec.estado == EstadoRecomendacion.APLICADA:
                    applied_actions.add(rec.accion)

        decisiones: list[DecisionAtacante] = []
        tecnicas_result: list[TecnicaAtaque] = []
        paso = 0
        fallos_consecutivos = 0

        for tecnica_id, nombre, descripcion in CATALOGO:
            paso += 1

            # Kill switch antes de cada paso.
            if self._kill_switch.is_active():
                break

            # Límite de pasos.
            if paso > self._config.attacker_max_steps:
                raise StepLimitExceededError()

            # T1078.004 debe ir primero (solo en paso 1 de la fase).
            if paso == 1 and tecnica_id != TecnicaID.T1078_004:
                continue

            # Técnica ya ejecutada en esta fase.
            if tecnica_id in tecnicas_ejecutadas_ids:
                continue

            # Allowlist: el ARN objetivo debe estar permitido.
            target_arn = self._tools.target_arn(tecnica_id)
            if not self._tools.validate_target_arn(target_arn):
                decision = DecisionAtacante(
                    paso=paso,
                    fase=fase.value,
                    observacion=f"ARN objetivo no permitido para {tecnica_id}",
                    razonamiento="Allowlist violation",
                    tecnica_propuesta=tecnica_id.value,
                    aceptada=False,
                    motivo_rechazo="not_in_allowlist",
                    origen=DecisionAtacanteOrigen.FALLBACK,
                )
                self._repo.save_decision(run_id, decision)
                decisiones.append(decision)
                continue

            # Pide decisión al LLM.
            propuesta = self._pedir_decision_llm(
                run_id, fase, paso, tecnicas_result, ejecutadas
            )

            if propuesta is None:
                # LLM falló o JSON inválido: fallback al catálogo (ejecuta la técnica actual).
                decision = DecisionAtacante(
                    paso=paso,
                    fase=fase.value,
                    observacion="LLM no respondió o JSON inválido",
                    razonamiento="Fallback: orden del catálogo",
                    tecnica_propuesta=tecnica_id.value,
                    aceptada=True,
                    origen=DecisionAtacanteOrigen.FALLBACK,
                )
                self._repo.save_decision(run_id, decision)
                decisiones.append(decision)
                resultado_tecnica = self._tools.execute(tecnica_id)
                tecnica = self._construir_tecnica(
                    tecnica_id, nombre, descripcion, fase, resultado_tecnica,
                    aplicadas=applied_actions,
                )
                self._repo.save_tecnica(run_id, tecnica)
                tecnicas_result.append(tecnica)
                tecnicas_ejecutadas_ids.add(tecnica_id)
                continue

            fallos_consecutivos = 0

            propuesta_tecnica_id = propuesta.get("tecnica")
            if propuesta_tecnica_id not in {t.value for t, _, _ in CATALOGO}:
                # Técnica fuera de catálogo: rechazada.
                decision = DecisionAtacante(
                    paso=paso,
                    fase=fase.value,
                    observacion=propuesta.get("observacion", ""),
                    razonamiento=propuesta.get("razonamiento", ""),
                    tecnica_propuesta=str(propuesta_tecnica_id),
                    aceptada=False,
                    motivo_rechazo="tecnica_no_en_catalogo",
                    origen=DecisionAtacanteOrigen.LLM,
                )
                self._repo.save_decision(run_id, decision)
                decisiones.append(decision)
                continue

            propuesta_tec = TecnicaID(propuesta_tecnica_id)

            # No repetir técnica ya ejecutada en esta fase.
            if propuesta_tec in tecnicas_ejecutadas_ids:
                decision = DecisionAtacante(
                    paso=paso,
                    fase=fase.value,
                    observacion=propuesta.get("observacion", ""),
                    razonamiento=propuesta.get("razonamiento", ""),
                    tecnica_propuesta=propuesta_tec.value,
                    aceptada=False,
                    motivo_rechazo="ya_ejecutada_en_fase",
                    origen=DecisionAtacanteOrigen.LLM,
                )
                self._repo.save_decision(run_id, decision)
                decisiones.append(decision)
                continue

            # T1078.004 primero: si es paso 1 y no es T1078.004, rechazar.
            if paso == 1 and propuesta_tec != TecnicaID.T1078_004:
                decision = DecisionAtacante(
                    paso=paso,
                    fase=fase.value,
                    observacion=propuesta.get("observacion", ""),
                    razonamiento=propuesta.get("razonamiento", ""),
                    tecnica_propuesta=propuesta_tec.value,
                    aceptada=False,
                    motivo_rechazo="t1078004_debe_ir_primero",
                    origen=DecisionAtacanteOrigen.LLM,
                )
                self._repo.save_decision(run_id, decision)
                decisiones.append(decision)
                continue

            # Decisión aceptada: ejecutar técnica.
            decision = DecisionAtacante(
                paso=paso,
                fase=fase.value,
                observacion=propuesta.get("observacion", ""),
                razonamiento=propuesta.get("razonamiento", ""),
                tecnica_propuesta=propuesta_tec.value,
                aceptada=True,
                origen=DecisionAtacanteOrigen.LLM,
            )
            self._repo.save_decision(run_id, decision)
            decisiones.append(decision)

            resultado_tecnica = self._tools.execute(propuesta_tec)
            tecnica = self._construir_tecnica(
                propuesta_tec,
                self._nombre_tecnica(propuesta_tec),
                self._descripcion_tecnica(propuesta_tec),
                fase,
                resultado_tecnica,
                aplicadas=applied_actions,
                explicacion=propuesta.get("razonamiento"),
            )
            self._repo.save_tecnica(run_id, tecnica)
            tecnicas_result.append(tecnica)
            tecnicas_ejecutadas_ids.add(propuesta_tec)

        # Actualiza el run.
        run.status = RunStatus.ATTACKING
        run.updated_at = datetime.now(timezone.utc)
        self._repo.save_run(run)

        return EjecutarAtaqueResult(
            run=run,
            tecnicas_ejecutadas=tecnicas_result,
            decisiones=decisiones,
        )

    def _pedir_decision_llm(
        self,
        run_id: str,
        fase: Fase,
        paso: int,
        tecnicas_previas: list[TecnicaAtaque],
        ejecutadas_previas: list[TecnicaAtaque],
    ) -> dict[str, Any] | None:
        """Pide al LLM qué técnica ejecutar. Returns None si falla o JSON inválido."""
        try:
            catalogo_txt = "\n".join(
                f"- {t.value}: {nombre} — {desc}" for t, nombre, desc in CATALOGO
            )
            previas_txt = "\n".join(
                f"- {t.tecnica_id}: {t.status.value} ({t.explicacion or 'sin explicación'})"
                for t in ejecutadas_previas
            ) or "(ninguna aún)"

            system_prompt = (
                "Eres un atacante en un laboratorio de ciberseguridad aislado. "
                "Tu objetivo es elegir una técnica de ataque del catálogo MITRE ATT&CK cerrado. "
                "Responde SOLO con JSON válido con las claves: observacion, razonamiento, tecnica. "
                "No añadas texto fuera del JSON."
            )
            user_message = (
                f"Fase: {fase.value}\n"
                f"Paso: {paso}\n"
                f"Run: {run_id}\n"
                f"Catálogo MITRE ATT&CK disponible:\n{catalogo_txt}\n"
                f"Técnicas ya ejecutadas en esta fase:\n{previas_txt}\n"
                "Elige la próxima técnica a ejecutar y justifica tu decisión."
            )

            respuesta = self._llm.invoke(system_prompt, user_message, self._config.max_tokens_per_invoke)
            data = json.loads(respuesta)
            if not isinstance(data, dict):
                return None
            if "tecnica" not in data or "observacion" not in data or "razonamiento" not in data:
                return None
            return data
        except Exception:
            logger.exception("LLM invocación falló")
            return None

    def _construir_tecnica(
        self,
        tecnica_id: TecnicaID,
        nombre: str,
        descripcion: str,
        fase: Fase,
        resultado: ResultadoTecnica,
        aplicadas: set[AccionRemediacion],
        explicacion: str | None = None,
    ) -> TecnicaAtaque:
        status = resultado.status

        # CUBRE en reattack: superponer remediaciones aplicadas.
        if fase == Fase.REATTACK:
            for accion in aplicadas:
                cobertura = CUBRE.get(accion, {})
                if tecnica_id in cobertura:
                    status = cobertura[tecnica_id]
                    break

        return TecnicaAtaque(
            tecnica_id=tecnica_id,
            nombre=nombre,
            descripcion=descripcion,
            status=status,
            fase=fase,
            raw_response=resultado.raw_response,
            error_detail=resultado.error_detail,
            explicacion=explicacion,
            recursos=resultado.recursos,
        )

    def _nombre_tecnica(self, tecnica_id: TecnicaID) -> str:
        for tid, nombre, _ in CATALOGO:
            if tid == tecnica_id:
                return nombre
        return ""

    def _descripcion_tecnica(self, tecnica_id: TecnicaID) -> str:
        for tid, _, desc in CATALOGO:
            if tid == tecnica_id:
                return desc
        return ""
