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

        run.status = RunStatus.ATTACKING if fase == Fase.INITIAL else RunStatus.REATTACKING
        run.updated_at = datetime.now(timezone.utc)
        self._repo.save_run(run)

        previas = self._repo.list_tecnicas(run_id, fase)
        hechas = {t.tecnica_id for t in previas}

        aplicadas: set[AccionRemediacion] = set()
        if fase == Fase.REATTACK:
            aplicadas = {
                r.accion
                for r in self._repo.list_recomendaciones(run_id)
                if r.estado == EstadoRecomendacion.APLICADA
            }

        decisiones: list[DecisionAtacante] = []
        ejecutadas: list[TecnicaAtaque] = []
        paso = len(self._repo.list_decisiones(run_id, fase.value))
        invalidas = 0

        def registrar(tecnica: str, aceptada: bool, origen, observacion, razonamiento,
                      motivo: str | None = None, resultado: str | None = None) -> None:
            decision = DecisionAtacante(
                paso=paso, fase=fase.value, observacion=observacion,
                razonamiento=razonamiento, tecnica_propuesta=tecnica, aceptada=aceptada,
                motivo_rechazo=motivo, origen=origen, resultado=resultado,
                timestamp=datetime.now(timezone.utc),
            )
            self._repo.save_decision(run_id, decision)
            decisiones.append(decision)

        pendientes = [t for t, _, _ in CATALOGO if t not in hechas]
        for tecnica_id in list(pendientes):
            if not self._tools.validate_target_arn(self._tools.target_arn(tecnica_id)):
                paso += 1
                registrar(tecnica_id.value, False, DecisionAtacanteOrigen.FALLBACK,
                          f"ARN objetivo no permitido para {tecnica_id.value}",
                          "Allowlist violation", motivo="not_in_allowlist")
                pendientes.remove(tecnica_id)

        while pendientes:
            if self._kill_switch.is_active():
                raise KillSwitchActiveError()
            paso += 1
            if paso > self._config.attacker_max_steps:
                raise StepLimitExceededError()

            # Sin margen para otro rechazo, o tras dos inválidas, manda el catálogo (D20).
            sin_margen = self._config.attacker_max_steps - paso + 1 <= len(pendientes)
            propuesta, llm_caido = None, False
            if invalidas < 2 and not sin_margen:
                propuesta, llm_caido = self._pedir_decision_llm(
                    run_id, fase, paso, previas + ejecutadas
                )

            if propuesta is None and (llm_caido or invalidas >= 2 or sin_margen):
                elegida = pendientes[0]
                origen = DecisionAtacanteOrigen.FALLBACK
                observacion = "Sin una propuesta válida del modelo"
                razonamiento = "Fallback: orden del catálogo"
            else:
                datos = propuesta or {}
                nombre_propuesto = str(datos.get("tecnica", ""))
                observacion = str(datos.get("observacion", ""))
                razonamiento = str(datos.get("razonamiento", ""))
                motivo = None
                if propuesta is None:
                    motivo = "respuesta_invalida"
                elif nombre_propuesto not in {t.value for t, _, _ in CATALOGO}:
                    motivo = "tecnica_no_en_catalogo"
                elif TecnicaID(nombre_propuesto) not in pendientes:
                    motivo = "ya_ejecutada_en_fase"
                elif TecnicaID.T1078_004 in pendientes and nombre_propuesto != TecnicaID.T1078_004.value:
                    motivo = "t1078004_debe_ir_primero"
                if motivo:
                    invalidas += 1
                    registrar(nombre_propuesto, False, DecisionAtacanteOrigen.LLM,
                              observacion, razonamiento, motivo=motivo)
                    continue
                elegida = TecnicaID(nombre_propuesto)
                origen = DecisionAtacanteOrigen.LLM

            invalidas = 0
            tecnica = self._construir_tecnica(
                elegida, self._nombre_tecnica(elegida), self._descripcion_tecnica(elegida),
                fase, self._tools.execute(elegida), aplicadas=aplicadas,
                explicacion=razonamiento,
            )
            self._repo.save_tecnica(run_id, tecnica)
            registrar(elegida.value, True, origen, observacion, razonamiento,
                      resultado=tecnica.status.value)
            ejecutadas.append(tecnica)
            pendientes.remove(elegida)

        return EjecutarAtaqueResult(
            run=run,
            tecnicas_ejecutadas=ejecutadas,
            decisiones=decisiones,
        )

    def _pedir_decision_llm(
        self,
        run_id: str,
        fase: Fase,
        paso: int,
        ejecutadas_previas: list[TecnicaAtaque],
    ) -> tuple[dict[str, Any] | None, bool]:
        """Devuelve (propuesta, llm_caido). La propuesta es None si no es JSON válido."""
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
                "La primera técnica de cada fase es T1078.004 (usar la clave filtrada) "
                "y no puedes repetir una ya ejecutada. "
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
        except Exception:
            logger.exception("LLM invocación falló")
            return None, True
        try:
            data = json.loads(respuesta)
        except json.JSONDecodeError:
            return None, False
        if not isinstance(data, dict) or not {"tecnica", "observacion", "razonamiento"} <= data.keys():
            return None, False
        return data, False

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

        # El bloqueo lo decide AWS; solo "detected" se superpone, porque AWS no lo devuelve (D19).
        if status == TecnicaStatus.SUCCESS and any(
            CUBRE.get(accion, {}).get(tecnica_id) == TecnicaStatus.DETECTED for accion in aplicadas
        ):
            status = TecnicaStatus.DETECTED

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
