from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum


class DecisionAtacanteOrigen(str, Enum):
    LLM = "llm"
    FALLBACK = "fallback"


@dataclass
class DecisionAtacante:
    paso: int
    fase: str  # "initial" | "reattack"
    observacion: str
    razonamiento: str
    tecnica_propuesta: str
    aceptada: bool
    motivo_rechazo: str | None = None
    origen: DecisionAtacanteOrigen = DecisionAtacanteOrigen.LLM
    resultado: str | None = None
    timestamp: datetime | None = None


class VeredictoResultado(str, Enum):
    COMPROMISO_CONFIRMADO = "compromiso_confirmado"
    INTENTO_BLOQUEADO = "intento_bloqueado"
    SIN_EVIDENCIA = "sin_evidencia"


@dataclass
class Veredicto:
    resultado: VeredictoResultado
    severidad: str
    resumen: str
    tecnicas: list[str] = field(default_factory=list)
    evidencia_event_ids: list[str] = field(default_factory=list)
