from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum


class AttackerDecisionSource(str, Enum):
    LLM = "llm"
    FALLBACK = "fallback"


@dataclass
class AttackerDecision:
    step: int
    phase: str  # "initial" | "reattack"
    observation: str
    reasoning: str
    proposed_technique: str
    accepted: bool
    rejection_reason: str | None = None
    source: AttackerDecisionSource = AttackerDecisionSource.LLM
    result: str | None = None
    timestamp: datetime | None = None


class VerdictResult(str, Enum):
    COMPROMISE_CONFIRMED = "compromiso_confirmado"
    ATTEMPT_BLOCKED = "intento_bloqueado"
    NO_EVIDENCE = "sin_evidencia"


@dataclass
class Verdict:
    result: VerdictResult
    severity: str
    summary: str
    techniques: list[str] = field(default_factory=list)
    evidence_event_ids: list[str] = field(default_factory=list)
