from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

from .hallazgo import Hipotesis
from .decision import Veredicto


class RunMode(str, Enum):
    LIVE = "live"
    REPLAY = "replay"


class RunStatus(str, Enum):
    PENDING = "pending"
    ATTACKING = "attacking"
    INVESTIGATING = "investigating"
    AWAITING_APPROVAL = "awaiting_approval"
    APPLYING = "applying"
    REATTACKING = "reattacking"
    SCORING = "scoring"
    COMPLETED = "completed"
    INTERRUPTED = "interrupted"
    FAILED = "failed"


@dataclass
class Run:
    run_id: str
    mode: RunMode
    status: RunStatus
    created_at: datetime
    execution_arn: str | None = None
    score_before: int | None = None
    score_after: int | None = None
    updated_at: datetime | None = None
    interrupted_reason: str | None = None
    task_token: str | None = None
    score_breakdown: dict[str, float] | None = None
    hipotesis: list[Hipotesis] = field(default_factory=list)
    recursos_tocados: list[str] = field(default_factory=list)
    iocs: dict[str, list[str]] = field(default_factory=dict)
    segundos_deteccion: float | None = None
    veredicto: Veredicto | None = None
