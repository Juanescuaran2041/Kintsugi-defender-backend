from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class Hallazgo:
    hallazgo_id: str
    run_id: str
    event_id: str  # CloudTrail eventID
    timestamp: datetime
    event_name: str
    source_ip: str
    user_agent: str
    tecnica_mitre: str
    descripcion: str
    access_key_id: str | None = None
    recursos: list[str] = field(default_factory=list)
    hipotesis_id: str | None = None
    confirmed: bool | None = None
    timeout_expirado: bool = False  # R3.5


@dataclass
class Hipotesis:
    hipotesis_id: str
    texto: str
    confirmada: bool
    evidencia_event_ids: list[str] = field(default_factory=list)
