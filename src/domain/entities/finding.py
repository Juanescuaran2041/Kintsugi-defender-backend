from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class Finding:
    finding_id: str
    run_id: str
    event_id: str  # CloudTrail eventID
    timestamp: datetime
    event_name: str
    source_ip: str
    user_agent: str
    mitre_technique: str
    description: str
    access_key_id: str | None = None
    resources: list[str] = field(default_factory=list)
    hypothesis_id: str | None = None
    confirmed: bool | None = None
    timeout_expired: bool = False  # R3.5


@dataclass
class Hypothesis:
    hypothesis_id: str
    text: str
    confirmed: bool
    evidence_event_ids: list[str] = field(default_factory=list)
