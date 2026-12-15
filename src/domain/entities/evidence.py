from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum


@dataclass
class Evidence:
    evidence_id: str
    run_id: str
    s3_key: str
    sha256: str
    sealed_at: datetime
    files: list[str]
    manifest_key: str


class CustodyAction(str, Enum):
    SEALED = "SEALED"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    APPLIED = "APPLIED"
    VERIFIED = "VERIFIED"


@dataclass(frozen=True)
class CustodyEntry:
    run_id: str
    actor: str
    action: CustodyAction
    timestamp: datetime
    detail: dict = field(default_factory=dict)
