from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum


@dataclass
class Evidencia:
    evidencia_id: str
    run_id: str
    s3_key: str
    sha256: str
    sealed_at: datetime
    archivos: list[str]
    manifiesto_key: str


class AccionCustodia(str, Enum):
    SEALED = "SEALED"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    APPLIED = "APPLIED"
    VERIFIED = "VERIFIED"


@dataclass(frozen=True)
class EntradaCustodia:
    run_id: str
    actor: str
    action: AccionCustodia
    timestamp: datetime
    detail: dict = field(default_factory=dict)
