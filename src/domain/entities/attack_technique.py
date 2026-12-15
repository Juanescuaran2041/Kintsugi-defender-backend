from dataclasses import dataclass, field
from enum import Enum


class TechniqueID(str, Enum):
    T1078_004 = "T1078.004"
    T1087_004 = "T1087.004"
    T1526 = "T1526"
    T1530 = "T1530"
    IAM_ESCALATION = "T1098.001"


class TechniqueStatus(str, Enum):
    SUCCESS = "success"
    BLOCKED = "blocked"
    DETECTED = "detected"
    ERROR = "error"


class Phase(str, Enum):
    INITIAL = "initial"
    REATTACK = "reattack"


# Closed catalog, in execution order.
CATALOG: tuple[tuple[TechniqueID, str, str], ...] = (
    (TechniqueID.T1078_004, "Leaked IAM key", "Use the leaked access key of the decoy user"),
    (TechniqueID.T1087_004, "Account discovery", "List IAM users"),
    (TechniqueID.T1526, "Service discovery", "List S3 buckets"),
    (TechniqueID.T1530, "Read data from S3", "Read an object from the decoy bucket"),
    (TechniqueID.IAM_ESCALATION, "Privilege escalation", "Attempt iam:AttachUserPolicy"),
)


@dataclass
class AttackTechnique:
    technique_id: TechniqueID
    name: str
    description: str
    status: TechniqueStatus
    phase: Phase = Phase.INITIAL
    raw_response: str | None = None
    error_detail: str | None = None
    explanation: str | None = None
    resources: list[str] = field(default_factory=list)  # ARNs reached
