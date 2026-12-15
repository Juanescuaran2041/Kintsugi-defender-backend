from dataclasses import dataclass, field
from enum import Enum

from .attack_technique import TechniqueID, TechniqueStatus


class RecommendationType(str, Enum):
    IAM_POLICY = "politica_iam"
    DETECTION_RULE = "regla_deteccion"
    ALARM = "alarma"


class RiskLevel(str, Enum):
    CRITICAL = "critico"
    HIGH = "alto"
    MEDIUM = "medio"
    LOW = "bajo"


class RecommendationStatus(str, Enum):
    PENDING = "pendiente"
    APPROVED = "aprobada"
    REJECTED = "rechazada"
    APPLIED = "aplicada"


class RemediationAction(str, Enum):
    """Closed catalog (D7): the only things that can be applied to the account."""

    REVOKE_LEAKED_KEY = "revocar_clave_filtrada"
    DENY_USER_ENUMERATION = "denegar_enumeracion_usuarios"
    DENY_BUCKET_LISTING = "denegar_listado_buckets"
    DENY_DECOY_READ = "denegar_lectura_senuelo"
    ALARM_LEAKED_KEY = "alarma_clave_filtrada"
    ALARM_ESCALATION = "alarma_escalada"


# What each action does to each technique on the reattack (D13).
COVERS: dict[RemediationAction, dict[TechniqueID, TechniqueStatus]] = {
    RemediationAction.REVOKE_LEAKED_KEY: {t: TechniqueStatus.BLOCKED for t in TechniqueID},
    RemediationAction.DENY_USER_ENUMERATION: {TechniqueID.T1087_004: TechniqueStatus.BLOCKED},
    RemediationAction.DENY_BUCKET_LISTING: {TechniqueID.T1526: TechniqueStatus.BLOCKED},
    RemediationAction.DENY_DECOY_READ: {TechniqueID.T1530: TechniqueStatus.BLOCKED},
    RemediationAction.ALARM_LEAKED_KEY: {TechniqueID.T1078_004: TechniqueStatus.DETECTED},
    RemediationAction.ALARM_ESCALATION: {TechniqueID.IAM_ESCALATION: TechniqueStatus.DETECTED},
}


@dataclass
class Recommendation:
    rec_id: str
    run_id: str
    type: RecommendationType
    description: str
    justification: str
    evidence_event_ids: list[str]
    concrete_change: str  # shown to the operator only; `action` is what runs
    risk_level: RiskLevel
    action: RemediationAction
    finding_ids: list[str] = field(default_factory=list)
    status: RecommendationStatus = RecommendationStatus.PENDING
    operator_id: str | None = None
    decision_timestamp: str | None = None
    rejection_reason: str | None = None
