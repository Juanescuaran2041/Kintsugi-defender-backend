from dataclasses import dataclass, field
from enum import Enum


class TecnicaID(str, Enum):
    T1078_004 = "T1078.004"
    T1087_004 = "T1087.004"
    T1526 = "T1526"
    T1530 = "T1530"
    IAM_ESCALATION = "T1098.001"


class TecnicaStatus(str, Enum):
    SUCCESS = "success"
    BLOCKED = "blocked"
    DETECTED = "detected"
    ERROR = "error"


class Fase(str, Enum):
    INITIAL = "initial"
    REATTACK = "reattack"


# Catálogo cerrado, en orden de ejecución.
CATALOGO: tuple[tuple[TecnicaID, str, str], ...] = (
    (TecnicaID.T1078_004, "Clave IAM filtrada", "Usar la access key filtrada del usuario señuelo"),
    (TecnicaID.T1087_004, "Descubrir cuentas", "Listar usuarios IAM"),
    (TecnicaID.T1526, "Descubrir servicios", "Listar buckets S3"),
    (TecnicaID.T1530, "Leer datos en S3", "Leer un objeto del bucket señuelo"),
    (TecnicaID.IAM_ESCALATION, "Escalar privilegios", "Intentar iam:AttachUserPolicy"),
)


@dataclass
class TecnicaAtaque:
    tecnica_id: TecnicaID
    nombre: str
    descripcion: str
    status: TecnicaStatus
    fase: Fase = Fase.INITIAL
    raw_response: str | None = None
    error_detail: str | None = None
    explicacion: str | None = None
    recursos: list[str] = field(default_factory=list)  # ARNs alcanzados
