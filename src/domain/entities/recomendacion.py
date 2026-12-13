from dataclasses import dataclass, field
from enum import Enum

from .tecnica_ataque import TecnicaID, TecnicaStatus


class TipoRecomendacion(str, Enum):
    POLITICA_IAM = "politica_iam"
    REGLA_DETECCION = "regla_deteccion"
    ALARMA = "alarma"


class NivelRiesgo(str, Enum):
    CRITICO = "critico"
    ALTO = "alto"
    MEDIO = "medio"
    BAJO = "bajo"


class EstadoRecomendacion(str, Enum):
    PENDIENTE = "pendiente"
    APROBADA = "aprobada"
    RECHAZADA = "rechazada"
    APLICADA = "aplicada"


class AccionRemediacion(str, Enum):
    """Catálogo cerrado (D7): lo único que se puede aplicar en la cuenta."""

    REVOCAR_CLAVE_FILTRADA = "revocar_clave_filtrada"
    DENEGAR_ENUMERACION_USUARIOS = "denegar_enumeracion_usuarios"
    DENEGAR_LISTADO_BUCKETS = "denegar_listado_buckets"
    DENEGAR_LECTURA_SENUELO = "denegar_lectura_senuelo"
    ALARMA_CLAVE_FILTRADA = "alarma_clave_filtrada"
    ALARMA_ESCALADA = "alarma_escalada"


# Qué le hace cada acción a cada técnica en el reataque (D13).
CUBRE: dict[AccionRemediacion, dict[TecnicaID, TecnicaStatus]] = {
    AccionRemediacion.REVOCAR_CLAVE_FILTRADA: {t: TecnicaStatus.BLOCKED for t in TecnicaID},
    AccionRemediacion.DENEGAR_ENUMERACION_USUARIOS: {TecnicaID.T1087_004: TecnicaStatus.BLOCKED},
    AccionRemediacion.DENEGAR_LISTADO_BUCKETS: {TecnicaID.T1526: TecnicaStatus.BLOCKED},
    AccionRemediacion.DENEGAR_LECTURA_SENUELO: {TecnicaID.T1530: TecnicaStatus.BLOCKED},
    AccionRemediacion.ALARMA_CLAVE_FILTRADA: {TecnicaID.T1078_004: TecnicaStatus.DETECTED},
    AccionRemediacion.ALARMA_ESCALADA: {TecnicaID.IAM_ESCALATION: TecnicaStatus.DETECTED},
}


@dataclass
class Recomendacion:
    rec_id: str
    run_id: str
    tipo: TipoRecomendacion
    descripcion: str
    justificacion: str
    evidencia_event_ids: list[str]
    cambio_concreto: str  # solo se muestra al operador; se ejecuta `accion`
    nivel_riesgo: NivelRiesgo
    accion: AccionRemediacion
    hallazgo_ids: list[str] = field(default_factory=list)
    estado: EstadoRecomendacion = EstadoRecomendacion.PENDIENTE
    operador_id: str | None = None
    decision_timestamp: str | None = None
    motivo_rechazo: str | None = None
