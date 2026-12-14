"""Adaptador boto3 para AttackToolsPort (G2, tarea 2.2).

Ejecuta técnicas MITRE ATT&CK contra el laboratorio señuelo usando boto3
y aplica las acciones de remediación del catálogo cerrado (D7).

Las credenciales del usuario señuelo viven en este adaptador y no cruzan
el dominio (D6, D18).
"""

from __future__ import annotations

import json
import logging
from typing import Any

import boto3
from botocore.exceptions import ClientError

from src.domain.entities.recomendacion import AccionRemediacion, CUBRE
from src.domain.entities.tecnica_ataque import TecnicaID, TecnicaStatus
from src.domain.ports.attack_tools_port import AttackToolsPort, ResultadoTecnica
from src.shared.config import Config
from src.shared.exceptions import AllowlistViolationError, InfrastructureError

logger = logging.getLogger(__name__)

# Mapeo de técnica → nombre del evento CloudTrail esperado (D3).
EVENT_NAME_BY_TECNICA: dict[TecnicaID, str] = {
    TecnicaID.T1078_004: "GetCallerIdentity",
    TecnicaID.T1087_004: "ListUsers",
    TecnicaID.T1526: "ListBuckets",
    TecnicaID.T1530: "GetObject",
    TecnicaID.IAM_ESCALATION: "AttachUserPolicy",
}

_OBJETO_SENUELO = "datos-senuelo.json"
# Respuestas de AWS que significan "la defensa lo impidió".
_DENEGADO = {"AccessDenied", "AccessDeniedException", "InvalidClientTokenId", "InvalidAccessKeyId"}
# accion -> (nombre de la policy inline, operación denegada, recurso)
_DENEGACIONES = {
    AccionRemediacion.DENEGAR_ENUMERACION_USUARIOS: ("KintsugiDenyListUsers", "iam:ListUsers", "*"),
    # El permiso IAM de ListBuckets se llama s3:ListAllMyBuckets.
    AccionRemediacion.DENEGAR_LISTADO_BUCKETS: ("KintsugiDenyListBuckets", "s3:ListAllMyBuckets", "*"),
    AccionRemediacion.DENEGAR_LECTURA_SENUELO: (
        "KintsugiDenyReadDecoy", "s3:GetObject", "arn:aws:s3:::{bucket}/*",
    ),
}
# accion -> (nombre de regla y alarma, servicio, evento)
_ALARMAS = {
    AccionRemediacion.ALARMA_CLAVE_FILTRADA: ("KintsugiClaveFiltrada", "sts", "GetCallerIdentity"),
    AccionRemediacion.ALARMA_ESCALADA: ("KintsugiEscalada", "iam", "AttachUserPolicy"),
}

# ARN del recurso objetivo por técnica (se construye desde config).
TECNICA_TARGET_ARN: dict[TecnicaID, str] = {
    TecnicaID.T1078_004: "arn:aws:sts::*:get-caller-identity",
    TecnicaID.T1087_004: "arn:aws:iam::*:user",
    TecnicaID.T1526: "arn:aws:s3:::*",
    TecnicaID.T1530: "arn:aws:s3:::decoy/*",
    TecnicaID.IAM_ESCALATION: "arn:aws:iam::*:policy",
}


class Boto3AttackTools(AttackToolsPort):
    """Implementación de AttackToolsPort sobre boto3."""

    def __init__(self, config: Config) -> None:
        self._config = config
        self._allowlist = set(config.allowlist_arns)
        self._decoy_user = config.decoy_user_name
        self._decoy_key_secret = config.decoy_key_secret
        self._region = config.region
        self._session = boto3.Session(region_name=config.region)

    # --- AttackToolsPort ----------------------------------------------

    def target_arn(self, tecnica_id: TecnicaID) -> str:
        """Retorna el ARN objetivo para una técnica."""
        return TECNICA_TARGET_ARN.get(tecnica_id, f"arn:aws:*:*:{tecnica_id.value}")

    def validate_target_arn(self, arn: str) -> bool:
        """Valida que un ARN esté en la allowlist de recursos permitidos."""
        if arn in self._allowlist:
            return True
        # También permitir match por prefijo (ej. arn:aws:s3:::decoy/*)
        for allowed in self._allowlist:
            if allowed.endswith("*") and arn.startswith(allowed[:-1]):
                return True
        return False

    def execute(self, tecnica_id: TecnicaID) -> ResultadoTecnica:
        """Ejecuta una técnica MITRE con las credenciales del señuelo."""
        arn = self.target_arn(tecnica_id)
        if not self.validate_target_arn(arn):
            raise AllowlistViolationError(f"ARN no permitido: {arn}")

        try:
            respuesta, recursos = self._llamar(tecnica_id)
        except ClientError as exc:
            codigo = exc.response.get("Error", {}).get("Code", "Unknown")
            mensaje = exc.response.get("Error", {}).get("Message", str(exc))
            logger.info("Técnica %s: %s", tecnica_id.value, codigo)
            return ResultadoTecnica(
                status=TecnicaStatus.BLOCKED if codigo in _DENEGADO else TecnicaStatus.ERROR,
                raw_response=json.dumps(exc.response, default=str),
                error_detail=f"{codigo}: {mensaje}",
            )
        except Exception as exc:  # noqa: BLE001 - la técnica falla, el run sigue
            logger.exception("Técnica %s lanzó una excepción inesperada", tecnica_id.value)
            return ResultadoTecnica(status=TecnicaStatus.ERROR, error_detail=str(exc))

        return ResultadoTecnica(
            status=TecnicaStatus.SUCCESS,
            raw_response=json.dumps(respuesta, default=str),
            recursos=recursos,
        )

    # --- Técnicas MITRE --------------------------------------------------

    def _llamar(self, tecnica_id: TecnicaID) -> tuple[dict[str, Any], list[str]]:
        """Hace la llamada de la técnica y devuelve (respuesta, recursos alcanzados)."""
        cuenta = self._config.lab_account_id
        if tecnica_id == TecnicaID.T1078_004:
            r = self._senuelo("sts").get_caller_identity()
            return r, [r.get("Arn", "")]
        if tecnica_id == TecnicaID.T1087_004:
            r = self._senuelo("iam").list_users()
            return r, [f"arn:aws:iam::{cuenta}:user/{u['UserName']}" for u in r.get("Users", [])]
        if tecnica_id == TecnicaID.T1526:
            r = self._senuelo("s3").list_buckets()
            return r, [f"arn:aws:s3:::{b['Name']}" for b in r.get("Buckets", [])]
        if tecnica_id == TecnicaID.T1530:
            r = self._senuelo("s3").get_object(Bucket=self._config.decoy_bucket, Key=_OBJETO_SENUELO)
            return (
                {"ContentLength": r.get("ContentLength"), "LastModified": str(r.get("LastModified"))},
                [f"arn:aws:s3:::{self._config.decoy_bucket}/{_OBJETO_SENUELO}"],
            )
        if tecnica_id == TecnicaID.IAM_ESCALATION:
            # El permissions boundary debe negarlo.
            self._senuelo("iam").attach_user_policy(
                UserName=self._decoy_user,
                PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess",
            )
            return {"attached": True}, [f"arn:aws:iam::{cuenta}:user/{self._decoy_user}"]
        raise ValueError(f"Técnica no soportada: {tecnica_id}")

    def _senuelo(self, servicio: str) -> Any:
        """Cliente boto3 con las credenciales filtradas del usuario señuelo (D6)."""
        creds = self._obtener_credenciales_señuelo()
        return self._session.client(
            servicio,
            aws_access_key_id=creds["access_key_id"],
            aws_secret_access_key=creds["secret_access_key"],
        )

    def _obtener_credenciales_señuelo(self) -> dict[str, str]:
        secretos = self._session.client("secretsmanager")
        response = secretos.get_secret_value(SecretId=self._decoy_key_secret)
        return json.loads(response["SecretString"])

    # --- Remediación (catálogo cerrado, D7): siempre con el rol propio ----

    def apply(self, accion: AccionRemediacion, run_id: str) -> None:
        """Aplica una acción de remediación del catálogo cerrado."""
        if accion == AccionRemediacion.REVOCAR_CLAVE_FILTRADA:
            self._cambiar_claves("Inactive")
        elif accion in _DENEGACIONES:
            nombre, operacion, recurso = _DENEGACIONES[accion]
            self._session.client("iam").put_user_policy(
                UserName=self._decoy_user,
                PolicyName=nombre,
                PolicyDocument=json.dumps({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Deny",
                        "Action": operacion,
                        "Resource": recurso.format(bucket=self._config.decoy_bucket),
                    }],
                }),
            )
        elif accion in _ALARMAS:
            self._crear_alarma(accion)
        else:
            raise ValueError(f"Acción de remediación no soportada: {accion}")
        logger.info("Acción %s aplicada (run %s)", accion.value, run_id)

    def reset(self) -> None:
        """Quita lo aplicado por runs anteriores (D16)."""
        self._cambiar_claves("Active")
        iam = self._session.client("iam")
        puestas = iam.list_user_policies(UserName=self._decoy_user).get("PolicyNames", [])
        for nombre, _, _ in _DENEGACIONES.values():
            if nombre in puestas:
                iam.delete_user_policy(UserName=self._decoy_user, PolicyName=nombre)

        eventos = self._session.client("events")
        for nombre, _, _ in _ALARMAS.values():
            try:
                eventos.delete_rule(Name=nombre)
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                    raise
        self._session.client("cloudwatch").delete_alarms(
            AlarmNames=[nombre for nombre, _, _ in _ALARMAS.values()]
        )

    def _cambiar_claves(self, estado: str) -> None:
        """Nunca borra la clave: reset() tiene que poder reactivarla (D19)."""
        iam = self._session.client("iam")
        claves = iam.list_access_keys(UserName=self._decoy_user)
        for clave in claves.get("AccessKeyMetadata", []):
            if clave["Status"] != estado:
                iam.update_access_key(
                    UserName=self._decoy_user, AccessKeyId=clave["AccessKeyId"], Status=estado
                )

    def _crear_alarma(self, accion: AccionRemediacion) -> None:
        """Regla de EventBridge sobre CloudTrail más una alarma sobre sus coincidencias."""
        nombre, origen, operacion = _ALARMAS[accion]
        self._session.client("events").put_rule(
            Name=nombre,
            State="ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS",
            EventPattern=json.dumps({
                "source": [f"aws.{origen}"],
                "detail-type": ["AWS API Call via CloudTrail"],
                "detail": {"eventName": [operacion], "userIdentity": {"userName": [self._decoy_user]}},
            }),
        )
        self._session.client("cloudwatch").put_metric_alarm(
            AlarmName=nombre,
            Namespace="AWS/Events",
            MetricName="MatchedEvents",
            Dimensions=[{"Name": "RuleName", "Value": nombre}],
            Statistic="Sum",
            Period=60,
            EvaluationPeriods=1,
            Threshold=1,
            ComparisonOperator="GreaterThanOrEqualToThreshold",
            TreatMissingData="notBreaching",
        )
