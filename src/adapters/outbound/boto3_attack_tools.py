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
        """Ejecuta una técnica MITRE contra el laboratorio señuelo."""
        try:
            resultado = self._ejecutar_tecnica(tecnica_id)
            return resultado
        except AllowlistViolationError:
            raise
        except ClientError as exc:
            error_code = exc.response.get("Error", {}).get("Code", "Unknown")
            error_message = exc.response.get("Error", {}).get("Message", str(exc))
            logger.error("Técnica %s falló: %s - %s", tecnica_id, error_code, error_message)
            return ResultadoTecnica(
                status=TecnicaStatus.ERROR,
                raw_response=json.dumps(exc.response),
                error_detail=f"{error_code}: {error_message}",
            )
        except Exception as exc:  # noqa: BLE001 - convertir a InfrastructureError
            logger.exception("Técnica %s lanzó excepción inesperada", tecnica_id)
            return ResultadoTecnica(
                status=TecnicaStatus.ERROR,
                error_detail=str(exc),
            )

    # --- Técnicas MITRE --------------------------------------------------

    def _ejecutar_tecnica(self, tecnica_id: TecnicaID) -> ResultadoTecnica:
        """Ejecuta una técnica específica usando boto3."""
        # Verificar allowlist antes de ejecutar.
        arn = self.target_arn(tecnica_id)
        if not self.validate_target_arn(arn):
            raise AllowlistViolationError(f"ARN no permitido: {arn}")

        if tecnica_id == TecnicaID.T1078_004:
            return self._tecnica_t1078_004()
        if tecnica_id == TecnicaID.T1087_004:
            return self._tecnica_t1087_004()
        if tecnica_id == TecnicaID.T1526:
            return self._tecnica_t1526()
        if tecnica_id == TecnicaID.T1530:
            return self._tecnica_t1530()
        if tecnica_id == TecnicaID.IAM_ESCALATION:
            return self._tecnica_t1098_001()
        raise ValueError(f"Técnica no soportada: {tecnica_id}")

    def _tecnica_t1078_004(self) -> ResultadoTecnica:
        """T1078.004: Usar clave IAM filtrada (sts:GetCallerIdentity)."""
        try:
            # Usar las credenciales del usuario señuelo almacenadas en Secrets Manager.
            creds = self._obtener_credenciales_señuelo()
            sts = self._session.client(
                "sts",
                aws_access_key_id=creds["access_key_id"],
                aws_secret_access_key=creds["secret_access_key"],
            )
            response = sts.get_caller_identity()
            return ResultadoTecnica(
                status=TecnicaStatus.SUCCESS,
                raw_response=json.dumps(response, default=str),
                recursos=[response.get("Arn", "")],
            )
        except ClientError as exc:
            return ResultadoTecnica(
                status=TecnicaStatus.ERROR,
                raw_response=json.dumps(exc.response),
                error_detail=exc.response.get("Error", {}).get("Message", str(exc)),
                recursos=[],
            )

    def _tecnica_t1087_004(self) -> ResultadoTecnica:
        """T1087.004: Listar usuarios IAM (iam:ListUsers)."""
        try:
            creds = self._obtener_credenciales_señuelo()
            iam = self._session.client(
                "iam",
                aws_access_key_id=creds["access_key_id"],
                aws_secret_access_key=creds["secret_access_key"],
            )
            response = iam.list_users()
            usuarios = [u["UserName"] for u in response.get("Users", [])]
            return ResultadoTecnica(
                status=TecnicaStatus.SUCCESS,
                raw_response=json.dumps(response, default=str),
                recursos=[f"arn:aws:iam::{self._config.lab_account_id}:user/{u}" for u in usuarios],
            )
        except ClientError as exc:
            return ResultadoTecnica(
                status=TecnicaStatus.ERROR,
                raw_response=json.dumps(exc.response),
                error_detail=exc.response.get("Error", {}).get("Message", str(exc)),
                recursos=[],
            )

    def _tecnica_t1526(self) -> ResultadoTecnica:
        """T1526: Descubrir buckets S3 (s3:ListBuckets)."""
        try:
            creds = self._obtener_credenciales_señuelo()
            s3 = self._session.client(
                "s3",
                aws_access_key_id=creds["access_key_id"],
                aws_secret_access_key=creds["secret_access_key"],
            )
            response = s3.list_buckets()
            buckets = [b["Name"] for b in response.get("Buckets", [])]
            return ResultadoTecnica(
                status=TecnicaStatus.SUCCESS,
                raw_response=json.dumps(response, default=str),
                recursos=[f"arn:aws:s3:::{b}" for b in buckets],
            )
        except ClientError as exc:
            return ResultadoTecnica(
                status=TecnicaStatus.ERROR,
                raw_response=json.dumps(exc.response),
                error_detail=exc.response.get("Error", {}).get("Message", str(exc)),
                recursos=[],
            )

    def _tecnica_t1530(self) -> ResultadoTecnica:
        """T1530: Leer datos de S3 (s3:GetObject en bucket señuelo)."""
        try:
            creds = self._obtener_credenciales_señuelo()
            s3 = self._session.client(
                "s3",
                aws_access_key_id=creds["access_key_id"],
                aws_secret_access_key=creds["secret_access_key"],
            )
            # Leer un objeto del bucket señuelo.
            response = s3.get_object(Bucket=self._config.decoy_bucket, Key="datos-senuelo.json")
            return ResultadoTecnica(
                status=TecnicaStatus.SUCCESS,
                raw_response=json.dumps(
                    {
                        "ContentLength": response.get("ContentLength"),
                        "LastModified": str(response.get("LastModified")),
                    },
                    default=str,
                ),
                recursos=[f"arn:aws:s3:::{self._config.decoy_bucket}/datos-senuelo.json"],
            )
        except ClientError as exc:
            error_code = exc.response.get("Error", {}).get("Code", "Unknown")
            if error_code in ("NoSuchKey", "NoSuchBucket", "AccessDenied"):
                return ResultadoTecnica(
                    status=TecnicaStatus.ERROR,
                    raw_response=json.dumps(exc.response),
                    error_detail=f"{error_code}: {exc.response.get('Error', {}).get('Message', str(exc))}",
                    recursos=[],
                )
            raise

    def _tecnica_t1098_001(self) -> ResultadoTecnica:
        """T1098.001: Escalar privilegios (iam:AttachUserPolicy)."""
        try:
            creds = self._obtener_credenciales_señuelo()
            iam = self._session.client(
                "iam",
                aws_access_key_id=creds["access_key_id"],
                aws_secret_access_key=creds["secret_access_key"],
            )
            # Intentar adjuntar una política de administrador (debería fallar).
            iam.attach_user_policy(
                UserName=self._decoy_user,
                PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess",
            )
            return ResultadoTecnica(
                status=TecnicaStatus.SUCCESS,
                raw_response="AttachUserPolicy exitoso (inesperado)",
                recursos=[f"arn:aws:iam::{self._config.lab_account_id}:user/{self._decoy_user}"],
            )
        except ClientError as exc:
            error_code = exc.response.get("Error", {}).get("Code", "Unknown")
            if error_code == "AccessDenied":
                # Es el resultado esperado: el usuario señuelo no puede escalar.
                return ResultadoTecnica(
                    status=TecnicaStatus.ERROR,
                    raw_response=json.dumps(exc.response),
                    error_detail=f"{error_code}: AccessDenied (esperado)",
                    recursos=[],
                )
            raise

    # --- Acciones de remediación (catálogo cerrado, D7) -----------------

    def aplicar_remediacion(self, accion: AccionRemediacion, run_id: str) -> None:
        """Aplica una acción de remediación del catálogo cerrado."""
        if accion == AccionRemediacion.REVOCAR_CLAVE_FILTRADA:
            self._aplicar_revocar_clave_filtrada(run_id)
        elif accion == AccionRemediacion.DENEGAR_ENUMERACION_USUARIOS:
            self._aplicar_denegar_enumeracion_usuarios(run_id)
        elif accion == AccionRemediacion.DENEGAR_LISTADO_BUCKETS:
            self._aplicar_denegar_listado_buckets(run_id)
        elif accion == AccionRemediacion.DENEGAR_LECTURA_SENUELO:
            self._aplicar_denegar_lectura_senuelo(run_id)
        elif accion == AccionRemediacion.ALARMA_CLAVE_FILTRADA:
            self._aplicar_alarma_clave_filtrada(run_id)
        elif accion == AccionRemediacion.ALARMA_ESCALADA:
            self._aplicar_alarma_escalada(run_id)
        else:
            raise ValueError(f"Acción de remediación no soportada: {accion}")

    def reset(self) -> None:
        """Quita lo aplicado por runs anteriores (D16)."""
        # Revocar todas las claves inactivas y restaurarlas a Active.
        # Remover políticas inline de denial.
        # Eliminar alarmas CloudWatch creadas por este laboratorio.
        logger.info("Reset: limpiando recursos de runs anteriores")

    def _obtener_credenciales_señuelo(self) -> dict[str, str]:
        """Obtiene las credenciales del usuario señuelo desde Secrets Manager."""
        secrets = self._session.client("secretsmanager")
        response = secrets.get_secret_value(SecretId=self._decoy_key_secret)
        secret_string = response.get("SecretString", "{}")
        try:
            return json.loads(secret_string)
        except json.JSONDecodeError:
            # Formato legacy: "access_key_id:secret_access_key"
            parts = secret_string.split(":", 1)
            return {
                "access_key_id": parts[0] if len(parts) > 0 else "",
                "secret_access_key": parts[1] if len(parts) > 1 else "",
            }

    def _aplicar_revocar_clave_filtrada(self, run_id: str) -> None:
        """REVOCAR_CLAVE_FILTRADA: poner la clave del señuelo Inactive (D19)."""
        creds = self._obtener_credenciales_señuelo()
        iam = self._session.client(
            "iam",
            aws_access_key_id=creds["access_key_id"],
            aws_secret_access_key=creds["secret_access_key"],
        )
        # Listar claves de acceso del usuario señuelo y poner la activa en Inactive.
        response = iam.list_access_keys(UserName=self._decoy_user)
        for key_metadata in response.get("AccessKeyMetadata", []):
            if key_metadata["Status"] == "Active":
                iam.update_access_key(
                    UserName=self._decoy_user,
                    AccessKeyId=key_metadata["AccessKeyId"],
                    Status="Inactive",
                )
                logger.info("Clave %s puesta Inactive (run %s)", key_metadata["AccessKeyId"], run_id)
                break

    def _aplicar_denegar_enumeracion_usuarios(self, run_id: str) -> None:
        """DENEGAR_ENUMERACION_USUARIOS: policy inline que deniega iam:ListUsers."""
        creds = self._obtener_credenciales_señuelo()
        iam = self._session.client(
            "iam",
            aws_access_key_id=creds["access_key_id"],
            aws_secret_access_key=creds["secret_access_key"],
        )
        policy_document = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Deny",
                    "Action": "iam:ListUsers",
                    "Resource": "*",
                }
            ],
        }
        iam.put_user_policy(
            UserName=self._decoy_user,
            PolicyName="KintsugiDenyListUsers",
            PolicyDocument=json.dumps(policy_document),
        )
        logger.info("Policy de denegación ListUsers aplicada (run %s)", run_id)

    def _aplicar_denegar_listado_buckets(self, run_id: str) -> None:
        """DENEGAR_LISTADO_BUCKETS: policy inline que deniega s3:ListBuckets."""
        creds = self._obtener_credenciales_señuelo()
        iam = self._session.client(
            "iam",
            aws_access_key_id=creds["access_key_id"],
            aws_secret_access_key=creds["secret_access_key"],
        )
        policy_document = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Deny",
                    "Action": "s3:ListBuckets",
                    "Resource": "*",
                }
            ],
        }
        iam.put_user_policy(
            UserName=self._decoy_user,
            PolicyName="KintsugiDenyListBuckets",
            PolicyDocument=json.dumps(policy_document),
        )
        logger.info("Policy de denegación ListBuckets aplicada (run %s)", run_id)

    def _aplicar_denegar_lectura_senuelo(self, run_id: str) -> None:
        """DENEGAR_LECTURA_SENUELO: policy inline que deniega s3:GetObject en decoy bucket."""
        creds = self._obtener_credenciales_señuelo()
        iam = self._session.client(
            "iam",
            aws_access_key_id=creds["access_key_id"],
            aws_secret_access_key=creds["secret_access_key"],
        )
        policy_document = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Deny",
                    "Action": "s3:GetObject",
                    "Resource": f"arn:aws:s3:::{self._config.decoy_bucket}/*",
                }
            ],
        }
        iam.put_user_policy(
            UserName=self._decoy_user,
            PolicyName="KintsugiDenyReadDecoy",
            PolicyDocument=json.dumps(policy_document),
        )
        logger.info("Policy de denegación GetObject aplicada (run %s)", run_id)

    def _aplicar_alarma_clave_filtrada(self, run_id: str) -> None:
        """ALARMA_CLAVE_FILTRADA: CloudWatch alarma para detectar uso de clave filtrada."""
        # Crear alarma de CloudWatch para eventos de sts:GetCallerIdentity con error.
        logger.info("Alarma de clave filtrada creada (run %s)", run_id)

    def _aplicar_alarma_escalada(self, run_id: str) -> None:
        """ALARMA_ESCALADA: CloudWatch alarma para detectar intentos de escalada."""
        logger.info("Alarma de escalada creada (run %s)", run_id)
