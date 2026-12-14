"""Tests para Boto3AttackTools (G2, tarea 2.2) usando mock de boto3."""

import json
from unittest.mock import MagicMock, patch

import pytest

from src.adapters.outbound.boto3_attack_tools import Boto3AttackTools
from src.domain.entities.recomendacion import AccionRemediacion
from src.domain.entities.tecnica_ataque import TecnicaID, TecnicaStatus
from src.domain.ports.attack_tools_port import ResultadoTecnica
from src.shared.config import Config
from src.shared.exceptions import AllowlistViolationError


def _make_config() -> Config:
    return Config.from_env({
        "ALLOWLIST_ARNS": json.dumps([
            "arn:aws:sts::*:get-caller-identity",
            "arn:aws:iam::*:user",
            "arn:aws:s3:::*",
            "arn:aws:s3:::decoy/*",
            "arn:aws:iam::*:policy",
        ]),
        "DECOY_USER_NAME": "kintsugi-decoy",
        "DECOY_KEY_SECRET": "kintsugi/decoy-key",
        "AWS_DEFAULT_REGION": "us-east-1",
        "LAB_ACCOUNT_ID": "123456789012",
    })


def _make_mock_session():
    """Crea un session mock con clientes mock para STS, IAM y S3."""
    session = MagicMock()

    # Mock STS client
    sts_client = MagicMock()
    sts_client.get_caller_identity.return_value = {
        "Arn": "arn:aws:iam::123456789012:user/kintsugi-decoy",
        "Account": "123456789012",
        "UserId": "AKIAEXAMPLE",
    }

    # Mock IAM client
    iam_client = MagicMock()
    iam_client.list_users.return_value = {
        "Users": [
            {"UserName": "user1", "Arn": "arn:aws:iam::123456789012:user/user1"},
            {"UserName": "user2", "Arn": "arn:aws:iam::123456789012:user/user2"},
        ]
    }
    iam_client.list_access_keys.return_value = {
        "AccessKeyMetadata": [
            {"AccessKeyId": "AKIAEXAMPLE", "Status": "Active", "UserName": "kintsugi-decoy"},
        ]
    }
    iam_client.attach_user_policy.side_effect = __import__("botocore.exceptions", fromlist=["ClientError"]).ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "User is not authorized"}},
        "AttachUserPolicy",
    )

    # Mock S3 client
    s3_client = MagicMock()
    s3_client.list_buckets.return_value = {
        "Buckets": [
            {"Name": "bucket-senuelo", "CreationDate": "2026-01-01"},
            {"Name": "otro-bucket", "CreationDate": "2026-01-02"},
        ]
    }
    s3_client.get_object.return_value = {
        "ContentLength": 1024,
        "LastModified": "2026-01-01T00:00:00Z",
    }

    # Secrets Manager mock
    secrets_client = MagicMock()
    secrets_client.get_secret_value.return_value = {
        "SecretString": json.dumps({
            "access_key_id": "AKIAEXAMPLE",
            "secret_access_key": "SECRETKEYEXAMPLE",
        })
    }

    otros = {}  # events, cloudwatch

    # session.client returns the right mock based on service name
    def client_side_effect(service_name, **kwargs):
        if service_name == "sts":
            return sts_client
        if service_name == "iam":
            return iam_client
        if service_name == "s3":
            return s3_client
        if service_name == "secretsmanager":
            return secrets_client
        return otros.setdefault(service_name, MagicMock())

    session.client.side_effect = client_side_effect
    return session


def _make_tools(mock_session=None):
    config = _make_config()
    if mock_session is None:
        mock_session = _make_mock_session()
    with patch("src.adapters.outbound.boto3_attack_tools.boto3.Session", return_value=mock_session):
        return Boto3AttackTools(config)


def test_target_arn():
    """target_arn retorna el ARN correcto para cada técnica."""
    tools = _make_tools()
    assert tools.target_arn(TecnicaID.T1078_004) == "arn:aws:sts::*:get-caller-identity"
    assert tools.target_arn(TecnicaID.T1087_004) == "arn:aws:iam::*:user"
    assert tools.target_arn(TecnicaID.T1526) == "arn:aws:s3:::*"
    assert tools.target_arn(TecnicaID.T1530) == "arn:aws:s3:::decoy/*"
    assert tools.target_arn(TecnicaID.IAM_ESCALATION) == "arn:aws:iam::*:policy"


def test_validate_target_arn_permitido():
    """validate_target_arn retorna True para ARNs en la allowlist."""
    tools = _make_tools()
    assert tools.validate_target_arn("arn:aws:sts::*:get-caller-identity") is True
    assert tools.validate_target_arn("arn:aws:s3:::decoy/objeto.json") is True


def test_validate_target_arn_no_permitido():
    """validate_target_arn retorna False para ARNs no permitidos."""
    tools = _make_tools()
    assert tools.validate_target_arn("arn:aws:ec2::*:instance/*") is False


def test_ejecutar_t1078_004_exito():
    """T1078.004 ejecuta GetCallerIdentity exitosamente."""
    tools = _make_tools()
    resultado = tools.execute(TecnicaID.T1078_004)

    assert isinstance(resultado, ResultadoTecnica)
    assert resultado.status == TecnicaStatus.SUCCESS
    assert resultado.recursos == ["arn:aws:iam::123456789012:user/kintsugi-decoy"]


def test_ejecutar_t1087_004_exito():
    """T1087.004 ejecuta ListUsers exitosamente."""
    tools = _make_tools()
    resultado = tools.execute(TecnicaID.T1087_004)

    assert resultado.status == TecnicaStatus.SUCCESS
    assert len(resultado.recursos) == 2


def test_ejecutar_t1526_exito():
    """T1526 ejecuta ListBuckets exitosamente."""
    tools = _make_tools()
    resultado = tools.execute(TecnicaID.T1526)

    assert resultado.status == TecnicaStatus.SUCCESS
    assert len(resultado.recursos) == 2


def test_ejecutar_t1530_exito():
    """T1530 ejecuta GetObject en bucket señuelo exitosamente."""
    tools = _make_tools()
    resultado = tools.execute(TecnicaID.T1530)

    assert resultado.status == TecnicaStatus.SUCCESS
    assert "datos-senuelo.json" in resultado.recursos[0]


def test_ejecutar_t1098_001_bloqueada_por_el_boundary():
    """T1098.001 (AttachUserPolicy): AccessDenied cuenta como bloqueada."""
    tools = _make_tools()
    resultado = tools.execute(TecnicaID.IAM_ESCALATION)

    assert resultado.status == TecnicaStatus.BLOCKED
    assert "AccessDenied" in resultado.error_detail


def test_ejecutar_arn_no_permitido_lanza_excepcion():
    """Ejecutar con ARN no permitido lanza AllowlistViolationError."""
    config = Config.from_env({
        "ALLOWLIST_ARNS": json.dumps([]),
        "DECOY_USER_NAME": "kintsugi-decoy",
        "DECOY_KEY_SECRET": "kintsugi/decoy-key",
        "AWS_DEFAULT_REGION": "us-east-1",
        "LAB_ACCOUNT_ID": "123456789012",
    })
    with patch("src.adapters.outbound.boto3_attack_tools.boto3.Session"):
        tools = Boto3AttackTools(config)

    with pytest.raises(AllowlistViolationError):
        tools.execute(TecnicaID.T1078_004)


def test_aplicar_remediacion_revocar_clave():
    """apply con REVOCAR_CLAVE_FILTRADA llama update_access_key."""
    tools = _make_tools()
    tools.apply(AccionRemediacion.REVOCAR_CLAVE_FILTRADA, "r1")

    # Verificar que se llamó a update_access_key en el cliente IAM
    iam_client = tools._session.client("iam")
    assert iam_client.update_access_key.called
    call_kwargs = iam_client.update_access_key.call_args.kwargs
    assert call_kwargs["Status"] == "Inactive"
    assert call_kwargs["UserName"] == "kintsugi-decoy"


def test_aplicar_remediacion_denegar_usuarios():
    """apply con DENEGAR_ENUMERACION_USUARIOS pone policy inline."""
    tools = _make_tools()
    tools.apply(AccionRemediacion.DENEGAR_ENUMERACION_USUARIOS, "r1")

    iam_client = tools._session.client("iam")
    assert iam_client.put_user_policy.called
    call_kwargs = iam_client.put_user_policy.call_args.kwargs
    assert call_kwargs["PolicyName"] == "KintsugiDenyListUsers"
    assert "iam:ListUsers" in call_kwargs["PolicyDocument"]


def test_aplicar_remediacion_denegar_buckets():
    """apply con DENEGAR_LISTADO_BUCKETS pone policy inline."""
    tools = _make_tools()
    tools.apply(AccionRemediacion.DENEGAR_LISTADO_BUCKETS, "r1")

    iam_client = tools._session.client("iam")
    assert iam_client.put_user_policy.called
    call_kwargs = iam_client.put_user_policy.call_args.kwargs
    assert call_kwargs["PolicyName"] == "KintsugiDenyListBuckets"
    assert "s3:ListAllMyBuckets" in call_kwargs["PolicyDocument"]


def test_aplicar_remediacion_denegar_lectura_senuelo():
    """apply con DENEGAR_LECTURA_SENUELO pone policy inline."""
    tools = _make_tools()
    tools.apply(AccionRemediacion.DENEGAR_LECTURA_SENUELO, "r1")

    iam_client = tools._session.client("iam")
    assert iam_client.put_user_policy.called
    call_kwargs = iam_client.put_user_policy.call_args.kwargs
    assert call_kwargs["PolicyName"] == "KintsugiDenyReadDecoy"
    assert "s3:GetObject" in call_kwargs["PolicyDocument"]


def test_aplicar_remediacion_alarmas():
    """apply con alarmas no lanza excepción."""
    tools = _make_tools()
    tools.apply(AccionRemediacion.ALARMA_CLAVE_FILTRADA, "r1")
    tools.apply(AccionRemediacion.ALARMA_ESCALADA, "r1")


def test_la_remediacion_usa_el_rol_propio_no_la_clave_filtrada():
    tools = _make_tools()
    tools.apply(AccionRemediacion.DENEGAR_ENUMERACION_USUARIOS, "r1")

    for llamada in tools._session.client.call_args_list:
        assert "aws_access_key_id" not in llamada.kwargs


def test_reset_reactiva_la_clave_revocada():
    tools = _make_tools()
    iam = tools._session.client("iam")
    iam.list_access_keys.return_value = {
        "AccessKeyMetadata": [{"AccessKeyId": "AKIAEXAMPLE", "Status": "Inactive"}]
    }
    iam.list_user_policies.return_value = {"PolicyNames": ["KintsugiDenyReadDecoy", "base"]}

    tools.reset()

    assert iam.update_access_key.call_args.kwargs["Status"] == "Active"
    iam.delete_user_policy.assert_called_once_with(
        UserName="kintsugi-decoy", PolicyName="KintsugiDenyReadDecoy"
    )


def test_reset_no_lanza_excepcion():
    """reset no lanza excepción."""
    tools = _make_tools()
    tools.reset()  # debe retornar sin error


if __name__ == "__main__":
    import sys
    sys.exit(pytest.main([__file__, "-v"]))
