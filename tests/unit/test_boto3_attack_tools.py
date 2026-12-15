"""Tests for Boto3AttackTools (G2, task 2.2) with a boto3 mock."""

import json
from unittest.mock import MagicMock, patch

import pytest

from src.adapters.outbound.boto3_attack_tools import Boto3AttackTools
from src.domain.entities.recommendation import RemediationAction
from src.domain.entities.attack_technique import TechniqueID, TechniqueStatus
from src.domain.ports.attack_tools_port import TechniqueResult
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
    """Builds a mock session with mock clients for STS, IAM and S3."""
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
            {"Name": "decoy-bucket", "CreationDate": "2026-01-01"},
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
    """target_arn returns the right ARN for each technique."""
    tools = _make_tools()
    assert tools.target_arn(TechniqueID.T1078_004) == "arn:aws:sts::*:get-caller-identity"
    assert tools.target_arn(TechniqueID.T1087_004) == "arn:aws:iam::*:user"
    assert tools.target_arn(TechniqueID.T1526) == "arn:aws:s3:::*"
    assert tools.target_arn(TechniqueID.T1530) == "arn:aws:s3:::decoy/*"
    assert tools.target_arn(TechniqueID.IAM_ESCALATION) == "arn:aws:iam::*:policy"


def test_validate_target_arn_allowed():
    """validate_target_arn returns True for ARNs in the allowlist."""
    tools = _make_tools()
    assert tools.validate_target_arn("arn:aws:sts::*:get-caller-identity") is True
    assert tools.validate_target_arn("arn:aws:s3:::decoy/objeto.json") is True


def test_validate_target_arn_not_allowed():
    """validate_target_arn returns False for ARNs that are not allowed."""
    tools = _make_tools()
    assert tools.validate_target_arn("arn:aws:ec2::*:instance/*") is False


def test_execute_t1078_004_success():
    """T1078.004 ejecuta GetCallerIdentity exitosamente."""
    tools = _make_tools()
    result = tools.execute(TechniqueID.T1078_004)

    assert isinstance(result, TechniqueResult)
    assert result.status == TechniqueStatus.SUCCESS
    assert result.resources == ["arn:aws:iam::123456789012:user/kintsugi-decoy"]


def test_execute_t1087_004_success():
    """T1087.004 ejecuta ListUsers exitosamente."""
    tools = _make_tools()
    result = tools.execute(TechniqueID.T1087_004)

    assert result.status == TechniqueStatus.SUCCESS
    assert len(result.resources) == 2


def test_execute_t1526_success():
    """T1526 ejecuta ListBuckets exitosamente."""
    tools = _make_tools()
    result = tools.execute(TechniqueID.T1526)

    assert result.status == TechniqueStatus.SUCCESS
    assert len(result.resources) == 2


def test_execute_t1530_success():
    """T1530 runs GetObject on the decoy bucket successfully."""
    tools = _make_tools()
    result = tools.execute(TechniqueID.T1530)

    assert result.status == TechniqueStatus.SUCCESS
    assert "datos-senuelo.json" in result.resources[0]


def test_execute_t1098_001_blocked_by_the_boundary():
    """T1098.001 (AttachUserPolicy): AccessDenied counts as blocked."""
    tools = _make_tools()
    result = tools.execute(TechniqueID.IAM_ESCALATION)

    assert result.status == TechniqueStatus.BLOCKED
    assert "AccessDenied" in result.error_detail


def test_execute_with_disallowed_arn_raises():
    """Running with a disallowed ARN raises AllowlistViolationError."""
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
        tools.execute(TechniqueID.T1078_004)


def test_apply_remediation_revoke_key():
    """apply with REVOKE_LEAKED_KEY calls update_access_key."""
    tools = _make_tools()
    tools.apply(RemediationAction.REVOKE_LEAKED_KEY, "r1")

    # Check that update_access_key was called on the IAM client
    iam_client = tools._session.client("iam")
    assert iam_client.update_access_key.called
    call_kwargs = iam_client.update_access_key.call_args.kwargs
    assert call_kwargs["Status"] == "Inactive"
    assert call_kwargs["UserName"] == "kintsugi-decoy"


def test_apply_remediation_deny_users():
    """apply with DENY_USER_ENUMERATION puts an inline policy."""
    tools = _make_tools()
    tools.apply(RemediationAction.DENY_USER_ENUMERATION, "r1")

    iam_client = tools._session.client("iam")
    assert iam_client.put_user_policy.called
    call_kwargs = iam_client.put_user_policy.call_args.kwargs
    assert call_kwargs["PolicyName"] == "KintsugiDenyListUsers"
    assert "iam:ListUsers" in call_kwargs["PolicyDocument"]


def test_apply_remediation_deny_buckets():
    """apply with DENY_BUCKET_LISTING puts an inline policy."""
    tools = _make_tools()
    tools.apply(RemediationAction.DENY_BUCKET_LISTING, "r1")

    iam_client = tools._session.client("iam")
    assert iam_client.put_user_policy.called
    call_kwargs = iam_client.put_user_policy.call_args.kwargs
    assert call_kwargs["PolicyName"] == "KintsugiDenyListBuckets"
    assert "s3:ListAllMyBuckets" in call_kwargs["PolicyDocument"]


def test_apply_remediation_deny_decoy_read():
    """apply with DENY_DECOY_READ puts an inline policy."""
    tools = _make_tools()
    tools.apply(RemediationAction.DENY_DECOY_READ, "r1")

    iam_client = tools._session.client("iam")
    assert iam_client.put_user_policy.called
    call_kwargs = iam_client.put_user_policy.call_args.kwargs
    assert call_kwargs["PolicyName"] == "KintsugiDenyReadDecoy"
    assert "s3:GetObject" in call_kwargs["PolicyDocument"]


def test_apply_remediation_alarms():
    """apply with the alarms does not raise."""
    tools = _make_tools()
    tools.apply(RemediationAction.ALARM_LEAKED_KEY, "r1")
    tools.apply(RemediationAction.ALARM_ESCALATION, "r1")


def test_remediation_uses_own_role_not_the_leaked_key():
    tools = _make_tools()
    tools.apply(RemediationAction.DENY_USER_ENUMERATION, "r1")

    for llamada in tools._session.client.call_args_list:
        assert "aws_access_key_id" not in llamada.kwargs


def test_reset_reactivates_the_revoked_key():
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


def test_reset_does_not_raise():
    """reset does not raise."""
    tools = _make_tools()
    tools.reset()  # must return without error


if __name__ == "__main__":
    import sys
    sys.exit(pytest.main([__file__, "-v"]))
