from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from src.adapters.inbound.lambdas import _bedrock


@patch("src.adapters.inbound.lambdas.boto3.client")
def test_bedrock_role_refresh(client, monkeypatch):
    monkeypatch.delenv("BEDROCK_ROLE_ARN", raising=False)
    assert _bedrock() is client.return_value
    monkeypatch.setenv("BEDROCK_ROLE_ARN", "test-role")
    assume = client.return_value.assume_role
    assume.return_value = {"Credentials": {
        "AccessKeyId": "id", "SecretAccessKey": "key", "SessionToken": "token",
        "Expiration": datetime.now(timezone.utc) + timedelta(hours=1),
    }}
    model = _bedrock(region_name="us-west-2")
    assert not assume.called
    model.converse()
    model.converse()
    assume.assert_called_once_with(RoleArn="test-role", RoleSessionName="KintsugiNova")
    model.expires = datetime.now(timezone.utc)
    model.converse()
    assert assume.call_count == 2
    assert client.call_args.kwargs["aws_session_token"] == "token"
