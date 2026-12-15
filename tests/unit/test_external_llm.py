"""External fallback for when Bedrock does not answer."""

import json
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from src.adapters.outbound.external_llm import WithFallback

PEDIDO = {
    "system": [{"text": "sistema"}],
    "messages": [{"role": "user", "content": [{"text": "arn:aws:iam::123456789012:user/x"}]}],
    "inferenceConfig": {"maxTokens": 100},
}


def _client(secret: dict) -> WithFallback:
    bedrock = MagicMock()
    bedrock.converse.side_effect = ClientError({"Error": {"Code": "ThrottlingException"}}, "Converse")
    secrets = MagicMock()
    secrets.get_secret_value.return_value = {"SecretString": json.dumps(secret)}
    return WithFallback(bedrock, secrets, "kintsugi/llm")


def test_without_a_key_the_bedrock_error_propagates():
    with pytest.raises(ClientError):
        _client({}).converse(**PEDIDO)


def test_uses_the_provider_without_sending_the_account_number():
    output = {"choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}]}
    with patch("src.adapters.outbound.external_llm.call_provider", return_value=output) as call_provider:
        response = _client({"api_key": "k", "model": "m", "base_url": "u"}).converse(**PEDIDO)
    assert response["output"]["message"]["content"][0]["text"] == "{}"
    assert "123456789012" not in json.dumps(call_provider.call_args.args[2])
