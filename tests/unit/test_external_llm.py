"""External fallback for when Bedrock does not answer."""

import json
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from src.adapters.outbound.external_llm import call_provider, WithFallback
from src.shared.exceptions import InfrastructureError

REQUEST = {
    "system": [{"text": "system"}],
    "messages": [{"role": "user", "content": [{"text": "arn:aws:iam::123456789012:user/x"}]}],
    "inferenceConfig": {"maxTokens": 100},
}


def _client(secret: dict, **budget) -> WithFallback:
    bedrock = MagicMock()
    bedrock.converse.side_effect = ClientError({"Error": {"Code": "ThrottlingException"}}, "Converse")
    secrets = MagicMock()
    secrets.get_secret_value.return_value = {"SecretString": json.dumps(secret)}
    return WithFallback(bedrock, secrets, "kintsugi/llm", **budget)


def test_without_a_key_the_bedrock_error_propagates():
    with pytest.raises(ClientError):
        _client({}).converse(**REQUEST)


def test_uses_the_provider_without_sending_the_account_number():
    output = {"choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}]}
    with patch("src.adapters.outbound.external_llm.call_provider", return_value=output) as call_provider:
        response = _client({"api_key": "k", "model": "m", "base_url": "u"}).converse(**REQUEST)
    assert response["output"]["message"]["content"][0]["text"] == "{}"
    assert "123456789012" not in json.dumps(call_provider.call_args.args[2])


def test_the_caller_budget_reaches_the_provider():
    """The API Lambda has 29s, so its chat must not inherit the 60s/15s default."""
    output = {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]}
    client = _client({"api_key": "k", "model": "m", "base_url": "u"}, timeout=20, retry_wait=0)
    with patch("src.adapters.outbound.external_llm.call_provider", return_value=output) as call_provider:
        client.converse(**REQUEST)
    assert call_provider.call_args.kwargs == {"timeout": 20, "retry_wait": 0}


def test_the_task_budget_is_still_the_patient_one():
    output = {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]}
    client = _client({"api_key": "k", "model": "m", "base_url": "u"})
    with patch("src.adapters.outbound.external_llm.call_provider", return_value=output) as call_provider:
        client.converse(**REQUEST)
    assert call_provider.call_args.kwargs == {"timeout": 60, "retry_wait": 15}


def test_a_429_is_retried_once_without_waiting_when_the_wait_is_zero():
    import urllib.error

    too_many = urllib.error.HTTPError("https://example.invalid", 429, "Too Many Requests", {}, None)
    with patch("src.adapters.outbound.external_llm.urllib.request.urlopen", side_effect=too_many), \
         patch("src.adapters.outbound.external_llm.time.sleep") as sleep:
        with pytest.raises(InfrastructureError):
            call_provider({"base_url": "https://example.invalid", "api_key": "k"}, "/chat/completions", {}, timeout=20, retry_wait=0)
    sleep.assert_called_once_with(0)
