"""Tests for BedrockReasoning (G2, task 2.6) with a fake bedrock-runtime client."""

from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from src.adapters.outbound.bedrock_reasoning import BedrockReasoning
from src.shared.config import Config
from src.shared.exceptions import InfrastructureError, TokenLimitExceededError


def _make_config(**overrides: str) -> Config:
    env = {
        "AWS_DEFAULT_REGION": "us-east-1",
        "BEDROCK_MODEL_ID": "us.anthropic.claude-haiku-4-5-20251001-v1:0",
        "GUARDRAIL_ID": "",
        "MAX_TOKENS_PER_INVOKE": "4096",
    }
    env.update(overrides)
    return Config.from_env(env)


def _client(response: dict | None = None, error: ClientError | None = None):
    client = MagicMock()
    if error is not None:
        client.converse.side_effect = error
    else:
        client.converse.return_value = response or {
            "output": {"message": {"content": [{"text": "model reply"}]}},
            "stopReason": "end_turn",
        }
    return client


def _make(response: dict | None = None, error: ClientError | None = None, **env) -> BedrockReasoning:
    return BedrockReasoning(_make_config(**env), client=_client(response, error))


def test_invoke_returns_text_and_sends_parameters():
    """converse receives modelId, system, messages and inferenceConfig with max_tokens."""
    query = _make()

    text = query.invoke("system", "user message", 512)

    assert text == "model reply"
    kwargs = query._client.converse.call_args.kwargs
    assert kwargs["modelId"] == "us.anthropic.claude-haiku-4-5-20251001-v1:0"
    assert kwargs["system"] == [{"text": "system"}]
    assert kwargs["messages"] == [{"role": "user", "content": [{"text": "user message"}]}]
    assert kwargs["inferenceConfig"] == {"maxTokens": 512}


def test_invoke_honours_configured_maximum():
    """max_tokens above the limit raises TokenLimitExceededError."""
    query = _make()

    with pytest.raises(TokenLimitExceededError, match="exceeds the limit"):
        query.invoke("system", "user message", 5000)


def test_invoke_max_tokens_zero_raises():
    """max_tokens igual a cero lanza TokenLimitExceededError."""
    query = _make()

    with pytest.raises(TokenLimitExceededError):
        query.invoke("system", "user message", 0)


def test_guardrail_config_included_when_set():
    """With GUARDRAIL_ID set, guardrailConfig is sent."""
    query = _make(GUARDRAIL_ID="gr-abc123")

    query.invoke("system", "user message", 512)

    kwargs = query._client.converse.call_args.kwargs
    assert kwargs["guardrailConfig"] == {
        "guardrailIdentifier": "gr-abc123",
        "guardrailVersion": "DRAFT",
        "trace": "disabled",
    }


def test_guardrail_config_absent_by_default():
    """Without GUARDRAIL_ID there is no guardrailConfig."""
    query = _make()

    query.invoke("system", "user message", 512)

    assert "guardrailConfig" not in query._client.converse.call_args.kwargs


def test_hitting_the_limit_returns_partial_content():
    """stopReason max_tokens returns the gathered text without raising."""
    query = _make(response={
        "output": {"message": {"content": [{"text": "truncated answer"}]}},
        "stopReason": "max_tokens",
    })

    text = query.invoke("system", "user message", 512)

    assert text == "truncated answer"


def test_no_content_returns_empty_string():
    """A reply with no content blocks returns an empty string."""
    query = _make(response={"output": {"message": {}}, "stopReason": "end_turn"})

    assert query.invoke("system", "user message", 512) == ""


def test_bedrock_error_raises_infrastructure():
    """A Bedrock ClientError becomes an InfrastructureError."""
    error = ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": "not authorized"}},
        "Converse",
    )
    query = _make(error=error)

    with pytest.raises(InfrastructureError, match="AccessDeniedException"):
        query.invoke("system", "user message", 512)


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main([__file__, "-v"]))
