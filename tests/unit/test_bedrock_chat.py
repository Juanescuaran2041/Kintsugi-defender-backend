import json
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError

from src.adapters.outbound.bedrock_chat import SYSTEM_PROMPT, BedrockChat
from src.shared.config import Config
from src.shared.exceptions import InfrastructureError


def _reply(*texts, stop="end_turn"):
    return {
        "output": {"message": {"content": [{"text": text} for text in texts]}},
        "stopReason": stop,
    }


def test_chat_sends_history_and_run_once_and_preserves_plain_text():
    client = Mock(spec=["converse"])
    client.converse.return_value = _reply("  Puntaje {antes}: ", "23.  ")
    chat = BedrockChat(Config.from_env({"BEDROCK_MODEL_ID": "test-model"}), client)

    answer = chat.respond('{"score_before": 23}', "¿Y después?", (("¿Terminó?", "Sí."),))

    assert answer == "Puntaje {antes}: 23."
    client.converse.assert_called_once()
    request = client.converse.call_args.kwargs
    assert request["modelId"] == "test-model"
    assert request["system"] == [{"text": SYSTEM_PROMPT}]
    assert request["inferenceConfig"] == {"maxTokens": 512}
    assert "guardrailConfig" not in request
    previous, reply, current = request["messages"]
    assert previous == {"role": "user", "content": [{"text": "¿Terminó?"}]}
    assert reply == {"role": "assistant", "content": [{"text": "Sí."}]}
    assert current["role"] == "user"
    assert json.loads(current["content"][0]["text"]) == {
        "run": {"score_before": 23}, "question": "¿Y después?",
    }


def test_chat_honors_configured_guardrail_and_lower_token_limit():
    client = Mock(spec=["converse"])
    client.converse.return_value = _reply("a" * 2000)
    config = Config.from_env({"GUARDRAIL_ID": "gr-test", "MAX_TOKENS_PER_INVOKE": "128"})

    assert BedrockChat(config, client).respond("{}", "Estado") == "a" * 2000
    request = client.converse.call_args.kwargs
    assert len(request["messages"]) == 1
    assert request["inferenceConfig"] == {"maxTokens": 128}
    assert request["guardrailConfig"] == {
        "guardrailIdentifier": "gr-test", "guardrailVersion": "DRAFT", "trace": "disabled",
    }


@pytest.mark.parametrize("response", [
    pytest.param({}, id="missing-output"),
    pytest.param({"output": None}, id="invalid-output"),
    pytest.param(_reply(None), id="invalid-text"),
    pytest.param(_reply("   "), id="blank"),
    pytest.param(_reply("x" * 2001), id="too-long"),
    pytest.param(_reply("private fragment", stop="max_tokens"), id="truncated"),
    pytest.param(_reply("private fragment", stop="guardrail_intervened"), id="blocked"),
])
def test_chat_rejects_invalid_responses_without_exposing_content(response):
    client = Mock(spec=["converse"])
    client.converse.return_value = response
    with pytest.raises(InfrastructureError) as error:
        BedrockChat(Config.from_env({}), client).respond("{}", "Estado")
    assert "private fragment" not in str(error.value)


@pytest.mark.parametrize("failure", [
    ClientError({"Error": {"Code": "ThrottlingException", "Message": "busy"}}, "Converse"),
    EndpointConnectionError(endpoint_url="https://example.invalid"),
])
def test_chat_translates_provider_errors(failure):
    client = Mock(spec=["converse"])
    client.converse.side_effect = failure
    with pytest.raises(InfrastructureError) as error:
        BedrockChat(Config.from_env({}), client).respond("{}", "Estado")
    assert error.value.__cause__ is failure


@pytest.mark.parametrize("raw,expected", [
    pytest.param("El estado es **completed**.", "El estado es completed.", id="bold"),
    pytest.param("El *run* subio.", "El run subio.", id="italic"),
    pytest.param("__fuerte__ y normal", "fuerte y normal", id="underscores"),
    pytest.param("## Resumen\n### Detalle", "Resumen\nDetalle", id="headings"),
    pytest.param("Puntaje {antes}: 23.", "Puntaje {antes}: 23.", id="braces-kept"),
    pytest.param("2 * 3 * 4 = 24", "2 * 3 * 4 = 24", id="spaced-asterisks-kept"),
    pytest.param("arn:aws:bedrock:us-*::foundation-model/x",
                 "arn:aws:bedrock:us-*::foundation-model/x", id="arn-kept"),
])
def test_chat_strips_markdown_the_dashboard_cannot_render(raw, expected):
    client = Mock(spec=["converse"])
    client.converse.return_value = _reply(raw)
    assert BedrockChat(Config.from_env({}), client).respond("{}", "Estado") == expected
