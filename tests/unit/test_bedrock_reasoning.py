"""Tests para BedrockReasoning (G2, tarea 2.6) con cliente de bedrock-runtime simulado."""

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


def _cliente(respuesta: dict | None = None, error: ClientError | None = None):
    cliente = MagicMock()
    if error is not None:
        cliente.converse.side_effect = error
    else:
        cliente.converse.return_value = respuesta or {
            "output": {"message": {"content": [{"text": "respuesta del modelo"}]}},
            "stopReason": "end_turn",
        }
    return cliente


def _make(respuesta: dict | None = None, error: ClientError | None = None, **env) -> BedrockReasoning:
    return BedrockReasoning(_make_config(**env), client=_cliente(respuesta, error))


def test_invoke_devuelve_texto_y_envia_parametros():
    """converse recibe modelId, system, messages, inferenceConfig con max_tokens."""
    query = _make()

    texto = query.invoke("system", "usuario", 512)

    assert texto == "respuesta del modelo"
    kwargs = query._client.converse.call_args.kwargs
    assert kwargs["modelId"] == "us.anthropic.claude-haiku-4-5-20251001-v1:0"
    assert kwargs["system"] == [{"text": "system"}]
    assert kwargs["messages"] == [{"role": "user", "content": [{"text": "usuario"}]}]
    assert kwargs["inferenceConfig"] == {"maxTokens": 512}


def test_invoke_respetar_maximo_configurado():
    """max_tokens por encima del límite lanza TokenLimitExceededError."""
    query = _make()

    with pytest.raises(TokenLimitExceededError, match="excede el límite"):
        query.invoke("system", "usuario", 5000)


def test_invoke_max_tokens_cero_lanza():
    """max_tokens igual a cero lanza TokenLimitExceededError."""
    query = _make()

    with pytest.raises(TokenLimitExceededError):
        query.invoke("system", "usuario", 0)


def test_guardrail_config_se_incluye_para_limite_no_vacio():
    """Cuando hay GUARDRAIL_ID se envía guardrailConfig."""
    query = _make(GUARDRAIL_ID="gr-abc123")

    query.invoke("system", "usuario", 512)

    kwargs = query._client.converse.call_args.kwargs
    assert kwargs["guardrailConfig"] == {
        "guardrailIdentifier": "gr-abc123",
        "guardrailVersion": "DRAFT",
        "trace": "disabled",
    }


def test_guardrail_config_ausente_por_defecto():
    """Sin GUARDRAIL_ID no hay guardrailConfig."""
    query = _make()

    query.invoke("system", "usuario", 512)

    assert "guardrailConfig" not in query._client.converse.call_args.kwargs


def test_limite_alcanzo_devuelve_contenido_parcial():
    """stopReason max_tokens devuelve el texto acumulado sin lanzar."""
    query = _make(respuesta={
        "output": {"message": {"content": [{"text": "respuesta cortada"}]}},
        "stopReason": "max_tokens",
    })

    texto = query.invoke("system", "usuario", 512)

    assert texto == "respuesta cortada"


def test_sin_contenido_devuelve_cadena_vacia():
    """Respuesta sin bloques de contenido devuelve texto vacío."""
    query = _make(respuesta={"output": {"message": {}}, "stopReason": "end_turn"})

    assert query.invoke("system", "usuario", 512) == ""


def test_error_bedrock_lanza_infraestructura():
    """ClientError de Bedrock se traduce en InfrastructureError."""
    error = ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": "no autorizado"}},
        "Converse",
    )
    query = _make(error=error)

    with pytest.raises(InfrastructureError, match="AccessDeniedException"):
        query.invoke("system", "usuario", 512)


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main([__file__, "-v"]))
