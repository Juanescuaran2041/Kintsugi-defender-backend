"""Respaldo externo cuando Bedrock no responde."""

import json
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from src.adapters.outbound.external_llm import ConRespaldo

PEDIDO = {
    "system": [{"text": "sistema"}],
    "messages": [{"role": "user", "content": [{"text": "arn:aws:iam::123456789012:user/x"}]}],
    "inferenceConfig": {"maxTokens": 100},
}


def _cliente(secreto: dict) -> ConRespaldo:
    bedrock = MagicMock()
    bedrock.converse.side_effect = ClientError({"Error": {"Code": "ThrottlingException"}}, "Converse")
    secretos = MagicMock()
    secretos.get_secret_value.return_value = {"SecretString": json.dumps(secreto)}
    return ConRespaldo(bedrock, secretos, "kintsugi/llm")


def test_sin_clave_se_propaga_el_error_de_bedrock():
    with pytest.raises(ClientError):
        _cliente({}).converse(**PEDIDO)


def test_usa_el_proveedor_sin_enviar_el_numero_de_cuenta():
    salida = {"choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}]}
    with patch("src.adapters.outbound.external_llm.llamar", return_value=salida) as llamar:
        respuesta = _cliente({"api_key": "k", "model": "m", "base_url": "u"}).converse(**PEDIDO)
    assert respuesta["output"]["message"]["content"][0]["text"] == "{}"
    assert "123456789012" not in json.dumps(llamar.call_args.args[2])
