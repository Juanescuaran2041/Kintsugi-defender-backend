"""Adaptador Bedrock para ReasoningEngine (G2, tarea 2.6).

Invoca ``bedrock-runtime`` con ``converse`` (modelo configurado en
``BEDROCK_MODEL_ID``; por defecto un inference profile de Claude Haiku 4.5),
aplica Guardrails cuando se configura ``GUARDRAIL_ID`` y respeta el límite de
``MAX_TOKENS_PER_INVOKE`` por invocación (D17, R2.5, R2.7).

Cuando el límite de tokens se agota, ``converse`` devuelve stopReason
``max_tokens`` con el contenido acumulado; el adaptador devuelve ese contenido
truncado (sin lanzar), conforme al diseño. Solo lanza cuando la solicitud
excede el límite configurado (``TokenLimitExceededError``) o el servicio falla
(``InfrastructureError``).

El cliente se inyecta en el constructor para simularlo en tests.
"""

from __future__ import annotations

import logging
from typing import Any

import boto3
from botocore.exceptions import ClientError

from src.domain.ports.reasoning_engine import ReasoningEngine
from src.shared.config import Config
from src.shared.exceptions import InfrastructureError, TokenLimitExceededError

logger = logging.getLogger(__name__)


class BedrockReasoning(ReasoningEngine):
    """Implementación de ReasoningEngine sobre Amazon Bedrock (converse)."""

    def __init__(self, config: Config, client: Any | None = None) -> None:
        self._config = config
        self._client = client or boto3.client("bedrock-runtime", region_name=config.bedrock_region)

    def invoke(self, system_prompt: str, user_message: str, max_tokens: int) -> str:
        """Invoca el modelo y retorna el texto de la respuesta.

        Lanza ``TokenLimitExceededError`` si ``max_tokens`` supera el límite
        configurado, o ``InfrastructureError`` ante fallos del servicio.
        """
        if max_tokens <= 0:
            raise TokenLimitExceededError("max_tokens debe ser mayor que cero")
        if max_tokens > self._config.max_tokens_per_invoke:
            raise TokenLimitExceededError(
                f"max_tokens {max_tokens} excede el límite {self._config.max_tokens_per_invoke}"
            )

        kwargs: dict[str, Any] = {
            "modelId": self._config.bedrock_model_id,
            "system": [{"text": system_prompt}],
            "messages": [
                {"role": "user", "content": [{"text": user_message}]}
            ],
            "inferenceConfig": {"maxTokens": max_tokens},
        }
        if self._config.guardrail_id:
            kwargs["guardrailConfig"] = {
                "guardrailIdentifier": self._config.guardrail_id,
                "guardrailVersion": "DRAFT",
                "trace": "disabled",
            }

        try:
            respuesta = self._client.converse(**kwargs)
        except ClientError as exc:
            codigo = exc.response.get("Error", {}).get("Code", "")
            logger.error("Error de Bedrock (%s): %s", codigo, exc)
            raise InfrastructureError(f"Bedrock falló ({codigo}): {exc}") from exc

        texto = self._extraer_texto(respuesta)
        if respuesta.get("stopReason") == "max_tokens":
            logger.warning("Bedrock alcanzó el límite de tokens; se retorna contenido parcial")
        # Todos los llamadores esperan JSON y el modelo a veces lo envuelve en ``` o texto.
        inicio, fin = texto.find("{"), texto.rfind("}")
        return texto[inicio : fin + 1] if 0 <= inicio < fin else texto

    @staticmethod
    def _extraer_texto(respuesta: dict[str, Any]) -> str:
        """Extrae el texto del bloque de contenido de Bedrock."""
        mensaje = respuesta.get("output", {}).get("message", {})
        bloques = mensaje.get("content", []) if isinstance(mensaje, dict) else []
        return "".join(bloque.get("text", "") for bloque in bloques if isinstance(bloque, dict))
