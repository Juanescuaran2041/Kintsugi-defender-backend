"""Bedrock adapter for ReasoningEngine (G2, task 2.6).

Calls ``bedrock-runtime`` with ``converse`` (the model configured in
``BEDROCK_MODEL_ID``; by default an Amazon Nova Lite inference profile), applies
Guardrails when ``GUARDRAIL_ID`` is set and honours the ``MAX_TOKENS_PER_INVOKE``
limit per invocation (D17, R2.5, R2.7).

When the token budget runs out, ``converse`` returns stopReason ``max_tokens``
along with the content gathered so far; by design the adapter returns that
truncated content without raising. It only raises when the request exceeds the
configured limit (``TokenLimitExceededError``) or the service fails
(``InfrastructureError``).

The client is injected in the constructor so tests can fake it.
"""

from __future__ import annotations

import logging
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from src.domain.ports.reasoning_engine import ReasoningEngine
from src.shared.config import Config
from src.shared.exceptions import InfrastructureError, TokenLimitExceededError

logger = logging.getLogger(__name__)


class BedrockReasoning(ReasoningEngine):
    """ReasoningEngine implemented on Amazon Bedrock (converse)."""

    def __init__(self, config: Config, client: Any | None = None) -> None:
        self._config = config
        self._client = client or boto3.client("bedrock-runtime", region_name=config.bedrock_region)

    def invoke(self, system_prompt: str, user_message: str, max_tokens: int) -> str:
        """Calls the model and returns the text of the reply.

        Raises ``TokenLimitExceededError`` when ``max_tokens`` goes over the
        configured limit, or ``InfrastructureError`` when the service fails.
        """
        if max_tokens <= 0:
            raise TokenLimitExceededError("max_tokens must be greater than zero")
        if max_tokens > self._config.max_tokens_per_invoke:
            raise TokenLimitExceededError(
                f"max_tokens {max_tokens} exceeds the limit {self._config.max_tokens_per_invoke}"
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
            response = self._client.converse(**kwargs)
        except BotoCoreError as exc:
            raise InfrastructureError("Bedrock connection failed") from exc
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            logger.error("Bedrock error (%s): %s", code, exc)
            raise InfrastructureError(f"Bedrock failed ({code}): {exc}") from exc

        text = self._extract_text(response)
        if response.get("stopReason") == "max_tokens":
            logger.warning("Bedrock hit the token limit; returning partial content")
        # Every caller expects JSON and the model sometimes wraps it in ``` or prose.
        start, end = text.find("{"), text.rfind("}")
        return text[start : end + 1] if 0 <= start < end else text

    @staticmethod
    def _extract_text(response: dict[str, Any]) -> str:
        """Extracts the text out of the Bedrock content blocks."""
        message = response.get("output", {}).get("message", {})
        bloques = message.get("content", []) if isinstance(message, dict) else []
        return "".join(bloque.get("text", "") for bloque in bloques if isinstance(bloque, dict))
