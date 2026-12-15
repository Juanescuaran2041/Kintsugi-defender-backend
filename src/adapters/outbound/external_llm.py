"""Model fallback: when Bedrock fails, use an OpenAI-compatible API.

The provider (DeepSeek, Kimi, Groq...) is configured with ``scripts/set_llm.py``,
which stores ``{"base_url", "model", "api_key"}`` in Secrets Manager. With an
empty secret only Bedrock is used. Exposes ``converse`` in the Bedrock shape.
"""

from __future__ import annotations

import json
import logging
import re
import time
import urllib.error
import urllib.request
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from src.shared.exceptions import InfrastructureError

logger = logging.getLogger(__name__)

# The account number never leaves AWS.
_ACCOUNT_ID = re.compile(r"(?<!\d)\d{12}(?!\d)")


def call_provider(
    cfg: dict[str, str],
    path: str,
    body: dict[str, Any] | None = None,
    timeout: int = 60,
    retry_wait: int = 15,
) -> dict[str, Any]:
    """GET (no body) or POST against the provider API.

    ``timeout`` and ``retry_wait`` are the caller's budget: the task Lambda has
    15 minutes and can afford to wait out a 429, the API Lambda has 29 seconds
    and cannot.
    """
    request = urllib.request.Request(
        cfg["base_url"].rstrip("/") + path,
        data=json.dumps(body).encode() if body else None,
        headers={
            "Authorization": f"Bearer {cfg['api_key']}",
            "Content-Type": "application/json",
            "User-Agent": "kintsugi/1.0",
        },
    )
    for attempt in (1, 2):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            if exc.code != 429 or attempt == 2:
                raise InfrastructureError(f"The provider replied {exc.code}") from exc
            time.sleep(retry_wait)
        except OSError as exc:
            raise InfrastructureError(f"No connection to the provider: {exc}") from exc


class WithFallback:
    """A ``converse`` client: Bedrock first and, when it fails, the external provider."""

    def __init__(
        self, bedrock: Any, secrets: Any, secret_id: str, timeout: int = 60, retry_wait: int = 15
    ) -> None:
        self._bedrock = bedrock
        self._secrets = secrets
        self._secret_id = secret_id
        self._timeout = timeout
        self._retry_wait = retry_wait

    def converse(self, **kwargs: Any) -> dict[str, Any]:
        try:
            return self._bedrock.converse(**kwargs)
        except (ClientError, BotoCoreError) as exc:
            cfg = json.loads(self._secrets.get_secret_value(SecretId=self._secret_id)["SecretString"])
            if not cfg.get("api_key"):
                raise
            logger.warning("Bedrock failed; falling back to %s. %s", cfg["model"], exc)

        messages = [{"role": "system", "content": kwargs["system"][0]["text"]}]
        messages += [{"role": m["role"], "content": m["content"][0]["text"]} for m in kwargs["messages"]]
        for message in messages:
            message["content"] = _ACCOUNT_ID.sub("000000000000", message["content"])
        body = {
            "model": cfg["model"],
            "messages": messages,
            "max_tokens": kwargs["inferenceConfig"]["maxTokens"],
        }
        # Without this, gpt-oss reasoning eats the whole token budget.
        if "gpt-oss" in cfg["model"]:
            body["reasoning_effort"] = "low"
        output = call_provider(
            cfg, "/chat/completions", body, timeout=self._timeout, retry_wait=self._retry_wait
        )
        choice = output["choices"][0]
        return {
            "output": {"message": {"content": [{"text": choice["message"].get("content") or ""}]}},
            "stopReason": "max_tokens" if choice.get("finish_reason") == "length" else "end_turn",
        }
