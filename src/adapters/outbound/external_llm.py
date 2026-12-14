"""Respaldo del modelo: si Bedrock falla, usa un API compatible con OpenAI.

El proveedor (DeepSeek, Kimi, Groq...) se configura con ``scripts/set_llm.py``, que
guarda ``{"base_url", "model", "api_key"}`` en Secrets Manager. Con el secreto vacío
solo se usa Bedrock. Expone ``converse`` con la forma de Bedrock.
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

# El número de cuenta no sale de AWS.
_CUENTA = re.compile(r"(?<!\d)\d{12}(?!\d)")


def llamar(cfg: dict[str, str], ruta: str, cuerpo: dict[str, Any] | None = None) -> dict[str, Any]:
    """GET (sin cuerpo) o POST al API del proveedor."""
    peticion = urllib.request.Request(
        cfg["base_url"].rstrip("/") + ruta,
        data=json.dumps(cuerpo).encode() if cuerpo else None,
        headers={
            "Authorization": f"Bearer {cfg['api_key']}",
            "Content-Type": "application/json",
            "User-Agent": "kintsugi/1.0",
        },
    )
    for intento in (1, 2):
        try:
            with urllib.request.urlopen(peticion, timeout=60) as respuesta:
                return json.load(respuesta)
        except urllib.error.HTTPError as exc:
            if exc.code != 429 or intento == 2:
                raise InfrastructureError(f"El proveedor respondió {exc.code}") from exc
            time.sleep(15)
        except OSError as exc:
            raise InfrastructureError(f"Sin conexión con el proveedor: {exc}") from exc


class ConRespaldo:
    """Cliente ``converse``: Bedrock primero y, si falla, el proveedor externo."""

    def __init__(self, bedrock: Any, secretos: Any, secreto_id: str) -> None:
        self._bedrock = bedrock
        self._secretos = secretos
        self._secreto_id = secreto_id

    def converse(self, **kwargs: Any) -> dict[str, Any]:
        try:
            return self._bedrock.converse(**kwargs)
        except (ClientError, BotoCoreError) as exc:
            cfg = json.loads(self._secretos.get_secret_value(SecretId=self._secreto_id)["SecretString"])
            if not cfg.get("api_key"):
                raise
            logger.warning("Bedrock falló; se usa %s. %s", cfg["model"], exc)

        mensajes = [{"role": "system", "content": kwargs["system"][0]["text"]}]
        mensajes += [{"role": m["role"], "content": m["content"][0]["text"]} for m in kwargs["messages"]]
        for mensaje in mensajes:
            mensaje["content"] = _CUENTA.sub("000000000000", mensaje["content"])
        cuerpo = {
            "model": cfg["model"],
            "messages": mensajes,
            "max_tokens": kwargs["inferenceConfig"]["maxTokens"],
        }
        # Sin esto el razonamiento de gpt-oss se come el límite de tokens.
        if "gpt-oss" in cfg["model"]:
            cuerpo["reasoning_effort"] = "low"
        salida = llamar(cfg, "/chat/completions", cuerpo)
        eleccion = salida["choices"][0]
        return {
            "output": {"message": {"content": [{"text": eleccion["message"].get("content") or ""}]}},
            "stopReason": "max_tokens" if eleccion.get("finish_reason") == "length" else "end_turn",
        }
