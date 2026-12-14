"""Conecta un modelo externo de respaldo: ``python scripts/set_llm.py deepseek``.

Pide la API key sin mostrarla, comprueba que responde y la guarda en Secrets Manager.
No hace falta redesplegar. ``python scripts/set_llm.py off`` vuelve a solo Bedrock.
"""

import getpass
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import boto3

from src.adapters.outbound.external_llm import llamar

# proveedor: (URL base, modelos preferidos en orden)
PROVEEDORES = {
    "deepseek": ("https://api.deepseek.com/v1", ["deepseek-chat", "flash", "deepseek"]),
    "kimi": ("https://api.moonshot.ai/v1", ["kimi-k2", "kimi"]),
    "groq": ("https://api.groq.com/openai/v1", ["kimi", "gpt-oss-120b", "llama-3.3-70b"]),
    "openrouter": ("https://openrouter.ai/api/v1", ["deepseek-chat-v3.1:free", "deepseek", "kimi"]),
    "huggingface": ("https://router.huggingface.co/v1", ["deepseek-v3", "kimi-k2", "llama-3.3-70b"]),
}


def main() -> None:
    nombre = sys.argv[1] if len(sys.argv) > 1 else ""
    if nombre not in [*PROVEEDORES, "off"]:
        raise SystemExit(f"Uso: python scripts/set_llm.py {'|'.join(PROVEEDORES)}|off [modelo]")
    secretos = boto3.client("secretsmanager", region_name="us-east-1")
    cfg: dict[str, str] = {}
    if nombre != "off":
        url, preferidos = PROVEEDORES[nombre]
        cfg = {"base_url": url, "api_key": getpass.getpass("API key (no se muestra): ").strip()}
        if len(sys.argv) > 2:
            cfg["model"] = sys.argv[2]
        else:
            modelos = sorted((m["id"] for m in llamar(cfg, "/models")["data"]), reverse=True)
            elegido = next((m for p in preferidos for m in modelos if p in m.lower()), None)
            if not elegido:
                raise SystemExit("Ningún modelo conocido; pasa uno como segundo argumento:\n" + "\n".join(modelos))
            cfg["model"] = elegido
        llamar(cfg, "/chat/completions", {
            "model": cfg["model"], "max_tokens": 20, "messages": [{"role": "user", "content": "Di ok"}],
        })
        print("Responde:", cfg["model"])
    secretos.put_secret_value(SecretId="kintsugi/llm", SecretString=json.dumps(cfg))
    print("Guardado.")


if __name__ == "__main__":
    main()
