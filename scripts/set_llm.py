"""Wire up an external fallback model: ``python scripts/set_llm.py deepseek``.

Asks for the API key without echoing it, checks that it answers and stores it in
Secrets Manager. No redeploy needed. ``python scripts/set_llm.py off`` goes back
to Bedrock only.
"""

import getpass
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import boto3

from src.adapters.outbound.external_llm import call_provider

# provider: (base URL, preferred models in order)
PROVIDERS = {
    "deepseek": ("https://api.deepseek.com/v1", ["deepseek-chat", "flash", "deepseek"]),
    "kimi": ("https://api.moonshot.ai/v1", ["kimi-k2", "kimi"]),
    "groq": ("https://api.groq.com/openai/v1", ["kimi", "gpt-oss-120b", "llama-3.3-70b"]),
    "openrouter": ("https://openrouter.ai/api/v1", ["deepseek-chat-v3.1:free", "deepseek", "kimi"]),
    "huggingface": ("https://router.huggingface.co/v1", ["deepseek-v3", "kimi-k2", "llama-3.3-70b"]),
}


def main() -> None:
    name = sys.argv[1] if len(sys.argv) > 1 else ""
    if name not in [*PROVIDERS, "off"]:
        raise SystemExit(f"Usage: python scripts/set_llm.py {'|'.join(PROVIDERS)}|off [model]")
    secrets = boto3.client("secretsmanager", region_name="us-east-1")
    cfg: dict[str, str] = {}
    if name != "off":
        url, preferred = PROVIDERS[name]
        cfg = {"base_url": url, "api_key": getpass.getpass("API key (not echoed): ").strip()}
        if len(sys.argv) > 2:
            cfg["model"] = sys.argv[2]
        else:
            models = sorted((m["id"] for m in call_provider(cfg, "/models")["data"]), reverse=True)
            chosen = next((m for p in preferred for m in models if p in m.lower()), None)
            if not chosen:
                raise SystemExit("No known model; pass one as the second argument:\n" + "\n".join(models))
            cfg["model"] = chosen
        call_provider(cfg, "/chat/completions", {
            "model": cfg["model"], "max_tokens": 20, "messages": [{"role": "user", "content": "Say ok"}],
        })
        print("Answers:", cfg["model"])
    secrets.put_secret_value(SecretId="kintsugi/llm", SecretString=json.dumps(cfg))
    print("Saved.")


if __name__ == "__main__":
    main()
