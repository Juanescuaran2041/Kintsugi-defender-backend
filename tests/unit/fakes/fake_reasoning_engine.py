class FakeReasoningEngine:
    """Responde según el primer fragmento de `by_prompt` que aparezca en el prompt."""

    def __init__(self, by_prompt: dict[str, str] | None = None, default: str = "", error: Exception | None = None):
        self.by_prompt = by_prompt or {}
        self.default = default
        self.error = error
        self.calls = []

    def invoke(self, system_prompt, user_message, max_tokens):
        self.calls.append((system_prompt, user_message, max_tokens))
        if self.error:
            raise self.error
        prompt = system_prompt + user_message
        return next((v for k, v in self.by_prompt.items() if k in prompt), self.default)
