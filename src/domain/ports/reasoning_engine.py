from typing import Protocol


class ReasoningEngine(Protocol):
    def invoke(self, system_prompt: str, user_message: str, max_tokens: int) -> str:
        """Raises TokenLimitExceededError or InfrastructureError."""
        ...
