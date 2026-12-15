from typing import Protocol

from ..entities.recommendation import RemediationAction


class RemediationPort(Protocol):
    def apply(self, action: RemediationAction, run_id: str) -> None: ...
    def reset(self) -> None:
        """Undoes whatever previous runs applied (D16)."""
        ...
