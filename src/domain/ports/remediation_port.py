from typing import Protocol

from ..entities.recomendacion import AccionRemediacion


class RemediationPort(Protocol):
    def apply(self, accion: AccionRemediacion, run_id: str) -> None: ...
    def reset(self) -> None:
        """Quita lo aplicado por runs anteriores (D16)."""
        ...
