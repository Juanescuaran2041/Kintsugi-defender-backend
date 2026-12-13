from dataclasses import dataclass, field
from typing import Protocol

from ..entities.tecnica_ataque import TecnicaID, TecnicaStatus


@dataclass
class ResultadoTecnica:
    status: TecnicaStatus
    raw_response: str | None = None
    error_detail: str | None = None
    recursos: list[str] = field(default_factory=list)


class AttackToolsPort(Protocol):
    """Las credenciales del usuario señuelo viven en el adaptador (D6, D18)."""

    def target_arn(self, tecnica_id: TecnicaID) -> str: ...
    def validate_target_arn(self, arn: str) -> bool: ...
    def execute(self, tecnica_id: TecnicaID) -> ResultadoTecnica: ...
