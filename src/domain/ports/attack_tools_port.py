from dataclasses import dataclass, field
from typing import Protocol

from ..entities.attack_technique import TechniqueID, TechniqueStatus


@dataclass
class TechniqueResult:
    status: TechniqueStatus
    raw_response: str | None = None
    error_detail: str | None = None
    resources: list[str] = field(default_factory=list)


class AttackToolsPort(Protocol):
    """The decoy user credentials live in the adapter (D6, D18)."""

    def target_arn(self, technique_id: TechniqueID) -> str: ...
    def validate_target_arn(self, arn: str) -> bool: ...
    def execute(self, technique_id: TechniqueID) -> TechniqueResult: ...
