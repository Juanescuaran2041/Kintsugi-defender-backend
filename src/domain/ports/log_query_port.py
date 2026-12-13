from dataclasses import dataclass
from typing import Any, Protocol


@dataclass
class ResultadoConsulta:
    eventos: list[dict[str, Any]]  # eventos CloudTrail sin transformar
    timeout_expirado: bool = False


class LogQueryPort(Protocol):
    def query_cloudtrail(
        self, run_id: str, start_time: str, end_time: str, timeout_seconds: int
    ) -> ResultadoConsulta: ...
    def query_replay_dataset(self, s3_path: str) -> ResultadoConsulta: ...
