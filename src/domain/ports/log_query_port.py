from dataclasses import dataclass
from typing import Any, Protocol


@dataclass
class QueryResult:
    events: list[dict[str, Any]]  # raw, untransformed CloudTrail events
    timeout_expired: bool = False


class LogQueryPort(Protocol):
    def query_cloudtrail(
        self, run_id: str, start_time: str, end_time: str, timeout_seconds: int
    ) -> QueryResult: ...
    def query_replay_dataset(self, s3_path: str) -> QueryResult: ...
