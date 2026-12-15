from src.domain.ports.log_query_port import QueryResult


class FakeLogQueryPort:
    def __init__(self, events: list[dict] | None = None, timeout_expired: bool = False):
        self.result = QueryResult(events or [], timeout_expired)
        self.calls = []

    def query_cloudtrail(self, run_id, start_time, end_time, timeout_seconds):
        self.calls.append(("live", run_id, timeout_seconds))
        return self.result

    def query_replay_dataset(self, s3_path):
        self.calls.append(("replay", s3_path))
        return self.result
