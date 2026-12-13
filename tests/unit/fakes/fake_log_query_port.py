from src.domain.ports.log_query_port import ResultadoConsulta


class FakeLogQueryPort:
    def __init__(self, eventos: list[dict] | None = None, timeout_expirado: bool = False):
        self.resultado = ResultadoConsulta(eventos or [], timeout_expirado)
        self.calls = []

    def query_cloudtrail(self, run_id, start_time, end_time, timeout_seconds):
        self.calls.append(("live", run_id, timeout_seconds))
        return self.resultado

    def query_replay_dataset(self, s3_path):
        self.calls.append(("replay", s3_path))
        return self.resultado
