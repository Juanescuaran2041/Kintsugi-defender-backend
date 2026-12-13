from src.domain.ports.attack_tools_port import ResultadoTecnica
from src.domain.entities.tecnica_ataque import TecnicaStatus


class FakeAttackToolsPort:
    def __init__(self, results: dict | None = None, denied_arns: set[str] | None = None):
        self.results, self.denied_arns = results or {}, denied_arns or set()
        self.executed = []

    def target_arn(self, tecnica_id):
        return f"arn:aws:lab:::{tecnica_id.value}"

    def validate_target_arn(self, arn):
        return arn not in self.denied_arns

    def execute(self, tecnica_id):
        self.executed.append(tecnica_id)
        default = ResultadoTecnica(TecnicaStatus.SUCCESS, recursos=[self.target_arn(tecnica_id)])
        return self.results.get(tecnica_id, default)
