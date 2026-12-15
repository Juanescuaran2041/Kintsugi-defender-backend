from src.domain.ports.attack_tools_port import TechniqueResult
from src.domain.entities.attack_technique import TechniqueStatus


class FakeAttackToolsPort:
    def __init__(self, results: dict | None = None, denied_arns: set[str] | None = None):
        self.results, self.denied_arns = results or {}, denied_arns or set()
        self.executed = []

    def target_arn(self, technique_id):
        return f"arn:aws:lab:::{technique_id.value}"

    def validate_target_arn(self, arn):
        return arn not in self.denied_arns

    def execute(self, technique_id):
        self.executed.append(technique_id)
        default = TechniqueResult(TechniqueStatus.SUCCESS, resources=[self.target_arn(technique_id)])
        return self.results.get(technique_id, default)
