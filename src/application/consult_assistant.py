import json
from collections import Counter

from src.domain.entities.finding import Finding
from src.domain.entities.recommendation import RiskLevel, Recommendation
from src.domain.entities.run import Run
from src.domain.entities.attack_technique import TechniqueID
from src.domain.ports.chat_engine import ChatEngine
from src.domain.ports.run_repository import RunRepository
from src.shared.exceptions import RunNotFoundError


class ConsultAssistant:
    def __init__(self, repo: RunRepository, chat: ChatEngine) -> None:
        self.repo = repo
        self.chat = chat

    def execute(self, run_id: str, question: str, history: tuple[tuple[str, str], ...] = ()) -> str:
        run = self.repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(f"Run with id {run_id} does not exist")

        context = self.build_context(run, self.repo.list_findings(run_id), self.repo.list_recommendations(run_id))
        
        return self.chat.respond(context, question, history)

    @staticmethod
    def build_context( run: Run, findings: list[Finding], recommendations: list[Recommendation]) -> str:
        verdict = run.verdict # extract the verdict from the run object
        valid_severities = {level.value for level in RiskLevel} # iterate over the NivelRiesgo enum to get valid severity levels
        valid_techniques = {t.value for t in TechniqueID} # iterate over the TecnicaID enum to get valid technique identifiers

        #create a context dictionary that aggregates information about the run, findings, and recommendations
        context = {
            "status": run.status.value,
            "score_before": run.score_before,
            "score_after": run.score_after,
            
            # Aggregate verdict data
            "verdict": {
                "result": verdict.result.value,
                "severity": verdict.severity if verdict.severity in valid_severities else None,
            } if verdict else None, #if verdict is None, we set it to None to avoid errors when accessing its attributes 
            
            # Aggregate findings and recommendations data for context 
            "findings": {
                "total": len(findings),
                "confirmed": sum(f.confirmed is True for f in findings),
                "pending": sum(f.confirmed is None for f in findings),
                "by_technique": Counter(
                    f.mitre_technique if f.mitre_technique in valid_techniques else "unknown"
                    for f in findings
                ),
            },
            
            #map recommendations by type and status using Counter to summarize the data
            "recommendations": {
                "by_type": Counter(r.type.value for r in recommendations),
                "by_status": Counter(r.status.value for r in recommendations),
            },
        }
        return json.dumps(context, ensure_ascii=False)
