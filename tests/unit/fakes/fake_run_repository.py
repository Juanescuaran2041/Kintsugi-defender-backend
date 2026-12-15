from copy import deepcopy
from datetime import datetime, timezone

from src.domain.entities.decision import AttackerDecision
from src.domain.entities.evidence import CustodyEntry
from src.shared.exceptions import RunNotFoundError


class FakeRunRepository:
    """Stores copies, like DynamoDB would: mutating an object does not change what is persisted."""

    def __init__(self):
        self.runs, self.techniques, self.findings = {}, {}, {}
        self.recommendations, self.evidences, self.custody = {}, {}, []
        self.decisions = {}

    def save_run(self, run):
        self.runs[run.run_id] = deepcopy(run)

    def get_run(self, run_id):
        return deepcopy(self.runs.get(run_id))

    def _run(self, run_id):
        if run_id not in self.runs:
            raise RunNotFoundError(run_id)
        return self.runs[run_id]

    def update_run_status(self, run_id, status):
        self._run(run_id).status = status

    def update_scores(self, run_id, before, after):
        run = self._run(run_id)
        run.score_before, run.score_after = before, after

    def save_technique(self, run_id, technique):
        self.techniques[run_id, technique.phase, technique.technique_id] = deepcopy(technique)

    def list_techniques(self, run_id, phase):
        return [deepcopy(t) for (r, f, _), t in self.techniques.items() if r == run_id and f == phase]

    def save_finding(self, finding):
        self.findings[finding.run_id, finding.finding_id] = deepcopy(finding)

    def list_findings(self, run_id):
        return [deepcopy(h) for (r, _), h in self.findings.items() if r == run_id]

    def save_recommendation(self, rec):
        self.recommendations[rec.run_id, rec.rec_id] = deepcopy(rec)

    def get_recommendation(self, run_id, rec_id):
        return deepcopy(self.recommendations.get((run_id, rec_id)))

    def list_recommendations(self, run_id):
        return [deepcopy(x) for (r, _), x in self.recommendations.items() if r == run_id]

    def save_evidence(self, evidence):
        self.evidences[evidence.run_id] = deepcopy(evidence)

    def get_evidence(self, run_id):
        return deepcopy(self.evidences.get(run_id))

    def append_custody_entry(self, run_id, actor, action, detail):
        now = datetime.now(timezone.utc)
        self.custody.append(CustodyEntry(run_id, actor, action, now, deepcopy(detail)))

    def list_custody(self, run_id):
        return [e for e in self.custody if e.run_id == run_id]

    def save_decision(self, run_id, decision):
        self.decisions.setdefault(run_id, [])
        self.decisions[run_id].append(deepcopy(decision))

    def list_decisions(self, run_id, phase):
        return [deepcopy(d) for d in self.decisions.get(run_id, []) if d.phase == phase]
