from copy import deepcopy
from datetime import datetime, timezone

from src.domain.entities.decision import DecisionAtacante
from src.domain.entities.evidencia import EntradaCustodia
from src.shared.exceptions import RunNotFoundError


class FakeRunRepository:
    """Guarda copias, como haría DynamoDB: cambiar un objeto no cambia lo persistido."""

    def __init__(self):
        self.runs, self.tecnicas, self.hallazgos = {}, {}, {}
        self.recomendaciones, self.evidencias, self.custody = {}, {}, []
        self.decisiones = {}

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

    def save_tecnica(self, run_id, tecnica):
        self.tecnicas[run_id, tecnica.fase, tecnica.tecnica_id] = deepcopy(tecnica)

    def list_tecnicas(self, run_id, fase):
        return [deepcopy(t) for (r, f, _), t in self.tecnicas.items() if r == run_id and f == fase]

    def save_hallazgo(self, hallazgo):
        self.hallazgos[hallazgo.run_id, hallazgo.hallazgo_id] = deepcopy(hallazgo)

    def list_hallazgos(self, run_id):
        return [deepcopy(h) for (r, _), h in self.hallazgos.items() if r == run_id]

    def save_recomendacion(self, rec):
        self.recomendaciones[rec.run_id, rec.rec_id] = deepcopy(rec)

    def get_recomendacion(self, run_id, rec_id):
        return deepcopy(self.recomendaciones.get((run_id, rec_id)))

    def list_recomendaciones(self, run_id):
        return [deepcopy(x) for (r, _), x in self.recomendaciones.items() if r == run_id]

    def save_evidencia(self, evidencia):
        self.evidencias[evidencia.run_id] = deepcopy(evidencia)

    def get_evidencia(self, run_id):
        return deepcopy(self.evidencias.get(run_id))

    def append_custody_entry(self, run_id, actor, action, detail):
        now = datetime.now(timezone.utc)
        self.custody.append(EntradaCustodia(run_id, actor, action, now, deepcopy(detail)))

    def list_custody(self, run_id):
        return [e for e in self.custody if e.run_id == run_id]

    def save_decision(self, run_id, decision):
        self.decisiones.setdefault(run_id, [])
        self.decisiones[run_id].append(deepcopy(decision))

    def list_decisiones(self, run_id, fase):
        return [deepcopy(d) for d in self.decisiones.get(run_id, []) if d.fase == fase]
