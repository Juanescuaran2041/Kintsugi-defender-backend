"""Ida y vuelta real por TypeSerializer: lo que se guarda se lee con los mismos tipos."""

from datetime import datetime, timezone

from src.adapters.outbound.dynamo_run_repository import DynamoRunRepository
from src.domain.entities.decision import Veredicto, VeredictoResultado
from src.domain.entities.run import Run, RunMode, RunStatus
from src.shared.config import Config


class _Tabla:
    def __init__(self):
        self.items = {}

    def put_item(self, TableName, Item, **_):
        self.items[(Item["PK"]["S"], Item["SK"]["S"])] = Item

    def get_item(self, TableName, Key):
        item = self.items.get((Key["PK"]["S"], Key["SK"]["S"]))
        return {"Item": item} if item else {}


def test_run_con_floats_fechas_y_veredicto():
    ahora = datetime.now(timezone.utc)
    run = Run(
        run_id="r1", mode=RunMode.REPLAY, status=RunStatus.PENDING, created_at=ahora,
        updated_at=ahora, score_before=13, segundos_deteccion=12.5,
        score_breakdown={"cobertura_after": 80.0},
        veredicto=Veredicto(VeredictoResultado.INTENTO_BLOQUEADO, "medio", "x", ["T1530"], ["evt-1"]),
    )
    repo = DynamoRunRepository(Config.from_env({}), client=_Tabla())
    repo.save_run(run)

    assert repo.get_run("r1") == run
