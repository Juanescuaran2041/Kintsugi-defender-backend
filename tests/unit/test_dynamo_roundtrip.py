"""A real round trip through TypeSerializer: what goes in comes back with the same types."""

from datetime import datetime, timezone

from src.adapters.outbound.dynamo_run_repository import DynamoRunRepository
from src.domain.entities.decision import Verdict, VerdictResult
from src.domain.entities.run import Run, RunMode, RunStatus
from src.shared.config import Config


class _Table:
    def __init__(self):
        self.items = {}

    def put_item(self, TableName, Item, **_):
        self.items[(Item["PK"]["S"], Item["SK"]["S"])] = Item

    def get_item(self, TableName, Key):
        item = self.items.get((Key["PK"]["S"], Key["SK"]["S"]))
        return {"Item": item} if item else {}


def test_run_with_floats_dates_and_verdict():
    now = datetime.now(timezone.utc)
    run = Run(
        run_id="r1", mode=RunMode.REPLAY, status=RunStatus.PENDING, created_at=now,
        updated_at=now, score_before=13, detection_seconds=12.5,
        score_breakdown={"cobertura_after": 80.0},
        verdict=Verdict(VerdictResult.ATTEMPT_BLOCKED, "medio", "x", ["T1530"], ["evt-1"]),
    )
    repo = DynamoRunRepository(Config.from_env({}), client=_Table())
    repo.save_run(run)

    assert repo.get_run("r1") == run
