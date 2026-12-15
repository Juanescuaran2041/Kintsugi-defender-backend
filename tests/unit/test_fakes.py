import inspect
from datetime import datetime, timezone

import pytest

from src.domain.entities.decision import AttackerDecision, AttackerDecisionSource
from src.domain.entities.evidence import CustodyAction
from src.domain.entities.recommendation import COVERS, RemediationAction
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.ports.attack_tools_port import AttackToolsPort
from src.domain.ports.chat_engine import ChatEngine
from src.domain.ports.evidence_store import EvidenceStore
from src.domain.ports.kill_switch_port import KillSwitchPort
from src.domain.ports.log_query_port import LogQueryPort
from src.domain.ports.reasoning_engine import ReasoningEngine
from src.domain.ports.remediation_port import RemediationPort
from src.domain.ports.run_repository import RunRepository
from src.shared.config import Config

from . import fakes

PAIRS = [
    (RunRepository, fakes.FakeRunRepository),
    (ReasoningEngine, fakes.FakeReasoningEngine),
    (LogQueryPort, fakes.FakeLogQueryPort),
    (EvidenceStore, fakes.FakeEvidenceStore),
    (AttackToolsPort, fakes.FakeAttackToolsPort),
    (KillSwitchPort, fakes.FakeKillSwitchPort),
    (RemediationPort, fakes.FakeRemediationPort),
    (ChatEngine, fakes.FakeChatEngine),
]


@pytest.mark.parametrize("port,fake", PAIRS, ids=lambda c: c.__name__)
def test_fake_matches_port(port, fake):
    for name, method in inspect.getmembers(port, inspect.isfunction):
        if not name.startswith("_"):
            expected = list(inspect.signature(method).parameters)
            assert list(inspect.signature(getattr(fake, name)).parameters) == expected, name


def test_repository_stores_copies_and_custody_only_grows():
    repo = fakes.FakeRunRepository()
    run = Run("r1", RunMode.REPLAY, RunStatus.PENDING, datetime.now(timezone.utc))
    repo.save_run(run)
    run.status = RunStatus.FAILED
    assert repo.get_run("r1").status is RunStatus.PENDING
    repo.append_custody_entry("r1", "op", CustodyAction.APPROVED, {"rec_id": "x"})
    repo.append_custody_entry("r1", "op", CustodyAction.APPLIED, {"rec_id": "x"})
    assert [e.action for e in repo.list_custody("r1")] == [CustodyAction.APPROVED, CustodyAction.APPLIED]


def test_every_remediation_action_covers_something():
    assert set(COVERS) == set(RemediationAction)


def test_save_and_list_decisions():
    repo = fakes.FakeRunRepository()
    repo.save_run(Run("r1", RunMode.REPLAY, RunStatus.PENDING, datetime.now(timezone.utc)))

    d1 = AttackerDecision(
        step=1,
        phase="initial",
        observation="leaked key spotted",
        reasoning="the decoy user access key is active",
        proposed_technique="T1078.004",
        accepted=True,
        source=AttackerDecisionSource.LLM,
        result="success",
    )
    d2 = AttackerDecision(
        step=2,
        phase="initial",
        observation="listando usuarios",
        reasoning="enumerar cuentas IAM",
        proposed_technique="T1087.004",
        accepted=False,
        rejection_reason="technique already run in this phase",
        source=AttackerDecisionSource.FALLBACK,
        result="blocked",
    )
    repo.save_decision("r1", d1)
    repo.save_decision("r1", d2)

    initial = repo.list_decisions("r1", "initial")
    reattack = repo.list_decisions("r1", "reattack")

    assert len(initial) == 2
    assert len(reattack) == 0
    assert initial[0].step == 1
    assert initial[0].proposed_technique == "T1078.004"
    assert initial[1].step == 2
    assert initial[1].accepted is False
    assert initial[1].rejection_reason == "technique already run in this phase"


def test_decisions_are_copies():
    repo = fakes.FakeRunRepository()
    repo.save_run(Run("r1", RunMode.REPLAY, RunStatus.PENDING, datetime.now(timezone.utc)))

    d = AttackerDecision(
        step=1,
        phase="initial",
        observation="obs",
        reasoning="raz",
        proposed_technique="T1078.004",
        accepted=True,
    )
    repo.save_decision("r1", d)
    d.proposed_technique = "T1530"
    assert repo.list_decisions("r1", "initial")[0].proposed_technique == "T1078.004"


def test_config_reads_environment():
    config = Config.from_env({"ALLOWLIST_ARNS": '["arn:a"]', "SIMULATED_LAB": "1", "ATTACKER_MAX_STEPS": "3"})
    assert config.allowlist_arns == ("arn:a",) and config.simulated_lab and config.attacker_max_steps == 3
