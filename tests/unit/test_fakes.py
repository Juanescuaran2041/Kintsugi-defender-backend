import inspect
from datetime import datetime, timezone

import pytest

from src.domain.entities.decision import DecisionAtacante, DecisionAtacanteOrigen
from src.domain.entities.evidencia import AccionCustodia
from src.domain.entities.recomendacion import CUBRE, AccionRemediacion
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.ports.attack_tools_port import AttackToolsPort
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
    repo.append_custody_entry("r1", "op", AccionCustodia.APPROVED, {"rec_id": "x"})
    repo.append_custody_entry("r1", "op", AccionCustodia.APPLIED, {"rec_id": "x"})
    assert [e.action for e in repo.list_custody("r1")] == [AccionCustodia.APPROVED, AccionCustodia.APPLIED]


def test_every_remediation_action_covers_something():
    assert set(CUBRE) == set(AccionRemediacion)


def test_save_and_list_decisiones():
    repo = fakes.FakeRunRepository()
    repo.save_run(Run("r1", RunMode.REPLAY, RunStatus.PENDING, datetime.now(timezone.utc)))

    d1 = DecisionAtacante(
        paso=1,
        fase="initial",
        observacion="clave filtrada detectada",
        razonamiento="la access key del usuario señuelo está activa",
        tecnica_propuesta="T1078.004",
        aceptada=True,
        origen=DecisionAtacanteOrigen.LLM,
        resultado="success",
    )
    d2 = DecisionAtacante(
        paso=2,
        fase="initial",
        observacion="listando usuarios",
        razonamiento="enumerar cuentas IAM",
        tecnica_propuesta="T1087.004",
        aceptada=False,
        motivo_rechazo="técnica ya ejecutada en esta fase",
        origen=DecisionAtacanteOrigen.FALLBACK,
        resultado="blocked",
    )
    repo.save_decision("r1", d1)
    repo.save_decision("r1", d2)

    inicial = repo.list_decisiones("r1", "initial")
    reattack = repo.list_decisiones("r1", "reattack")

    assert len(inicial) == 2
    assert len(reattack) == 0
    assert inicial[0].paso == 1
    assert inicial[0].tecnica_propuesta == "T1078.004"
    assert inicial[1].paso == 2
    assert inicial[1].aceptada is False
    assert inicial[1].motivo_rechazo == "técnica ya ejecutada en esta fase"


def test_decisiones_are_copies():
    repo = fakes.FakeRunRepository()
    repo.save_run(Run("r1", RunMode.REPLAY, RunStatus.PENDING, datetime.now(timezone.utc)))

    d = DecisionAtacante(
        paso=1,
        fase="initial",
        observacion="obs",
        razonamiento="raz",
        tecnica_propuesta="T1078.004",
        aceptada=True,
    )
    repo.save_decision("r1", d)
    d.tecnica_propuesta = "T1530"
    assert repo.list_decisiones("r1", "initial")[0].tecnica_propuesta == "T1078.004"


def test_config_reads_environment():
    config = Config.from_env({"ALLOWLIST_ARNS": '["arn:a"]', "SIMULATED_LAB": "1", "ATTACKER_MAX_STEPS": "3"})
    assert config.allowlist_arns == ("arn:a",) and config.simulated_lab and config.attacker_max_steps == 3
