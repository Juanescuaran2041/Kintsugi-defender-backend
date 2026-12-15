import json
from datetime import datetime

import pytest

from tests.unit import fakes
from src.application.consult_assistant import ConsultAssistant
from src.shared.exceptions import RunNotFoundError
from src.domain.entities.decision import Verdict, VerdictResult
from src.domain.entities.finding import Finding
from src.domain.entities.recommendation import (
    RemediationAction, RiskLevel, Recommendation, RecommendationType,
)
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.entities.attack_technique import AttackTechnique, Phase, TechniqueID, TechniqueStatus
from src.shared.exceptions import InfrastructureError


def test_run_inexistence():
    repo = fakes.FakeRunRepository()
    chat = fakes.FakeChatEngine(response="simulada")

    use_case = ConsultAssistant(repo, chat)

    #Act
    with pytest.raises(RunNotFoundError) as error:
        use_case.execute("run-001", "What is the status of the system?")

    # The API handler builds the 404 message from the first argument.
    assert error.value.args == ("run-001",)
    assert chat.calls == []  # Ensure chat engine was not called

#Creates a fixture that provides a repository with a pre-existing run for testing purposes
@pytest.fixture
def repo_with_run():
    repo = fakes.FakeRunRepository()
    #Create a run with a specific ID and save it in the repository
    run = Run(run_id="run-001", status=RunStatus.COMPLETED, mode=RunMode.REPLAY, created_at=datetime.now(), score_before=23, score_after=44)
    repo.save_run(run)

    return repo

def test_successful_response(repo_with_run):
    repo = repo_with_run
    chat = fakes.FakeChatEngine(response="simulated response")

    use_case = ConsultAssistant(repo, chat)

    #Act
    response = use_case.execute("run-001", "What is my score?")

    #Assert
    assert response == "simulated response"
    assert len(chat.calls) == 1

def test_history_forwarded(repo_with_run):
    repo = repo_with_run
    chat = fakes.FakeChatEngine(response="44 points")

    use_case = ConsultAssistant(repo, chat)

    history = (
        ("What was my initial score?", "23 points"),
    )

    question = "And my final score?"

    use_case.execute("run-001", question, history)

    assert len(chat.calls) == 1

    _, question_passed, history_passed = chat.calls[0]

    assert question_passed == question
    assert history_passed == history


def test_chat_engine_error(repo_with_run):
    chat = fakes.FakeChatEngine(response="", error=InfrastructureError("Bedrock unavailable"))
    use_case = ConsultAssistant(repo_with_run, chat)

    with pytest.raises(InfrastructureError):
        use_case.execute("run-001", "what is my score")

    assert len(chat.calls) == 1


def test_context_contains_run_data(repo_with_run):
    chat = fakes.FakeChatEngine(response="ok")
    ConsultAssistant(repo_with_run, chat).execute("run-001", "What changed?")

    context = json.loads(chat.calls[0][0])
    assert context["status"] == "completed"
    assert (context["score_before"], context["score_after"]) == (23, 44)
    assert context["verdict"] is None
    assert context["findings"]["total"] == 0
    assert context["recommendations"] == {"by_type": {}, "by_status": {}}


def test_context_only_summarizes_selected_run(repo_with_run):
    run = repo_with_run.get_run("run-001")
    run.task_token = "SECRET"
    run.score_before, run.score_after = 0, None
    run.verdict = Verdict(VerdictResult.ATTEMPT_BLOCKED, "medio", "SECRET")
    repo_with_run.save_run(run)
    for run_id in (run.run_id, "run-002"):
        repo_with_run.save_finding(Finding(
            finding_id="h1", run_id=run_id, event_id="e1", timestamp=run.created_at,
            event_name="event", source_ip="SECRET", user_agent="SECRET",
            mitre_technique="T1530", description="SECRET", confirmed=True,
        ))
        repo_with_run.save_recommendation(Recommendation(
            rec_id="rec1", run_id=run_id, type=RecommendationType.ALARM,
            description="SECRET", justification="SECRET", evidence_event_ids=[],
            concrete_change="SECRET", risk_level=RiskLevel.MEDIUM,
            action=RemediationAction.ALARM_ESCALATION,
        ))

    chat = fakes.FakeChatEngine(response="ok")
    ConsultAssistant(repo_with_run, chat).execute(run.run_id, "What happened?")

    raw = chat.calls[0][0]
    assert "SECRET" not in raw
    context = json.loads(raw)
    assert context["score_before"] == 0
    assert context["score_after"] is None
    assert context["verdict"] == {"result": "intento_bloqueado", "severity": "medio"}
    assert context["findings"] == {
        "total": 1, "confirmed": 1, "pending": 0, "by_technique": {"T1530": 1},
    }
    assert context["recommendations"] == {
        "by_type": {"alarma": 1}, "by_status": {"pendiente": 1},
    }


def test_context_carries_the_per_phase_outcomes_and_the_breakdown(repo_with_run):
    """Without these the model invents the catalog and how the score moved."""
    run = repo_with_run.get_run("run-001")
    run.score_breakdown = {"cobertura_before": 40.0, "reduccion_after": 100.0}
    repo_with_run.save_run(run)
    repo_with_run.save_technique("run-001", AttackTechnique(
        technique_id=TechniqueID.T1530, name="SECRET", description="SECRET",
        status=TechniqueStatus.SUCCESS, phase=Phase.INITIAL, explanation="SECRET",
    ))
    repo_with_run.save_technique("run-001", AttackTechnique(
        technique_id=TechniqueID.T1530, name="SECRET", description="SECRET",
        status=TechniqueStatus.BLOCKED, phase=Phase.REATTACK, explanation="SECRET",
    ))

    chat = fakes.FakeChatEngine(response="ok")
    ConsultAssistant(repo_with_run, chat).execute("run-001", "Why did the score move?")

    raw = chat.calls[0][0]
    assert "SECRET" not in raw  # the model's own prose still never travels
    context = json.loads(raw)
    assert context["score_breakdown"] == {"cobertura_before": 40.0, "reduccion_after": 100.0}
    assert context["techniques"] == {
        "initial": {"T1530": {"name": "Read data from S3", "outcome": "success"}},
        "reattack": {"T1530": {"name": "Read data from S3", "outcome": "blocked"}},
    }
