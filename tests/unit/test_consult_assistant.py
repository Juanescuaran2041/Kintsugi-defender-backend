from datetime import datetime

import pytest

from tests.unit import fakes
from src.application.consult_assistant import ConsultAssistant
from src.shared.exceptions import RunNotFoundError
from src.domain.entities.run import Run, RunMode, RunStatus
from src.shared.exceptions import InfrastructureError


def test_run_inexistence():
    repo = fakes.FakeRunRepository()
    chat = fakes.FakeChatEngine(response="simulada")
    
    use_case = ConsultAssistant(repo, chat)
    
    #Act
    with pytest.raises(RunNotFoundError):
        use_case.execute("run-001", "What is the status of the system?")
    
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
        ("¿What was my initial score?", "23 points")
    )
    
    question = "¿And my final score?"
    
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