from src.domain.ports.chat_engine import ChatEngine
from src.domain.ports.run_repository import RunRepository
from src.shared.exceptions import RunNotFoundError

class ConsultAssistant:
    def __init__(self, repo:RunRepository, chat:ChatEngine) -> None:
        self.repo = repo
        self.chat = chat
        
    def execute(self, run_id:str, question:str, history:tuple[tuple[str,str], ...] = ()) -> str:
        run = self.repo.get_run(run_id)
        # Use custom exception
        if run is None:
            raise RunNotFoundError(f"Run with id {run_id} does not exist")
        
        context =""
        response = self.chat.respond(context, question, history)
        return response
    
