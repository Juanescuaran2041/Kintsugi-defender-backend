from typing import Protocol

class ChatEngine(Protocol):
    def respond(self, context:str, question:str, history:tuple[tuple[str,str ], ...] = ()) -> str:
        """Generates a contextualized response for the operator"""
        ...