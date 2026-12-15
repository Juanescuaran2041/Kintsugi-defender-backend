from typing import Protocol


class ChatEngine(Protocol):
    def respond(
        self, context: str, question: str, history: tuple[tuple[str, str], ...] = ()
    ) -> str:
        """Answers the operator's question about one run.

        ``context`` is the JSON summary of the run built by the use case, and
        ``history`` holds earlier (question, answer) pairs, oldest first.
        Raises InfrastructureError when the engine cannot produce an answer.
        """
        ...
