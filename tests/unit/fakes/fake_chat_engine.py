class FakeChatEngine:
    """Returns `response`, or raises `error` when one is given."""

    def __init__(self, response: str = "", error: Exception | None = None):
        self.response = response
        self.error = error
        self.calls: list[tuple[str, str, tuple[tuple[str, str], ...]]] = []

    def respond(self, context: str, question: str, history: tuple[tuple[str, str], ...] = ()) -> str:
        self.calls.append((context, question, history))
        if self.error:
            raise self.error
        return self.response
