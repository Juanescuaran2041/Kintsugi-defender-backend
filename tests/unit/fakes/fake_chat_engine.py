class FakeChatEngine:
    def __init__(self, response:str, error: Exception | None = None):
        self.response = response
        self.error = error
        self.calls = []
        
    def respond(self, context:str, question:str, history:tuple[tuple[str,str], ...] = ()) -> str:
        self.calls.append((context, question, history))
        if self.error:
            raise self.error
        
        if self.response is None:
            raise ValueError("Response cannot be None")
        
        return self.response