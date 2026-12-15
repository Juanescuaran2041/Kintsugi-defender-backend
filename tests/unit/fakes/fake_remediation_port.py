class FakeRemediationPort:
    def __init__(self):
        self.applied = []

    def apply(self, action, run_id):
        self.applied.append(action)

    def reset(self):
        self.applied.clear()
