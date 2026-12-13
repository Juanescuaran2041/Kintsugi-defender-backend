class FakeRemediationPort:
    def __init__(self):
        self.applied = []

    def apply(self, accion, run_id):
        self.applied.append(accion)

    def reset(self):
        self.applied.clear()
