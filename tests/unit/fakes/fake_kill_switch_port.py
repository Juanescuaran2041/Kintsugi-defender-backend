class FakeKillSwitchPort:
    """`activate_after=n` simula que alguien pulsa el kill switch tras n consultas."""

    def __init__(self, active: bool = False, activate_after: int | None = None):
        self.active, self.activate_after, self.checks = active, activate_after, 0

    def is_active(self):
        if self.activate_after is not None and self.checks >= self.activate_after:
            self.active = True
        self.checks += 1
        return self.active

    def activate(self):
        self.active = True

    def deactivate(self):
        self.active, self.activate_after = False, None
