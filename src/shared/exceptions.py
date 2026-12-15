"""Domain exceptions."""


class KintsugiError(Exception): ...


class KillSwitchActiveError(KintsugiError): ...


class AllowlistViolationError(KintsugiError): ...


class EvidenceTamperedError(KintsugiError): ...


class TokenLimitExceededError(KintsugiError): ...


class StepLimitExceededError(KintsugiError): ...


class RunNotFoundError(KintsugiError): ...


class RecommendationAlreadyDecidedError(KintsugiError): ...


class RecommendationNotFoundError(KintsugiError): ...


class UnapprovedRecommendationError(KintsugiError): ...


class InfrastructureError(KintsugiError):
    """An external service failed; already translated by the adapter."""


class ValidationError(KintsugiError):
    def __init__(self, message: str, field: str | None = None):
        super().__init__(message)
        self.field = field
