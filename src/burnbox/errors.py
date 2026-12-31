class BurnboxError(Exception):
    def __init__(self, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint


class ConfigError(BurnboxError):
    pass


class DriverError(BurnboxError):
    pass


class SensorError(BurnboxError):
    pass


class RuleError(BurnboxError):
    pass


class VerifierError(BurnboxError):
    pass


class StateError(BurnboxError):
    pass
