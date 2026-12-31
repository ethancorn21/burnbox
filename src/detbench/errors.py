class DetbenchError(Exception):
    def __init__(self, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint


class ConfigError(DetbenchError):
    pass


class DriverError(DetbenchError):
    pass


class SensorError(DetbenchError):
    pass


class RuleError(DetbenchError):
    pass


class VerifierError(DetbenchError):
    pass


class StateError(DetbenchError):
    pass
