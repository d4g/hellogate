class HellogateError(Exception):
    """Base class; the CLI prints these without a traceback."""


class ConfigError(HellogateError):
    pass


class HelloError(HellogateError):
    pass


class HelloCancelled(HelloError):
    pass


class HelloKeyMissing(HelloError):
    pass


class SealedError(HellogateError):
    pass


class SecretSourceError(HellogateError):
    pass
