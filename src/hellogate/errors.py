"""hellogate's errors. Each outcome of an unlock carries its own exit code (the CLI's,
and the unlock child's towards its supervisor) and its own `reason` (data.reason of
the JSON-RPC error a lazy MCP target answers with), so the three stay in one place."""


from __future__ import annotations


class HellogateError(Exception):
    """Base class; the CLI prints these without a traceback."""
    exit_code = 2
    reason = "error"
    default = "hellogate failed"

    def __init__(self, msg: str | None = None):
        super().__init__(msg or self.default)


class ConfigError(HellogateError):
    pass


class HelloError(HellogateError):
    pass


class HelloCancelled(HelloError):
    """The user cancelled the Windows Hello dialog."""
    exit_code = 3
    reason = "cancelled"
    default = "Windows Hello prompt was cancelled"


class HelloKeyMissing(HelloError):
    pass


class PromptTimeout(HelloError):
    """No gesture within the target's prompt_timeout; the unlock child was ended."""
    exit_code = 4
    reason = "timeout"
    default = "no Windows Hello gesture in time"


class SessionLocked(HelloError):
    """The Windows session is locked: nobody can answer a prompt, so none was shown."""
    exit_code = 5
    reason = "locked"
    default = "the Windows session is locked - no prompt was shown; unlock the PC and call again"


class CallerCancelled(HelloError):
    """The caller gave up while the gesture was pending; the unlock child was ended."""
    exit_code = 6
    reason = "caller"
    default = "the caller gave up while the Windows Hello prompt was pending"


class PromptBusy(HelloError):
    """Another hellogate's prompt held the prompt mutex for the whole wait."""
    exit_code = 7
    reason = "busy"
    default = "another Windows Hello prompt is pending - call again later"


# The unlock child's exit code -> the outcome the supervisor raises.
BY_EXIT_CODE = {cls.exit_code: cls for cls in
                (HelloCancelled, PromptTimeout, SessionLocked, CallerCancelled, PromptBusy)}


class SealedError(HellogateError):
    pass


class SecretSourceError(HellogateError):
    pass
