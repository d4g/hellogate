"""hellogate - gate secrets behind Windows Hello.

Library use:

    import hellogate
    env = hellogate.resolve("my-target")   # one Windows Hello gesture
"""
__version__ = "0.1.1"

from .core import resolve  # noqa: E402

__all__ = ["resolve", "__version__"]
