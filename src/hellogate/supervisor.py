"""Run the unlock in a child process that can be ended, under a deadline.

`NCryptDecrypt` cannot be cancelled, and the prompt mutex (hello.py) belongs to
the thread that waits in it. When the Windows Hello dialog never appears, the
only way out is ending the process that asked: Windows then releases the
mutex as abandoned, which the next waiter takes as its own.

So the gesture never happens in the process that talks to the caller. That
process starts hellogate again as an unlock child, which does the gesture, the
1Password lookup and the start of the target exactly as a plain `exec` or
`headers` does. The child reports only its state, one word per line, on a
dedicated inherited pipe:

    prompting   it holds the prompt mutex and is about to ask Windows Hello
    unlocked    the gesture succeeded; the target runs (or the headers are written)

No secret travels on that pipe. The supervisor gives the child `deadline`
seconds from "prompting" to "unlocked" and ends it otherwise.
"""
from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading
import time
from collections.abc import Callable

from . import holder
from .errors import BY_EXIT_CODE, CallerCancelled, HellogateError, PromptBusy, PromptTimeout

ENV = "HELLOGATE_STATE"  # names the inherited pipe end the child reports on
PROMPTING, UNLOCKED = "prompting", "unlocked"
PROMPT_WAIT_S = 120              # how long the child waits for another prompt to finish (hello.py)
WAIT_LIMIT = PROMPT_WAIT_S + 30  # seconds from the start to "prompting": that wait plus slack
POLL = 0.1                       # seconds between checks of `abort`


# -- child side ------------------------------------------------------------------
_out = None


def claim() -> bool:
    """Take the state pipe named in the environment and drop the variable, so that
    nothing the child starts later sees it. True if there is a supervisor."""
    global _out
    raw = os.environ.pop(ENV, None)
    if _out is not None or not raw:
        return _out is not None
    handle = int(raw)
    if sys.platform == "win32":
        import msvcrt
        fd = msvcrt.open_osfhandle(handle, os.O_WRONLY)
        os.set_handle_inheritable(handle, False)
    else:
        fd = handle
        os.set_inheritable(fd, False)
    _out = os.fdopen(fd, "w", encoding="ascii", buffering=1)
    return True


def report(state: str) -> None:
    """Report a state to the supervising hellogate; a no-op without one.

    After UNLOCKED the pipe is closed: the supervisor has what it waited for.
    """
    global _out
    if _out is None and not claim():
        return
    try:
        _out.write(state + "\n")
        _out.flush()
        if state == UNLOCKED:
            _out.close()
            _out = None
    except OSError:
        pass  # the supervisor is gone; the job object ends us shortly


# -- supervisor side -------------------------------------------------------------
def _spawn(argv: list[str], popen: dict) -> tuple[subprocess.Popen, int]:
    """Start the child with the write end of a new pipe inherited; return it and the read end."""
    r, w = os.pipe()
    env = dict(popen.pop("env", None) or os.environ)
    try:
        if sys.platform == "win32":
            import msvcrt
            h = msvcrt.get_osfhandle(w)
            os.set_handle_inheritable(h, True)
            si = subprocess.STARTUPINFO()
            si.lpAttributeList = {"handle_list": [h]}  # Popen adds the std handles itself
            env[ENV] = str(h)
            proc = subprocess.Popen(argv, env=env, startupinfo=si, close_fds=True, **popen)
        else:
            env[ENV] = str(w)
            proc = subprocess.Popen(argv, env=env, pass_fds=(w,), **popen)
    except BaseException:
        os.close(r)
        raise
    finally:
        os.close(w)
    return proc, r


def _reader(fd: int, q: queue.Queue) -> None:
    with os.fdopen(fd, "r", encoding="ascii", errors="replace") as f:
        for line in f:
            q.put(line.strip())
    q.put(None)  # the child closed its end or died


def _end(proc: subprocess.Popen) -> None:
    try:
        proc.kill()
    except OSError:
        pass
    proc.wait()


def _busy() -> PromptBusy:
    """Another prompt held the mutex for the whole wait; name it, read from here, so the
    caller sees the holder and not only the child's stderr."""
    h = holder.current()
    who = (f", held by {holder.describe(h)}; `hellogate status` shows how to end it"
           if h else "")
    return PromptBusy(f"another Windows Hello prompt is pending{who} - call again later")


def _outcome(code: int) -> HellogateError:
    """The error for an unlock child that ended with `code` before unlocking."""
    kind = BY_EXIT_CODE.get(code)
    if kind is PromptBusy:
        return _busy()
    if kind is not None:
        return kind()
    return HellogateError(f"the unlock failed (exit {code}; see hellogate's messages on stderr)")


def start(argv: list[str], *, deadline: float, wait_limit: float = WAIT_LIMIT,
          abort: threading.Event | None = None,
          on_spawn: Callable[[subprocess.Popen], None] | None = None,
          broker_check: Callable[[], bool] = holder.broker_running,
          **popen) -> subprocess.Popen:
    """Start the unlock child; return it once it reports "unlocked".

    deadline:     seconds from "prompting" to "unlocked"
    wait_limit:   seconds from the start to "prompting" (the child's own wait for
                  the prompt mutex, plus slack)
    abort:        set by the caller when it gives up
    on_spawn:     called with the child at once, e.g. to tie it to our lifetime
    broker_check: on a timeout, asked before the child is ended whether a Windows
                  Hello dialog process exists ("hidden" vs "never shown")

    On every failure the child is ended first, then one of these is raised:
    PromptTimeout (no gesture within deadline), PromptBusy (no prompt within
    wait_limit, or the child gave up on the mutex), CallerCancelled (abort was
    set), HelloCancelled (the user cancelled the dialog), SessionLocked (the
    child refused before prompting), HellogateError (any other failure).
    """
    proc, r = _spawn(argv, popen)
    q: queue.Queue = queue.Queue()
    threading.Thread(target=_reader, args=(r, q), name="unlock-state", daemon=True).start()
    until = time.monotonic() + wait_limit
    prompting = False
    try:
        if on_spawn is not None:
            on_spawn(proc)
        while True:
            if abort is not None and abort.is_set():
                raise CallerCancelled()
            left = until - time.monotonic()
            try:
                # Time is up: one last short wait for a word already on its way, so a
                # child that unlocked (and started its target) right at the deadline is
                # handed back instead of being ended between start and job binding.
                state = q.get(timeout=POLL if left <= 0 else min(left, POLL))
            except queue.Empty:
                if left > 0:
                    continue
                if not prompting:
                    raise _busy()
                seen = ("was running: the dialog may be hidden behind other windows"
                        if broker_check() else "was not running: the dialog was never shown")
                raise PromptTimeout(f"no Windows Hello gesture within {deadline:g}s "
                                    f"({holder.BROKER} {seen}); call again")
            if state == PROMPTING:
                prompting = True
                until = time.monotonic() + deadline
            elif state == UNLOCKED:
                return proc
            elif state is None:  # the child closed the pipe: it ended or is ending
                raise _outcome(proc.wait())
    except BaseException:
        _end(proc)
        raise
