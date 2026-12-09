"""Run the unlock in a child process that can be ended, under a deadline.

`NCryptDecrypt` cannot be cancelled, and the prompt mutex (hello.py) belongs to
the thread that waits in it. When the Windows Hello dialog never appears, the
only way out is ending the process that asked: Windows then releases the
mutex as abandoned, which the next waiter takes as its own.

So the gesture never happens in the process that talks to the caller. That
process starts hellogate again as an unlock child, which does the gesture, the
1Password lookup and the start of the target exactly as a plain `exec` or
`headers` does. The child reports only its state, one line each, on a
dedicated inherited pipe:

    prompting <pid>   it holds the prompt mutex and is about to ask Windows Hello;
                      <pid> is its own, which names it in the holder record
    unlocked          the gesture succeeded; the target runs (or the headers are written)

No secret travels on that pipe. The supervisor gives the child `deadline`
seconds from "prompting" to "unlocked" and ends it otherwise.

The pid is needed because on Windows the process the supervisor starts can be a
launcher (venv redirector, uv trampoline) whose child is the real interpreter
(measured 2026-12-09: Popen pid 15132, interpreter 21976). Before ending the
child, the supervisor closes the Windows Hello dialog that this pid owns
(owner.py): ending the process alone leaves the dialog open. Afterwards it
removes the holder record the child can no longer remove itself.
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
CLOSE_WAIT = 2.0                 # seconds to wait for a dialog asked to close to be gone


def _encode(state: str) -> str:
    """The line for `state`: "prompting" carries the sender's own pid (see above)."""
    return f"{state} {os.getpid()}" if state == PROMPTING else state


def _decode(line: str) -> tuple[str, int | None]:
    """A state line as (state, pid); pid is None where the line carries none."""
    state, _, rest = line.partition(" ")
    return state, int(rest) if rest.isascii() and rest.isdigit() else None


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
        _out.write(_encode(state) + "\n")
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


def _end(proc: subprocess.Popen, unlocker: int) -> None:
    """Kill the child, then remove the holder record that the unlocking process can no
    longer remove itself."""
    release = holder.releaser(unlocker)  # reads its creation time while it still runs
    try:
        proc.kill()
    except OSError:
        pass
    proc.wait()
    release()


def _close_dialog(pid: int) -> bool:
    """Close the Windows Hello dialog owned by process `pid` (owner.py) and wait until it is
    gone, so that the child is not ended before the dialog took the request. True only if
    a dialog was found and is gone."""
    if sys.platform != "win32":
        return False
    from . import owner
    asked = owner.close_dialogs(pid)
    return bool(asked) and owner.gone(asked, CLOSE_WAIT)


def _timeout(deadline: float, broker: bool, closed: bool) -> PromptTimeout:
    if closed:
        seen = "was running; hellogate closed the Windows Hello dialog"
    elif broker:
        seen = "was running: a Windows Hello dialog may still be open - cancel it"
    else:
        seen = "was not running: the dialog was never shown"
    return PromptTimeout(f"no Windows Hello gesture within {deadline:g}s "
                         f"({holder.BROKER} {seen}); call again")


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
          dialog_close: Callable[[int], bool] = _close_dialog,
          **popen) -> subprocess.Popen:
    """Start the unlock child; return it once it reports "unlocked".

    deadline:     seconds from "prompting" to "unlocked"
    wait_limit:   seconds from the start to "prompting" (the child's own wait for
                  the prompt mutex, plus slack)
    abort:        set by the caller when it gives up
    on_spawn:     called with the child at once, e.g. to tie it to our lifetime
    broker_check: on a timeout, asked before the child is ended whether a Windows
                  Hello dialog process exists ("hidden" vs "never shown")
    dialog_close: on a timeout or an abort after "prompting", before the child is
                  ended, asked to close the dialog owned by the unlocking process; True
                  if a dialog was closed and is gone. Ending the child alone leaves the
                  dialog open (measured 2026-12-09).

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
    unlocker = proc.pid  # until "prompting" names the real interpreter
    try:
        if on_spawn is not None:
            on_spawn(proc)
        while True:
            if abort is not None and abort.is_set():
                if prompting:  # the caller gave up: its dialog must not outlive it
                    dialog_close(unlocker)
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
                raise _timeout(deadline, broker_check(), dialog_close(unlocker))
            if state is None:  # the child closed the pipe: it ended or is ending
                raise _outcome(proc.wait())
            word, pid = _decode(state)
            if word == PROMPTING:
                prompting = True
                unlocker = pid or unlocker
                until = time.monotonic() + deadline
            elif word == UNLOCKED:
                return proc
    except BaseException:
        _end(proc, unlocker)
        raise
