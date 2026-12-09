"""Who holds the Windows Hello prompt: a record next to the sealed tokens, and `hellogate status`.

The prompt mutex (hello.py) lets one hellogate prompt at a time across every
session of the user. When a prompt hangs, the others wait for it, and the user
needs to know which process to end. The process that takes the mutex writes

    {"target": <target name>, "pid": <its pid>, "created": <its creation time>, "since": <unix time>}

to %LOCALAPPDATA%\\hellogate\\prompt-holder.json and removes it on release. It
holds no secret, no prompt text and no argument. A record whose process is gone,
or whose pid now belongs to a younger process, is stale and ignored.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import json
import os
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

BROKER = "CredentialUIBroker.exe"  # the process that shows the Windows Hello dialog
TARGET = "hellogate"  # the target name this process records as holder; the CLI sets it
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
STILL_ACTIVE = 259  # GetExitCodeProcess of a process that has not exited


@dataclass(frozen=True)
class Holder:
    target: str
    pid: int
    since: float


def record_path() -> Path:
    return Path(os.environ.get("LOCALAPPDATA", Path.home())) / "hellogate" / "prompt-holder.json"


def _created(pid: int) -> int | None:
    """The process's creation time (Windows FILETIME), 0 where unknown, None if it does not exist."""
    if sys.platform != "win32":
        try:
            os.kill(pid, 0)
            return 0
        except OSError:
            return None
    k = ctypes.WinDLL("kernel32.dll", use_last_error=True)
    k.OpenProcess.restype = wt.HANDLE
    k.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    k.GetProcessTimes.argtypes = [wt.HANDLE] + [ctypes.POINTER(wt.FILETIME)] * 4
    k.GetExitCodeProcess.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD)]
    k.CloseHandle.argtypes = [wt.HANDLE]
    h = k.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None
    try:
        code = wt.DWORD()
        if k.GetExitCodeProcess(h, ctypes.byref(code)) and code.value != STILL_ACTIVE:
            return None
        times = [wt.FILETIME() for _ in range(4)]
        if not k.GetProcessTimes(h, *(ctypes.byref(t) for t in times)):
            return 0
        return (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime
    finally:
        k.CloseHandle(h)


def take(target: str) -> None:
    """Record this process as the holder of the prompt mutex. Best effort."""
    path = record_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps({"target": target, "pid": os.getpid(),
                                   "created": _created(os.getpid()) or 0, "since": time.time()}),
                       encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        pass


def _remove_if(names_it: Callable[[dict], bool]) -> None:
    path = record_path()
    try:
        if names_it(json.loads(path.read_text(encoding="utf-8"))):
            path.unlink()
    except (OSError, ValueError, AttributeError):
        pass


def release() -> None:
    """Remove the record if it names this process (its pid cannot be reused while it runs)."""
    _remove_if(lambda data: data.get("pid") == os.getpid())


def releaser(pid: int) -> Callable[[], None]:
    """For a process about to be ended, which cannot remove its own record: read its
    creation time now, while it runs, and return a function that removes the record later
    if the record still names exactly that process. Without a known creation time it
    removes nothing, because a reused pid would match another holder's record."""
    created = _created(pid)

    def release_it() -> None:
        if created:
            _remove_if(lambda data: data.get("pid") == pid and data.get("created") == created)

    return release_it


def current() -> Holder | None:
    """The live holder of the prompt mutex, or None."""
    try:
        data = json.loads(record_path().read_text(encoding="utf-8"))
        target, pid, created, since = data["target"], int(data["pid"]), data["created"], data["since"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    now = _created(pid)
    if now is None or (created and now and now != created):
        return None
    return Holder(str(target), pid, float(since))


def describe(h: Holder, now: float | None = None) -> str:
    held = max(0, int((now if now is not None else time.time()) - h.since))
    return f"{h.target} (PID {h.pid}, for {held} s)"


def broker_running() -> bool:
    """Is a Windows Hello dialog process running in any form? False where unknown."""
    if sys.platform != "win32":
        return False
    tasklist = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "tasklist.exe")
    try:
        out = subprocess.run([tasklist, "/FI", f"IMAGENAME eq {BROKER}", "/NH", "/FO", "CSV"],
                             capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return BROKER.lower() in out.lower()


def status(broker: bool | None = None, now: float | None = None) -> str:
    """What `hellogate status` prints. Causes no prompt."""
    if broker is None:
        broker = broker_running()
    h = current()
    lines = []
    if h is None:
        lines.append("no Windows Hello prompt is pending in a hellogate")
    else:
        lines.append(f"Windows Hello prompt held by {describe(h, now)}")
    lines.append(f"a Windows Hello broker process is running ({BROKER}); the dialog may be "
                 "behind other windows - try Alt+Tab" if broker else
                 f"no Windows Hello broker process ({BROKER}) is running: no dialog is shown")
    if h is not None:
        lines.append(f"to end it: taskkill /T /F /PID {h.pid}")
    return "\n".join(lines)
