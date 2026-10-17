"""Is whoever started us still there? Checked before showing a Windows Hello prompt.

Some clients start MCP servers they immediately drop again. The Claude Code VS
Code extension, for one, launches an extra Claude process on window load to fill
a config cache; that process connects every configured MCP server, sends its
first message and closes stdin about 0.4 s later. Prompting for such a caller
would only teach the user to approve prompts nobody needs.

`exec` therefore relays stdin itself instead of letting the child inherit it:
a reader thread starts at once and buffers everything, so EOF during the grace
period is seen even when unread bytes are still queued (a closed pipe with data
in it does not report as broken to PeekNamedPipe). After the prompt the buffered
bytes go to the child first, then the live stream; EOF is passed on as closing
the child's stdin. stdout and stderr stay directly inherited.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import queue
import sys
import threading
import time

SYNCHRONIZE = 0x00100000
WAIT_TIMEOUT = 0x102


class StdinRelay:
    def __init__(self) -> None:
        self._chunks: queue.Queue[bytes | None] = queue.Queue()
        self.eof = threading.Event()
        threading.Thread(target=self._read, name="stdin-reader", daemon=True).start()

    def _read(self) -> None:
        fd = sys.stdin.fileno()
        try:
            while chunk := os.read(fd, 65536):
                self._chunks.put(chunk)
        except OSError:
            pass
        self.eof.set()
        self._chunks.put(None)

    def attach(self, child_stdin) -> None:
        threading.Thread(target=self._pump, args=(child_stdin,), name="stdin-pump",
                         daemon=True).start()

    def _pump(self, w) -> None:
        try:
            while (chunk := self._chunks.get()) is not None:
                w.write(chunk)
                w.flush()
        except OSError:
            pass  # child exited
        finally:
            try:
                w.close()
            except OSError:
                pass


def parent_gone() -> bool:
    if sys.platform != "win32":
        return False
    k = ctypes.WinDLL("kernel32.dll", use_last_error=True)
    k.OpenProcess.restype = wt.HANDLE
    k.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    k.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
    k.WaitForSingleObject.restype = wt.DWORD
    k.CloseHandle.argtypes = [wt.HANDLE]
    h = k.OpenProcess(SYNCHRONIZE, False, os.getppid())
    if not h:
        return True  # no such process any more
    try:
        return k.WaitForSingleObject(h, 0) != WAIT_TIMEOUT
    finally:
        k.CloseHandle(h)


def still_there(grace_seconds: float, relay: StdinRelay) -> tuple[bool, str]:
    """Wait up to `grace_seconds`; report whether the caller is still connected."""
    if grace_seconds <= 0:
        return True, ""
    if relay.eof.wait(grace_seconds):
        return False, "stdin closed by the caller"
    if parent_gone():
        return False, "parent process exited"
    return True, ""
