"""The window that owns the Windows Hello dialog, and closing a dialog by its owner's process."""
import subprocess
import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows windows only")

OWNER = r'''
import time
from hellogate import owner
w = owner.OwnerWindow()
print(w.hwnd, flush=True)
time.sleep(60)
'''

# A stand-in for the Hello dialog: a window owned by our owner window, on this thread.
OWNED = r'''
import ctypes, ctypes.wintypes as wt, os
from hellogate import owner
w = owner.OwnerWindow()
u = owner._user32()
dlg = u.CreateWindowExW(0, "STATIC", "dialog", owner.WS_POPUP, 0, 0, 0, 0, w.hwnd,
                        None, None, None)
print(os.getpid(), dlg, flush=True)
msg = wt.MSG()
while u.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
    u.DispatchMessageW(ctypes.byref(msg))
'''


def is_window(hwnd: int) -> bool:
    from hellogate import owner
    return bool(owner._user32().IsWindow(hwnd))


def run(script: str) -> tuple[subprocess.Popen, list[int]]:
    p = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE, text=True)
    return p, [int(x) for x in p.stdout.readline().split()]


def end(*procs: subprocess.Popen) -> None:
    for p in procs:
        p.kill()
        p.wait()


def test_owner_window_lives_while_its_process_lives():
    from hellogate import owner
    p, (hwnd,) = run(OWNER)
    try:
        assert hwnd and is_window(hwnd)
    finally:
        end(p)
    # the venv launcher can end before the interpreter it started
    assert owner.gone([hwnd], timeout=2.5)


def test_owner_window_is_gone_after_close():
    from hellogate import owner
    with owner.OwnerWindow() as w:
        hwnd = w.hwnd
        assert is_window(hwnd)
    assert not is_window(hwnd)


def test_close_dialogs_closes_only_the_dialog_owned_by_that_process():
    from hellogate import owner
    mine, (my_pid, my_dlg) = run(OWNED)
    other, (_, other_dlg) = run(OWNED)
    try:
        assert owner.close_dialogs(my_pid, window_class="Static") == [my_dlg]
        assert owner.gone([my_dlg], timeout=2.5)
        assert is_window(other_dlg)
    finally:
        end(mine, other)


def test_owned_by_finds_the_windows_an_owner_window_owns():
    from hellogate import owner
    u = owner._user32()
    with owner.OwnerWindow() as w, owner.OwnerWindow() as other:
        dlg = u.CreateWindowExW(0, "STATIC", "dialog", owner.WS_POPUP, 0, 0, 0, 0, w.hwnd,
                                None, None, None)
        try:
            assert owner.owned_by(w.hwnd, window_class="Static") == [dlg]
            assert owner.owned_by(other.hwnd, window_class="Static") == []
            assert owner.owned_by(w.hwnd) == []  # not the Hello dialog's class
        finally:
            u.DestroyWindow(dlg)


def test_close_dialogs_of_a_process_without_dialogs_asks_nothing():
    from hellogate import owner
    p, (pid, _) = run(OWNED)
    try:
        assert owner.close_dialogs(pid) == []  # its window is "Static", not the Hello class
    finally:
        end(p)
