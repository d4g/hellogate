"""The window that owns the Windows Hello dialog, and closing that dialog (Windows only).

Windows Hello shows its dialog in `CredentialUIBroker.exe` and makes the window
given as the key's "HWND Handle" its owner. Until 0.3.0 hellogate gave it the
foreground window, normally VS Code: the dialog then blocked VS Code, and it
stayed open after the unlock child was killed (measured 2026-12-09).

Now the unlock child makes a window of its own for that role (OwnerWindow). It
belongs to a thread of its own that pumps messages, because the main thread sits
in NCryptDecrypt and cannot answer the messages Windows sends to an owner. It
sits at the centre of the monitor of the foreground window, because Windows
places the dialog relative to its owner.

It is visible, 1x1 pixel, with WS_EX_APPWINDOW and the title "hellogate - Windows
Hello", so that it is listed in Alt+Tab: the dialog itself is not, because it has
an owner. Selecting that entry activates our window, not the dialog (measured
2026-12-09: the user had to click the dialog). So a timer checks every 200 ms
whether our window has the focus and, if so, hands it to the dialog it owns; at
that moment our process holds the foreground and may give it away. Measured: the
dialog then came to the front with the focus and took the finger without a click.

Our window is itself owned by the foreground window: dialog -> our window ->
foreground window. Measured 2026-12-09 with a test key: without that link the
dialog opened in front but never got the focus, and Windows Hello read the finger
without accepting it; with the link the dialog had the focus at once and the
finger was accepted. The dialog disables only its direct owner, our window, so
the foreground window (the editor) stays usable: the user could click and type in
VS Code while the dialog was open.

A dialog does not close when its owner dies. close_dialogs asks it to, the way
its own close button does; the owner tells which dialog belongs to which unlock.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import functools
import threading
import time
from collections.abc import Callable

DIALOG_CLASS = "Credential Dialog Xaml Host"  # the Windows Hello dialog of CredentialUIBroker.exe
TITLE = "hellogate - Windows Hello"  # our window's name in Alt+Tab
WS_POPUP, WS_VISIBLE, WS_EX_APPWINDOW = 0x80000000, 0x10000000, 0x00040000
WM_CLOSE, WM_QUIT, WM_TIMER, WM_SYSCOMMAND, SC_CLOSE = 0x0010, 0x0012, 0x0113, 0x0112, 0xF060
FOCUS_CHECK_MS = 200
GW_OWNER = 4
MONITOR_DEFAULTTOPRIMARY = 1


class _MONITORINFO(ctypes.Structure):
    _fields_ = [("cbSize", wt.DWORD), ("rcMonitor", wt.RECT), ("rcWork", wt.RECT),
                ("dwFlags", wt.DWORD)]


@functools.cache
def _user32():
    u = ctypes.WinDLL("user32.dll", use_last_error=True)
    u.CreateWindowExW.restype = wt.HWND
    u.CreateWindowExW.argtypes = [wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD, ctypes.c_int,
                                  ctypes.c_int, ctypes.c_int, ctypes.c_int, wt.HWND, wt.HMENU,
                                  wt.HINSTANCE, wt.LPVOID]
    u.GetMessageW.argtypes = [ctypes.POINTER(wt.MSG), wt.HWND, wt.UINT, wt.UINT]
    u.TranslateMessage.argtypes = [ctypes.POINTER(wt.MSG)]
    u.DispatchMessageW.argtypes = [ctypes.POINTER(wt.MSG)]
    u.PostMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
    u.PostThreadMessageW.argtypes = [wt.DWORD, wt.UINT, wt.WPARAM, wt.LPARAM]
    u.GetWindow.restype = wt.HWND
    u.GetWindow.argtypes = [wt.HWND, wt.UINT]
    u.GetClassNameW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
    u.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
    u.IsWindow.argtypes = [wt.HWND]
    u.MonitorFromWindow.restype = wt.HANDLE
    u.MonitorFromWindow.argtypes = [wt.HWND, wt.DWORD]
    u.GetMonitorInfoW.argtypes = [wt.HANDLE, ctypes.POINTER(_MONITORINFO)]
    u.GetForegroundWindow.restype = wt.HWND
    u.SetForegroundWindow.argtypes = [wt.HWND]
    u.SetTimer.argtypes = [wt.HWND, ctypes.c_size_t, wt.UINT, ctypes.c_void_p]
    return u


def _top_windows(keep: Callable[[int], bool]) -> list[int]:
    """The top-level windows for which `keep(hwnd)` is true."""
    u = _user32()
    hits: list[int] = []

    @ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
    def each(h, _):
        if keep(h):
            hits.append(h)
        return True

    u.EnumWindows(each, 0)
    return hits


def _class_of(h: int) -> str:
    cls = ctypes.create_unicode_buffer(256)
    return cls.value if _user32().GetClassNameW(h, cls, 256) else ""


def owned_by(hwnd: int, window_class: str = DIALOG_CLASS) -> list[int]:
    """The top-level windows of `window_class` whose owner is `hwnd`. The class matters:
    Windows also hangs an IME window of its own on a visible window."""
    u = _user32()
    return _top_windows(lambda h: u.GetWindow(h, GW_OWNER) == hwnd
                        and _class_of(h) == window_class)


def close_dialogs(pid: int, window_class: str = DIALOG_CLASS) -> list[int]:
    """Ask every top-level window of `window_class` whose owner belongs to process `pid` to
    close, as its own close button does; return the windows that took the request.

    Measured 2026-12-09: WM_SYSCOMMAND/SC_CLOSE closes the Windows Hello dialog
    from a normal process, the pending NCryptDecrypt returns "cancelled" and the broker
    exits. WM_CLOSE is refused (access denied). The owner check keeps this to the dialog of
    one unlock: dialogs that other programs or other hellogates asked for are left alone."""
    u = _user32()

    def ours(h: int) -> bool:
        if _class_of(h) != window_class:
            return False
        own = u.GetWindow(h, GW_OWNER)
        who = wt.DWORD()
        return bool(own and u.GetWindowThreadProcessId(own, ctypes.byref(who))
                    and who.value == pid)

    return [h for h in _top_windows(ours) if u.PostMessageW(h, WM_SYSCOMMAND, SC_CLOSE, 0)]


def gone(windows: list[int], timeout: float) -> bool:
    """Wait up to `timeout` seconds for every window in `windows` to be destroyed."""
    u = _user32()
    until = time.monotonic() + timeout
    while any(u.IsWindow(h) for h in windows):
        if time.monotonic() >= until:
            return False
        time.sleep(0.05)
    return True


def _centre_of_monitor(near: int) -> tuple[int, int]:
    """The centre of the work area of the monitor that shows window `near` (or the primary one)."""
    u = _user32()
    mon = u.MonitorFromWindow(near or None, MONITOR_DEFAULTTOPRIMARY)
    mi = _MONITORINFO(cbSize=ctypes.sizeof(_MONITORINFO))
    if not mon or not u.GetMonitorInfoW(mon, ctypes.byref(mi)):
        return 0, 0
    r = mi.rcWork
    return (r.left + r.right) // 2, (r.top + r.bottom) // 2


class OwnerWindow:
    """A 1x1 top-level window on its own message thread, listed in Alt+Tab, owned by window
    `near` and centred on its monitor; it hands the focus on to the dialog it owns. `hwnd` is
    its handle, 0 if it could not be made. Use it as a context manager, or call close()."""

    def __init__(self, near: int = 0) -> None:
        self._ready = threading.Event()
        self._tid = 0
        self.hwnd = 0
        self._thread = threading.Thread(target=self._run, args=(near,), name="hello-owner",
                                        daemon=True)
        self._thread.start()
        self._ready.wait(5)

    def __enter__(self) -> OwnerWindow:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _run(self, near: int) -> None:
        u = _user32()
        self._tid = ctypes.WinDLL("kernel32.dll").GetCurrentThreadId()
        x, y = _centre_of_monitor(near)
        # "STATIC" is a system class with the system's window procedure: nothing to register.
        # For a popup, the parent argument is its owner: `near`, so the dialog gets the focus.
        self.hwnd = u.CreateWindowExW(WS_EX_APPWINDOW, "STATIC", TITLE, WS_POPUP | WS_VISIBLE,
                                      x, y, 1, 1, near or None, None, None, None) or 0
        self._ready.set()
        if not self.hwnd:
            return
        u.SetTimer(self.hwnd, 1, FOCUS_CHECK_MS, None)
        msg = wt.MSG()
        while u.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            if msg.message == WM_TIMER and msg.hWnd == self.hwnd:
                self._hand_on_focus()
                continue
            u.TranslateMessage(ctypes.byref(msg))
            u.DispatchMessageW(ctypes.byref(msg))

    def _hand_on_focus(self) -> None:
        """If our window has the focus (picked in Alt+Tab), give it to the dialog we own."""
        u = _user32()
        if u.GetForegroundWindow() == self.hwnd:
            for dialog in owned_by(self.hwnd):
                u.SetForegroundWindow(dialog)

    def close(self) -> None:
        """Destroy the window (WM_CLOSE on its own thread) and end the thread."""
        u = _user32()
        if self.hwnd:
            u.PostMessageW(self.hwnd, WM_CLOSE, 0, 0)
        if self._tid:
            u.PostThreadMessageW(self._tid, WM_QUIT, 0, 0)
        self._thread.join(5)
