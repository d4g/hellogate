"""Windows Hello key operations through NCrypt and the Microsoft Passport KSP.

The key is RSA-2048 inside the Windows Hello container (TPM-backed where a TPM
exists). Encrypting uses only the public half and never prompts. Decrypting
requires a Windows Hello gesture *every time*: the key is created with
NgcCacheType = AUTH_MANDATORY and every decrypt sets PinCacheIsGestureRequired.
The "Use Context" property puts a caller-chosen text into the prompt.

The call sequence follows KeePassWinHello's WinHelloProvider.cs
(https://github.com/sirAndros/KeePassWinHello). Verified on Windows 11 from
plain, unpackaged CPython via ctypes: three operations, three prompts, each
showing its own text.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import struct
import subprocess
import sys

from . import holder, owner, supervisor
from .errors import HelloCancelled, HelloError, HelloKeyMissing, PromptBusy, SessionLocked

PROVIDER = "Microsoft Passport Key Storage Provider"

NCRYPT_SILENT_FLAG = 0x40
NCRYPT_OVERWRITE_KEY_FLAG = 0x80
NCRYPT_PAD_PKCS1_FLAG = 0x2
NCRYPT_ALLOW_DECRYPT_FLAG = 0x1
NCRYPT_ALLOW_SIGNING_FLAG = 0x2
NGC_CACHE_TYPE_AUTH_MANDATORY = 0x1

NTE_NO_KEY = 0x8009000D
NTE_BAD_KEYSET = 0x80090016
NTE_USER_CANCELLED = 0x80090036
HRESULT_ERROR_CANCELLED = 0x800704C7

# RSA-2048 with PKCS#1 v1.5 padding: 256 - 11 bytes of plaintext at most.
MAX_PLAINTEXT = 245

_H = ctypes.c_size_t  # NCRYPT_HANDLE is a ULONG_PTR


def _load():
    if sys.platform != "win32":
        raise HelloError("Windows Hello is only available on Windows")
    nc = ctypes.WinDLL("ncrypt.dll")
    P = ctypes.POINTER
    sig = {
        "NCryptOpenStorageProvider": [P(_H), wt.LPCWSTR, wt.DWORD],
        "NCryptOpenKey": [_H, P(_H), wt.LPCWSTR, wt.DWORD, wt.DWORD],
        "NCryptCreatePersistedKey": [_H, P(_H), wt.LPCWSTR, wt.LPCWSTR, wt.DWORD, wt.DWORD],
        "NCryptSetProperty": [_H, wt.LPCWSTR, ctypes.c_void_p, wt.DWORD, wt.DWORD],
        "NCryptFinalizeKey": [_H, wt.DWORD],
        "NCryptEncrypt": [_H, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p,
                          ctypes.c_void_p, wt.DWORD, P(wt.DWORD), wt.DWORD],
        "NCryptDecrypt": [_H, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p,
                          ctypes.c_void_p, wt.DWORD, P(wt.DWORD), wt.DWORD],
        "NCryptDeleteKey": [_H, wt.DWORD],
        "NCryptFreeObject": [_H],
    }
    for name, args in sig.items():
        fn = getattr(nc, name)
        fn.argtypes = args
        fn.restype = ctypes.c_long
    return nc


def _code(status: int) -> int:
    return status & 0xFFFFFFFF


def _check(status: int, what: str) -> None:
    code = _code(status)
    if code == 0:
        return
    if code in (NTE_USER_CANCELLED, HRESULT_ERROR_CANCELLED):
        raise HelloCancelled(f"{what}: Windows Hello prompt was cancelled")
    if code in (NTE_NO_KEY, NTE_BAD_KEYSET):
        raise HelloKeyMissing(f"{what}: Windows Hello key not found (0x{code:08X})")
    raise HelloError(f"{what} failed: 0x{code:08X}")


def _buf(data: bytes):
    return (ctypes.c_ubyte * len(data)).from_buffer_copy(data) if data else None


PROMPT_MUTEX = "Local\\hellogate-hello-prompt"
PROMPT_WAIT_MS = supervisor.PROMPT_WAIT_S * 1000
WAIT_OBJECT_0, WAIT_ABANDONED, WAIT_TIMEOUT = 0x0, 0x80, 0x102


class _PromptLock:
    """One Windows Hello prompt at a time across all hellogate processes.

    Several MCP servers start at once; without this, their prompts pop up
    together and the user cannot tell which gesture belongs to which text.
    A named mutex in the session namespace serialises them.
    """

    def __enter__(self):
        k32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        k32.CreateMutexW.restype = wt.HANDLE
        k32.CreateMutexW.argtypes = [ctypes.c_void_p, wt.BOOL, wt.LPCWSTR]
        k32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
        k32.WaitForSingleObject.restype = wt.DWORD
        k32.ReleaseMutex.argtypes = [wt.HANDLE]
        k32.CloseHandle.argtypes = [wt.HANDLE]
        self._k32 = k32
        self._h = k32.CreateMutexW(None, False, PROMPT_MUTEX)
        if not self._h:
            raise HelloError(f"CreateMutexW failed: {ctypes.get_last_error()}")
        r = k32.WaitForSingleObject(self._h, PROMPT_WAIT_MS)
        if r not in (WAIT_OBJECT_0, WAIT_ABANDONED):  # abandoned = previous holder died: ours now
            k32.CloseHandle(self._h)
            h = holder.current()
            who = f", held by {holder.describe(h)}; `hellogate status` shows how to end it" if h else ""
            raise PromptBusy(f"another Windows Hello prompt is pending{who} - call again later")
        holder.take(holder.TARGET)
        return self

    def __exit__(self, *exc):
        holder.release()
        self._k32.ReleaseMutex(self._h)
        self._k32.CloseHandle(self._h)


WTS_CURRENT_SERVER_HANDLE = 0
WTS_CURRENT_SESSION = 0xFFFFFFFF
WTSSessionInfoEx = 25
WTS_SESSIONSTATE_LOCK = 0


class _WTSINFOEX_LEVEL1(ctypes.Structure):
    _fields_ = [("SessionId", wt.ULONG), ("SessionState", ctypes.c_int),
                ("SessionFlags", wt.LONG),
                ("WinStationName", wt.WCHAR * 33), ("UserName", wt.WCHAR * 21),
                ("DomainName", wt.WCHAR * 18),
                ("LogonTime", ctypes.c_longlong), ("ConnectTime", ctypes.c_longlong),
                ("DisconnectTime", ctypes.c_longlong), ("LastInputTime", ctypes.c_longlong),
                ("CurrentTime", ctypes.c_longlong),
                ("IncomingBytes", wt.DWORD), ("OutgoingBytes", wt.DWORD),
                ("IncomingFrames", wt.DWORD), ("OutgoingFrames", wt.DWORD),
                ("IncomingCompressedBytes", wt.DWORD), ("OutgoingCompressedBytes", wt.DWORD)]


class _WTSINFOEX(ctypes.Structure):
    _fields_ = [("Level", wt.DWORD), ("Data", _WTSINFOEX_LEVEL1)]


def session_locked() -> bool:
    """True if this process's Windows session is locked; False if unlocked or unknown.

    WTSQuerySessionInformationW(WTSSessionInfoEx) gives WTSINFOEXW level 1 with
    SessionFlags WTS_SESSIONSTATE_LOCK (0), _UNLOCK (1) or _UNKNOWN (-1)
    (learn.microsoft.com, wtsapi32 "WTSINFOEX_LEVEL1_W"). Unknown counts as
    unlocked: the deadline still bounds the wait, and refusing on a guess would
    lock the user out.
    """
    if sys.platform != "win32":
        return False
    wts = ctypes.WinDLL("wtsapi32.dll")
    wts.WTSQuerySessionInformationW.argtypes = [wt.HANDLE, wt.DWORD, ctypes.c_int,
                                                ctypes.POINTER(ctypes.c_void_p),
                                                ctypes.POINTER(wt.DWORD)]
    wts.WTSQuerySessionInformationW.restype = wt.BOOL
    wts.WTSFreeMemory.argtypes = [ctypes.c_void_p]
    buf, size = ctypes.c_void_p(), wt.DWORD()
    if not wts.WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION,
                                           WTSSessionInfoEx, ctypes.byref(buf), ctypes.byref(size)):
        return False
    try:
        if size.value < ctypes.sizeof(_WTSINFOEX):
            return False
        info = ctypes.cast(buf, ctypes.POINTER(_WTSINFOEX)).contents
        return info.Level == 1 and info.Data.SessionFlags == WTS_SESSIONSTATE_LOCK
    finally:
        wts.WTSFreeMemory(buf)


def _user_sid() -> str:
    whoami = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "whoami.exe")
    out = subprocess.run([whoami, "/user", "/fo", "csv", "/nh"], capture_output=True,
                         text=True, check=True).stdout.strip()
    return out.split(",")[-1].strip('"')


class WindowsHello:
    """Backend implementing the KeyBackend protocol (see sealed.py)."""

    def __init__(self) -> None:
        self._nc = _load()
        self._sid = _user_sid()
        self._user32 = ctypes.WinDLL("user32.dll")

    # Passport KSP key names are "<user SID>//<domain>/<subdomain>/<name>".
    def _full_name(self, key_name: str) -> str:
        return f"{self._sid}//{key_name}"

    def _provider(self) -> int:
        hp = _H()
        _check(self._nc.NCryptOpenStorageProvider(ctypes.byref(hp), PROVIDER, 0),
               "NCryptOpenStorageProvider")
        return hp.value

    def _open(self, hp: int, key_name: str, silent: bool) -> int:
        hk = _H()
        _check(self._nc.NCryptOpenKey(hp, ctypes.byref(hk), self._full_name(key_name), 0,
                                      NCRYPT_SILENT_FLAG if silent else 0), "NCryptOpenKey")
        return hk.value

    def _set(self, h: int, name: str, data: bytes) -> None:
        _check(self._nc.NCryptSetProperty(h, name, _buf(data), len(data), 0), f"set {name}")

    def _dialog_owner(self) -> owner.OwnerWindow:
        """A window of this process to own the dialog, centred on the foreground window's
        monitor (owner.py). Owned by the foreground window itself (normally VS Code), the
        dialog blocked that window, and the supervisor could not tell which dialog was ours
        (measured 2026-12-09)."""
        return owner.OwnerWindow(near=self._user32.GetForegroundWindow() or 0)

    def _set_prompt(self, hk: int, prompt: str, owner_hwnd: int) -> None:
        """Set the dialog's text and owner. Without an owner window of our own, the
        foreground window owns it, as before; best effort either way."""
        hwnd = owner_hwnd or self._user32.GetForegroundWindow()
        if hwnd:
            self._nc.NCryptSetProperty(hk, "HWND Handle", _buf(struct.pack("<Q", hwnd)), 8, 0)
        self._set(hk, "Use Context", (prompt + "\0").encode("utf-16-le"))

    def _crypt(self, fn, hk: int, data: bytes, what: str) -> bytearray:
        n = wt.DWORD()
        inp = _buf(data)
        _check(fn(hk, inp, len(data), None, None, 0, ctypes.byref(n), NCRYPT_PAD_PKCS1_FLAG),
               f"{what} (size)")
        out = ctypes.create_string_buffer(n.value)
        try:
            _check(fn(hk, inp, len(data), None, out, n.value, ctypes.byref(n),
                      NCRYPT_PAD_PKCS1_FLAG), what)
            return bytearray(out.raw[: n.value])
        finally:
            ctypes.memset(out, 0, len(out))

    def exists(self, key_name: str) -> bool:
        hp = self._provider()
        try:
            hk = self._open(hp, key_name, silent=True)
            self._nc.NCryptFreeObject(hk)
            return True
        except HelloKeyMissing:
            return False
        finally:
            self._nc.NCryptFreeObject(hp)

    def create(self, key_name: str, prompt: str, overwrite: bool = False) -> None:
        """Create the key. Windows asks for a gesture to provision it."""
        hp = self._provider()
        try:
            hk = _H()
            _check(self._nc.NCryptCreatePersistedKey(
                hp, ctypes.byref(hk), "RSA", self._full_name(key_name), 0,
                NCRYPT_OVERWRITE_KEY_FLAG if overwrite else 0), "NCryptCreatePersistedKey")
            hk = hk.value
            try:
                self._set(hk, "Length", struct.pack("<I", 2048))
                self._set(hk, "Key Usage",
                          struct.pack("<I", NCRYPT_ALLOW_DECRYPT_FLAG | NCRYPT_ALLOW_SIGNING_FLAG))
                try:
                    self._set(hk, "NgcCacheType", struct.pack("<I", NGC_CACHE_TYPE_AUTH_MANDATORY))
                except HelloError:  # property name before Windows 10 1903
                    self._set(hk, "NgcCacheTypeProperty",
                              struct.pack("<I", NGC_CACHE_TYPE_AUTH_MANDATORY))
                with self._dialog_owner() as win:
                    self._set_prompt(hk, prompt, win.hwnd)
                    with _PromptLock():
                        _check(self._nc.NCryptFinalizeKey(hk, 0), "NCryptFinalizeKey")
            finally:
                self._nc.NCryptFreeObject(hk)
        finally:
            self._nc.NCryptFreeObject(hp)

    def encrypt(self, key_name: str, data: bytes) -> bytes:
        """Public-key encrypt. Never prompts."""
        if len(data) > MAX_PLAINTEXT:
            raise HelloError(f"plaintext too long for RSA-2048/PKCS#1 ({len(data)} > {MAX_PLAINTEXT})")
        hp = self._provider()
        try:
            hk = self._open(hp, key_name, silent=True)
            try:
                return bytes(self._crypt(self._nc.NCryptEncrypt, hk, data, "NCryptEncrypt"))
            finally:
                self._nc.NCryptFreeObject(hk)
        finally:
            self._nc.NCryptFreeObject(hp)

    def decrypt(self, key_name: str, data: bytes, prompt: str) -> bytearray:
        """Private-key decrypt. Always asks for a Windows Hello gesture showing `prompt`."""
        hp = self._provider()
        try:
            hk = self._open(hp, key_name, silent=False)
            try:
                self._set(hk, "PinCacheIsGestureRequired", struct.pack("<I", 1))
                if session_locked():  # before the wait: refuse at once, not after 120 s
                    raise SessionLocked()
                with _PromptLock():
                    # Checked again after the wait: the session may have locked meanwhile.
                    if session_locked():
                        raise SessionLocked()
                    # Window handle taken after the wait: by then a different window may be in front.
                    with self._dialog_owner() as win:
                        self._set_prompt(hk, prompt, win.hwnd)
                        supervisor.report(supervisor.PROMPTING)  # the deadline starts now
                        return self._crypt(self._nc.NCryptDecrypt, hk, data, "NCryptDecrypt")
            finally:
                self._nc.NCryptFreeObject(hk)
        finally:
            self._nc.NCryptFreeObject(hp)

    def delete(self, key_name: str) -> None:
        hp = self._provider()
        try:
            hk = self._open(hp, key_name, silent=True)
            # NCryptDeleteKey frees the handle on success.
            _check(self._nc.NCryptDeleteKey(hk, 0), "NCryptDeleteKey")
        finally:
            self._nc.NCryptFreeObject(hp)
