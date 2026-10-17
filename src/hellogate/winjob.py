"""Tie a child process's lifetime to ours with a Windows Job Object.

Windows does not kill children when their parent dies. Without this, killing
`hellogate exec` (e.g. Claude Code shutting an MCP server down) would leave the
wrapped program running with its secrets. With JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
the kernel terminates every process in the job when the last handle to it — ours —
closes, however hellogate exits. Processes the child starts later join the job too.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import sys

JobObjectExtendedLimitInformation = 9
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class _BASIC(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wt.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wt.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wt.DWORD),
                ("SchedulingClass", wt.DWORD)]


class _EXTENDED(ctypes.Structure):
    _fields_ = [("BasicLimitInformation", _BASIC),
                ("IoInfo", _IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t)]


_job = None  # kept for the life of the process; closing it kills the children


def bind_to_lifetime(process_handle: int) -> bool:
    """Put the process into a kill-on-close job. Returns False if unsupported."""
    global _job
    if sys.platform != "win32":
        return False
    k32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
    k32.CreateJobObjectW.restype = wt.HANDLE
    k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wt.LPCWSTR]
    k32.SetInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD]
    k32.AssignProcessToJobObject.argtypes = [wt.HANDLE, wt.HANDLE]

    if _job is None:
        job = k32.CreateJobObjectW(None, None)
        if not job:
            return False
        info = _EXTENDED()
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not k32.SetInformationJobObject(job, JobObjectExtendedLimitInformation,
                                           ctypes.byref(info), ctypes.sizeof(info)):
            return False
        _job = job
    return bool(k32.AssignProcessToJobObject(_job, wt.HANDLE(process_handle)))
