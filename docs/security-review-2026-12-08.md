# Security review — 2026-12-08

The delta since `security-review-2026-10-18.md`: the change that moves the
Windows Hello gesture into a supervised unlock child (version 0.3.0). The earlier
file stays as it is; read it first for everything this one does not touch.

## Scope

- **Code:** the diff of branch `claude/prompt-supervisor` against `main` at
  `39a8c5a`. New modules `supervisor.py` (the unlock child under a deadline and its
  state pipe) and `holder.py` (the prompt-holder record and `hellogate status`);
  changes to `cli.py` (child mode `--unlock-child`, `status`, exit codes),
  `hello.py` (session-lock check, holder record, "prompting" report), `lazy.py`
  (one `start(abort)` callable instead of `unlock` and `spawn`, abort on EOF and on
  the cancel of the triggering request, `data.reason`), `config.py`
  (`prompt_timeout`), `errors.py` (new outcomes with their exit codes and reasons),
  `README.md`. Tests were read for context only.
- **Why a review:** `AGENTS.md` asks for one for a new subprocess (the unlock child,
  `tasklist.exe`) and a change to `lazy.py`'s flow.
- **Method:** static reading by an AI reviewer (Claude Code `/security-review`): one
  identification pass by a sub-agent with read-only access. False-positive filtering
  was planned for each candidate, but there were none to filter. Nothing was run
  against real secrets or real Windows Hello.
- **Bar:** HIGH or MEDIUM findings with confidence at least 0.8; DoS, hardening
  wishes and theoretical races are out of scope, as in the earlier review.

## Threat model the code was measured against

Unchanged from the earlier review and the README: hellogate defends against theft
of the disk or the sealed blob, against same-user malware reading the service
account token without a Windows Hello gesture, and against a program receiving
references other than its target's. It concedes prompt-text spoofing, same-user
access to the child's environment and memory, same-user tampering with the config,
`PATH`, the uv cache and `%LOCALAPPDATA%\hellogate\`, and administrator attackers.

The question for this change: **does any new path let same-user code obtain a
secret without a Windows Hello prompt the user does not expect, or let a gesture
release more than its target's references?**

## Findings

None at or above the bar.

## Checked and dropped

| Candidate | Why dropped |
|---|---|
| Calling `hellogate exec\|headers --unlock-child <target>` directly to skip checks | It skips only the grace check and the deadline. `NCryptDecrypt` is not silent and still asks for the gesture; the grace check only spares unneeded prompts and was never a boundary. |
| Forging "unlocked" on the state pipe | Only the child holds the write end; the supervisor's read end is a non-inheritable `os.pipe()` end (PEP 446). The supervisor holds no secret, so a forged word releases nothing. |
| State pipe handle or `HELLOGATE_STATE` reaching the target | The child calls `supervisor.claim()` in `main()` before it can start anything: it pops the variable and makes the handle non-inheritable. The target is started with `close_fds=True` (std handles only). In the supervisor the write handle is inheritable only for its one `Popen`, restricted by `handle_list`, and closed in `finally`. |
| Secrets reaching the supervisor, the pipe, the holder record, stderr or a JSON-RPC error | The pipe carries `prompting` and `unlocked` only. For `headers` the child writes the JSON to the stdout it inherited from the caller, past the supervisor. Failures cross as exit codes, mapped to fixed texts (`errors.BY_EXIT_CODE`). The holder record holds target name, PID, creation time and a timestamp. `data.reason` values are fixed strings. |
| Re-invoking hellogate as the child | `sys.executable` by absolute path with `-I` (no current directory on `sys.path`, no `PYTHON*` variables, no user site), the config by absolute resolved path, list arguments, no shell. Extra arguments follow `--` after the target and are parsed as `REMAINDER`, so they cannot inject `--unlock-child` or `--config`. `find_program` still runs in the child. The child re-reads the config (a TOCTOU against the supervisor's copy), which is same-user config tampering, conceded. |
| Forged holder record | Parsed with `json.loads` only and cast to `str`, `int`, `float`. A forged PID makes `hellogate status` suggest `taskkill /PID <pid>`; the forger could kill that process itself. Same-user tampering with `%LOCALAPPDATA%\hellogate\`, conceded. |
| `tasklist.exe` | Absolute path under `%SystemRoot%\System32` (environment is trusted input, as for `whoami.exe`), list arguments, captured output, timeout. |
| `HELLOGATE_STATE` planted in the environment of a non-child hellogate | Setting a process's environment is same-user tampering. A malformed value raises and fails closed. |
| Session-lock check failing open when the state is unknown | Availability only: the deadline still bounds the wait. The `WTSINFOEXW` layout was compared with the documentation (`Data` at offset 8 under ctypes alignment) and measured on 2026-12-09 on the author's Windows 11 (build 26300) in an unlocked console session: the call returns 232 bytes, the size of the ctypes structure, with Level 1, SessionId 1, WinStation `Console`, SessionFlags 1 (unlocked). The locked value (0) is not yet measured. |
| Lazy proxy `_watch` on client lines | `json.loads` and setting an event only. |

## Robustness note (fixed in the same change)

A deadline that expired in the moments after the unlock child had started its target
but before it had bound the target to its own kill-on-close job could end the child
and leave the target, holding its secrets, inside the supervisor's job until the
supervisor exited; for a lazy target that is the whole session. It needs a gesture
already given and releases nothing to anyone, so it was not a finding. Both sides
were closed anyway:

- the child binds the target to its job directly after `Popen`;
- the supervisor, when time is up, waits one more `POLL` interval for a state word
  already on its way, so a child that unlocked at the deadline is handed back
  (`test_unlock_reported_at_the_deadline_wins_over_the_timeout`).

## Verified properties

- The service account token and the resolved secrets never pass through the
  supervising process; the earlier review's token path is unchanged.
- The target's environment is still built by `_child_env` (scrubbed of
  `OP_SERVICE_ACCOUNT_TOKEN`, `OP_CONNECT_TOKEN`, `OP_SESSION`), in the child only.
- Every new subprocess uses list form, no `shell=True`; nothing is looked up in the
  current directory.
- No `eval`, pickle or dynamic import; JSON parsing only.
- Fail-closed: a cancelled, timed-out, refused (locked), abandoned (caller gone) or
  busy unlock releases nothing; each has its own exit code (3, 4, 5, 6, 7).
- The unlock child is in the supervisor's kill-on-close job from its first moment
  (`on_spawn`), the target in the child's.

## For the next review

Diff against the commit that added this file. Re-check in particular: anything new
written to the state pipe, any new field in the holder record, any process started
between the child's `Popen` of the target and its job binding, and whatever
replaces or extends `session_locked` once it has been measured on real Windows.
