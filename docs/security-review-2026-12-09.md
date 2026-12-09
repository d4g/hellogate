# Security review — 2026-12-09

The delta since `security-review-2026-12-08.md`: the change that gives the Windows
Hello dialog an owner window of its own, closes that dialog before an unlock child
is ended, keeps the lazy cache across hellogate updates and clears the holder record
of an ended child (version 0.4.0). The earlier files stay as they are; read them
first for everything this one does not touch.

## Scope

- **Code:** the diff of branch `claude/dialog-owner` against `main` at `ff7f639`.
  New module `owner.py` (the owner window, `close_dialogs`, `owned_by`, `gone`);
  changes to `hello.py` (the owner window around `NCryptFinalizeKey` and
  `NCryptDecrypt`), `supervisor.py` ("prompting" carries the child's pid; the dialog
  is closed on a timeout or an abort after "prompting", before the child is ended;
  the holder record of the ended child is removed), `holder.py` (`releaser`),
  `lazy.py` (`CACHE_FORMAT` instead of the version in the fingerprint), `README.md`.
  Tests were read for context only.
- **Why a review:** `AGENTS.md` asks for one for a change to `lazy.py`'s cache, and
  the change posts window messages into another process (`CredentialUIBroker.exe`)
  and adds a window to the process that holds the decrypted token.
- **Method:** static reading by an AI reviewer (Claude Code `/security-review`): one
  identification pass by a sub-agent with read-only access. False-positive filtering
  was planned for each candidate, but there were none to filter. The behaviour of the
  dialog was measured by hand (below), with a test key, never against real secrets.
- **Bar:** HIGH or MEDIUM findings with confidence at least 0.8; DoS, hardening
  wishes and theoretical races are out of scope, as in the earlier reviews.

## Threat model the code was measured against

Unchanged from the earlier reviews and the README. The question for this change:
**does any new path let same-user code obtain a secret without a Windows Hello
prompt the user expects, let a gesture release more than its target's references,
or make the user approve a prompt they did not mean to?**

## Findings

None at or above the bar.

## Checked and dropped

| Candidate | Why dropped |
|---|---|
| A forged pid on the state pipe | Only the child holds the write end (as in the earlier review). The pid is parsed as ASCII digits only and reaches `OpenProcess`/`GetProcessTimes` and `close_dialogs`. A wrong pid can at most cancel another hellogate's dialog or leave a record in place: availability, by code that is already same-user. The supervisor stops reading after "unlocked". |
| `close_dialogs` approving or releasing something | It posts `WM_SYSCOMMAND`/`SC_CLOSE`, the dialog's own close button: the pending `NCryptDecrypt` returns "cancelled". It cannot approve. It is limited to windows of the Hello dialog class whose owner belongs to the given pid. |
| `holder.releaser` removing another holder's record | It removes the record only when pid and creation time both match, and nothing when the creation time is unknown. The record is informational; the mutex is the gate. Tampering with `%LOCALAPPDATA%\hellogate\` is conceded. |
| The focus hand-off stealing focus or tricking a gesture | `SetForegroundWindow` runs only while our own window is the foreground window (the user picked it in Alt+Tab), and only on dialog-class windows our window owns. The dialog's text and the gesture's scope are unchanged; keystrokes meant for an editor cannot complete a PIN or biometric check. A same-user window faking the dialog is prompt spoofing, conceded; the real decrypt still needs the real gesture. |
| The owner window as a new surface in the token-holding process | A `STATIC` window with the system's window procedure: no handler of ours acts on messages. It shows a fixed title, no target name, no prompt text, no secret. |
| An old lazy cache surviving an update | The cache holds non-secret metadata only, is re-verified after every unlock, and tampering with it is conceded. `CACHE_FORMAT` is raised whenever the layout or the way hellogate answers from it changes. |
| Secrets reaching a new message | The new `PromptTimeout` texts name the deadline and the dialog state only; the pipe carries state words and a pid. |

## Hardening applied in the same change

`supervisor._decode` accepts ASCII digits only (`isascii() and isdigit()`), so a
Unicode digit cannot turn into a `ValueError`. The pipe is ASCII on both sides, so
this cannot happen through it today.

## Measured behaviour (2026-12-09, Windows 11 build 26300, test key, no secret)

A probe script created a Windows Hello key of its own (`hellogate/probe/owner`),
sealed the dummy text `probe`, and ran the unlock child under `supervisor.start`.
The foreground window was logged once a second.

| Setup | Result |
|---|---|
| Owner = foreground window (0.3.0) | VS Code blocked; the dialog survived the kill of the child; the broker kept running. |
| Own hidden owner, not linked to the foreground window | VS Code usable, dialog in front, but it never got the focus: Windows Hello read the finger and did not accept it. |
| Own owner, owned by the foreground window | The dialog had the focus at once; the finger was accepted; VS Code stayed usable (clicked and typed in) and does not cover the dialog. |
| No gesture until the deadline | `SC_CLOSE` closed the dialog, the decrypt returned "cancelled", the broker exited; the error says "hellogate closed the Windows Hello dialog". `WM_CLOSE` to the same window is refused (error 5). |
| Alt+Tab | The dialog itself is not listed. The owner window is ("hellogate - Windows Hello"); picking it gave the dialog the focus without a click. Switching to VS Code brought the dialog along, but it needed a click before it took the finger. |

Not measured: a PIN instead of a finger; the path through a real MCP target with
1Password (after the pin).

## Verified properties

- The token and the resolved secrets still never pass through the supervising
  process; the token path of the earlier reviews is unchanged.
- No new subprocess; window calls take integers and fixed strings only.
- Fail-closed: closing the dialog cancels the decrypt; a timeout, abort or cancel
  releases nothing, with the same exit codes as before.
- Decrypt still always prompts: `AUTH_MANDATORY` and `PinCacheIsGestureRequired` are
  untouched.

## For the next review

Diff against the commit that added this file. Re-check in particular: any new use of
the pid from the state pipe, any message posted to a window of another process, any
handler added to the owner window, and any change to `CACHE_FORMAT` or to what the
cache holds.
