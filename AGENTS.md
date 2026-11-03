# AGENTS.md

Instructions for AI coding agents working in this repository or helping someone set
hellogate up. Read `README.md` first, especially *Threat model*. hellogate exists to keep
secrets away from code running as the user, **AI agents included**. Every rule below follows
from that.

## Helping a user set hellogate up

The setup steps are in the README: *Install*, *Configure*, *Use*, *Service account setup*.
Follow them there rather than restating them. What matters here is the division of labour.

**You may**

- Install hellogate as the README says: `uvx --managed-python`, pinned to a **commit hash**,
  never a tag, a branch or an editable checkout.
- Install the target program as a tool. Prefer one that resolves to an `.exe`, and point
  `command` at it, by bare name or absolute path.
- Draft the config file with `op://` references and the MCP client entry (`.mcp.json` or
  equivalent). Show both to the user before writing them.
- Run `hellogate check`. It validates config and enrolment without a prompt.
- Explain what each prompt will be for, so the user can tell an expected prompt from an attack.

**Only the user does**

- Creating the 1Password vault and service account, and choosing which items go in.
- `hellogate enroll <profile>`: pasting the service account token and confirming the
  Windows Hello prompt. Hand the user the command and let them run it in their own
  terminal.
- `hellogate forget`, and revoking a service account.

**Never**

- Ask for, read, store, echo or log a service account token or a resolved secret, not even
  "just to test". If a user pastes one into the conversation, tell them to rotate it.
- Run `hellogate exec` or `hellogate headers` merely to see whether it works, or cause any
  Windows Hello prompt the user has not been told about and agreed to. A prompt the user did
  not expect is exactly what they are told to cancel as an attack.
- Change the config, the pinned hash, `PATH`, the target's installation or
  `%LOCALAPPDATA%\hellogate\` without showing the user the change. Each of those decides what
  the next expected prompt releases (see *Known open findings*).
- Put secret values into the config. It holds references only.

## Working on the code

```powershell
uv run --managed-python --python 3.13 pytest
```

The tests fake Windows Hello and 1Password. They cause no prompts and run on any OS. Never
point a test or a manual check at real secrets.

Invariants a change must keep:

- **The service account token** goes only from getpass or the sealed blob into a
  `bytearray`, which is zeroed after use, and from there to the SDK's `authenticate`.
  It never reaches env, argv, stdout, stderr, logs or exception text.
- **Resolved secrets** reach only the child's environment (`exec`) or the header JSON on
  stdout (`headers`). hellogate's own messages go to stderr.
- **The child environment** drops `OP_SERVICE_ACCOUNT_TOKEN`, `OP_CONNECT_TOKEN` and
  `OP_SESSION`.
- **Program lookup** (`find_program` in `cli.py`) never searches the current directory.
  A bare name is looked up in absolute `PATH` entries only.
- **Subprocesses** are started with list arguments, never `shell=True`.
- **No** `eval`, pickle or dynamic import of anything from the config or the network.
- **Sealing** (`sealed.py`): AES-GCM with a fresh key and a fresh 96-bit nonce per seal;
  the AAD binds profile and key name.
- **Windows Hello** (`hello.py`): decrypt is never silent; key creation keeps
  `AUTH_MANDATORY`.
- **Failing closed:** a cancelled or failed gesture exits `3` with nothing released.
  There is no fallback path.

A change to any of these, a new subprocess or program lookup, a new place a secret is
formatted into a string, or a change to `lazy.py`'s cache needs a security review. Diff
against the latest file in `docs/security-review-*.md` and add a new one; don't edit the
old one.

## Known open findings

From the 2026-11-03 review, not fixed yet:

- **`.cmd`/`.bat` targets.** hellogate starts the child without a fixed working directory.
  A batch target, such as an npm shim, therefore lets `cmd.exe` resolve the shim's own
  bare commands (e.g. `node`) from the MCP client's current directory. A file planted
  there would get the secrets. Until this is fixed, set targets up as `.exe`.
- **Same-user tampering.** Code running as the user can alter the config, `PATH`, the
  target or hellogate's uv cache, then wait for an expected prompt. The README's
  "Defended" list does not say so yet.
