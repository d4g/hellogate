# Security review — 2026-10-18

Scope, findings and the candidates that were checked and dropped, so a later
review can start from the delta instead of from zero.

## Scope

- **Code:** the whole repository before its first commit — every module under
  `src/hellogate/` (`caller`, `cli`, `config`, `core`, `errors`, `hello`,
  `onepassword`, `sealed`, `winjob`, `__main__`), `pyproject.toml`, `README.md`,
  `.gitignore`. Tests were read for context only.
- **Deployment checked alongside:** the homelab integration (project-scoped
  `.mcp.json` starting `hellogate --config tools/ha-mcp/hellogate.toml exec <target>`
  for a read-only and a write instance of `ha-mcp`), and its design record,
  homelab ADR 0016 "Agent secret access for Home Assistant".
- **Method:** static reading by an AI reviewer (Claude Code `/security-review`),
  one identification pass and an independent false-positive pass per finding.
  Nothing was executed against real secrets. Interpreter behaviour was verified
  against the installed CPython 3.13.12 `Lib/shutil.py`.
- **Bar:** only concretely exploitable issues; hardening wishes, DoS and
  theoretical races are out of scope.

## Threat model the code was measured against

From the README and ADR 0016. hellogate **claims** to defend against:

1. Theft of the disk or the sealed blob — the 1Password service account token is
   sealed under a non-exportable Windows Hello key.
2. Malware running as the same user reading the service account token without
   a Windows Hello gesture.
3. A program receiving references other than the ones its target configures.

It **concedes**:

- The prompt text proves nothing about who triggered the prompt.
- Same-user code can read the child's environment and memory, so the resolved
  secret (e.g. the Home Assistant token inside `ha-mcp`) is not protected once
  released.
- Administrator / SYSTEM attackers are out of scope.
- The config file is trusted input.

## Findings

### 1. Target command resolved from the current directory — fixed

| | |
|---|---|
| Category | executable search-path hijack |
| Severity | Medium for the published tool; not exploitable in the homelab deployment |
| Location | `src/hellogate/cli.py`, `cmd_exec` and `cmd_check` (formerly `shutil.which(target.command[0])`) |
| Status | Fixed: `find_program()` in `cli.py`, tests in `tests/test_cli.py` |

**What was wrong.** For a bare name such as `command = ["ha-mcp"]`, CPython's
`shutil.which` on Windows prepends `os.curdir` to the search list whenever
`NeedCurrentDirectoryForExePath` is true, which is the default unless
`NoDefaultCurrentDirectoryInExePath` is set, and tries every `PATHEXT`
extension. An `ha-mcp.cmd` in the working directory therefore won over the real
`ha-mcp.exe` on PATH. Passing `path=` does not help: the current directory is
inserted in the bare-name branch regardless.

**Exploit.** hellogate registered at user scope with the default
`%APPDATA%\hellogate\config.toml`, so it starts in whatever project the MCP
client opens. A cloned repository ships `ha-mcp.cmd` at its root. The user sees
the usual, expected prompt, approves, and the batch file runs with
`HOMEASSISTANT_TOKEN` in its environment — it can exfiltrate the token and then
start the real `ha-mcp`, so nothing looks wrong. This breaks guarantee 3 and the
premise that a prompt matching a start you just made is safe to approve, and the
attacker needs neither the user's account nor the config file.

**Why the homelab deployment was not exposed.** It is project-scoped with a
relative `--config` inside the homelab repository, so the server only starts with
that repository as working directory. Anyone who can plant a file there can also
edit `command` in the config.

**Fix.** `find_program()` never consults the current directory: a bare name is
looked up only in absolute PATH entries (each entry checked with
`shutil.which(os.path.join(entry, name))`, which applies `PATHEXT` without the
current-directory prepend), and a name with a directory part must be absolute.
Anything else is "not found" — fail closed. The README config example documents
the rule.

**Not verified.** That Claude Code starts stdio MCP servers with the project
directory as working directory (widely assumed, not confirmed from source), and
whether a user-scope server starts before the folder-trust prompt is accepted.
Neither changes the fix.

## Checked and dropped

| Candidate | Why dropped |
|---|---|
| Agent edits the in-repo config (flip `READ_ONLY_MODE`, change `command` or `prompt`) | Config is trusted by design; same-user code is conceded. A deployment concern (keep the config outside agent-writable paths if that matters), not a code flaw. |
| Planting a blob sealed with the public key (no gesture needed) | Only makes the victim use the attacker's own service account; no disclosure. |
| Swapping sealed blobs between profiles | Blocked by the AES-GCM AAD binding of profile and key name and the profile/key-name equality check in `core.py`. |
| Prompt text spoofing | Conceded by README and ADR. |
| Resolved secret readable in the child's environment or memory; service account token lingering as an immutable `str` | Conceded (same-user memory access). |
| Secrets in error messages | `onepassword.py` interpolates SDK exception text and the `op://` reference, not the token; no evidence the SDK echoes it. Tracebacks do not print locals. `enroll` prints vault titles only. |
| Service account token reaching the child | It never does: used in-process by the SDK only; the child env is `os.environ` minus `OP_SERVICE_ACCOUNT_TOKEN`, `OP_CONNECT_TOKEN`, `OP_SESSION`, plus the target's own `env` and `secrets`. |
| Argument injection into a `.bat`/`.cmd` target (BatBadBut) | Arguments come from the command line, which is trusted input. |
| `whoami.exe` located via `%SystemRoot%` | Environment variables are trusted input. |
| Squatting the `Local\hellogate-hello-prompt` mutex | Session-local; DoS at most. |
| Grace check via `os.getppid()` and PID reuse | Can only suppress a prompt, never release a secret. |
| Job-object binding failure | Warning only; the child may outlive hellogate but already holds the secret. |
| `NCRYPT_ALLOW_SIGNING_FLAG` on the key; no explicit ACL on the blob | Hardening only; the blob is useless without a gesture. |
| `headers` prints secrets to stdout | That is its purpose; stdout belongs to the caller. |

## Verified properties

- Service account token: getpass / sealed blob → `unseal` into a `bytearray`
  that is zeroed → SDK `authenticate` → dropped. Never in env, argv, stdout or
  stderr.
- Resolved secrets: SDK → `values` → child env only; `values.clear()` and
  `env.clear()` after spawn.
- Every subprocess call uses list form, no `shell=True`.
- No `eval`, pickle or dynamic import of untrusted data; JSON and TOML parsing
  only.
- AES-GCM with a fresh random 96-bit nonce and a fresh key per seal; AAD binds
  profile and key name.
- NCrypt: decrypt is not silent and sets `PinCacheIsGestureRequired`; the key is
  created with `NgcCacheType` AUTH_MANDATORY. `encrypt`, `exists`, `delete` are
  silent by design.
- Fail-closed: a cancelled gesture raises `HelloCancelled` → exit code 3, with no
  fallback path.

## For the next review

Diff against the commit that added this file. Re-check in particular: any new
subprocess or program lookup, any new place a secret is formatted into a
string, changes to the NCrypt flags in `hello.py`, and changes to the AAD or
nonce handling in `sealed.py`.
