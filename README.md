# hellogate

Gate secrets behind **Windows Hello**. hellogate keeps a 1Password **service account
token** sealed under a Windows Hello key and opens it only for a single start of a
program, after a fingerprint, face or PIN gesture. The prompt says which program is
asking. The program receives only the secrets it is configured for, never the service
account token.

Built for coding agents and MCP servers that need API tokens, where the usual options
are a plaintext env var, a silent OS keychain, or the 1Password CLI's desktop prompt.
That last prompt grants the whole account and never says what is being read.

```text
hellogate exec ha-mcp
  └─ Windows Hello: "ha-mcp: read Home Assistant token"   ← one gesture
       └─ unseal service account token (TPM-backed key)
            └─ 1Password SDK: resolve op://Vault/Item/field
                 └─ start ha-mcp with HOMEASSISTANT_TOKEN set   (service account token discarded)
```

## Status

Alpha, Windows 10/11 only. The Windows Hello part follows the NCrypt usage of
[KeePassWinHello](https://github.com/sirAndros/KeePassWinHello). It was verified on
Windows 11 from unpackaged CPython 3.13: no MSIX package identity is needed, the custom
prompt text is shown, and every decrypt asks for a gesture.

## How it works

- **Key**: RSA-2048 in the *Microsoft Passport Key Storage Provider*, the Windows Hello
  container (TPM-backed where the machine has a TPM). It is created with
  `NgcCacheType = AUTH_MANDATORY`, and each decrypt sets `PinCacheIsGestureRequired`, so
  **every unseal needs a fresh gesture**. The `Use Context` property puts the target's
  `prompt` into the Windows Hello dialog.
- **Sealed blob** (`%LOCALAPPDATA%\hellogate\<profile>.sealed`): a random AES-256-GCM
  data key, wrapped with the Hello key's public half, plus the service account token
  encrypted under it. Profile and key name are bound as associated data. Sealing needs
  only the public key, so enrolment prompts once, to create the key.
- **Resolution**: the official [1Password Python SDK](https://github.com/1Password/onepassword-sdk-python)
  takes the token as an argument. No `op` child process, and no
  `OP_SERVICE_ACCOUNT_TOKEN` in any environment block.
- **Hand-over**: `exec` starts the target as a child process with the resolved secrets
  as environment variables. stdio is inherited, so MCP stdio servers work unchanged.
  The child is put in a kill-on-close Job Object and dies with hellogate. `headers`
  prints a JSON object of headers, for Claude Code's `headersHelper`. The library call
  `hellogate.resolve(target)` returns the secrets to Python code in-process.
- **HTTP MCP servers** (a target with `url`): `exec` runs hellogate's own stdio-to-HTTP
  bridge as the server, so an HTTP server can be lazy like a stdio one. A `headersHelper`
  instead runs on every connection, so every session start costs a gesture. The bridge
  gets the rendered `headers` in its environment (`HELLOGATE_HEADERS`), never on its
  command line. It sends each JSON-RPC line as one HTTPS POST on its own thread, with
  `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` for modern (2026-07-28+) requests,
  and writes each JSON answer back as one line, whatever its HTTP status. It trusts only
  the target's `cafile`, not the Windows store or any environment variable. It accepts
  only `https`, follows no redirect, and refuses answers above 32 MiB. It speaks the
  stateless transport only: no `Mcp-Session-Id`, no SSE answers. Anything it cannot pass
  on becomes a JSON-RPC error (code `-32000`) whose `data.reason` is `unreachable`,
  `timeout`, `tls`, `unauthorized`, `http`, `too-large`, `invalid` (the line was not a
  JSON-RPC object) or `error`; header values never appear in these errors of the bridge's
  own. A JSON answer of the server, errors included, is passed on as the server wrote it.
- **No secret cache.** Every start costs one gesture and one 1Password read.
- **Lazy MCP servers** (`lazy = true`): an MCP client starts every server when a session
  opens, but most sessions never call a tool. A lazy target does not start its command
  then. hellogate speaks the stdio transport itself and answers the opening exchange
  from a cache of what the server said about itself last time:
  - *Modern protocol* (2026-07-28+, stateless, version in each request's `_meta`):
    `server/discover` and the first page of `tools/list`, `resources/list`,
    `resources/templates/list`, `prompts/list`. `subscriptions/listen` is acknowledged
    by hellogate (only list-changed types the cached capabilities offer) and held until
    the server runs; the server's own acknowledgment is then swallowed.
  - *Legacy protocol* (`initialize` handshake): `initialize`, `notifications/initialized`,
    `ping` and the same list methods; after unlocking hellogate replays the client's
    `initialize` to the server.

  The first other message, typically a tool call, asks for the gesture, starts the
  server and from then on every line passes through unchanged. The cache
  (`%LOCALAPPDATA%\hellogate\cache\<target>.json`, entries keyed by protocol version and
  method) holds capabilities, instructions and tool schemas, never a secret; it is
  keyed by the command, the executable's size and mtime, the non-secret `env` and a
  cache format number (for an HTTP target: the URL, `request_timeout`, and the `cafile`
  path, size and mtime). The hellogate version is not part of the key, so an update keeps
  every cache; the format number is raised when the cache layout, or the way hellogate
  answers from it, changes. (Until 0.3.0 the version was part of the key: after an
  update every lazy server wanted a gesture at once while the client opened its
  session, and Claude Code's connect limits ran out before the gestures were done.) After
  unlocking, every list served from the cache is re-read; a changed one rewrites the
  cache and is announced with the matching `list_changed` notification. With no usable
  cache the opening message unlocks at once and fills it. A failed unlock fails that
  request, and those queued behind it, with a JSON-RPC error (code `-32000`) whose
  `data.reason` is `cancelled`, `timeout`, `locked`, `caller`, `busy` or `error`; the next request
  asks again.
- **Only callers that stay get a prompt.** Some clients start a server and drop it again
  at once. The Claude Code VS Code extension does this on every window load: an extra,
  channel-less process fills a config cache and closes the server's stdin after about
  0.4 s. `exec` reads stdin itself from the start, waits `grace` seconds (default 1.5),
  and quits without a prompt if stdin hit EOF or the parent exited. Otherwise it hands
  the buffered bytes to the child and relays the rest.
- **One prompt at a time.** A named mutex serialises prompts across hellogate processes,
  so several servers starting together ask one after another, each with its own text.
  The process that holds it records target, PID and start time (never a secret) in
  `%LOCALAPPDATA%\hellogate\prompt-holder.json`; `hellogate status` reads it, and a
  hellogate that gives up waiting names the holder.
- **No prompt waits forever.** `NCryptDecrypt` cannot be cancelled, and the Windows Hello
  dialog sometimes never appears (seen with a broker process that shows no window, and
  with no broker at all). So `exec` and `headers` never ask in the process that talks to
  the caller: they start hellogate again as an *unlock child*, which does the gesture,
  the 1Password read and the hand-over exactly as described above, with the inherited
  stdio. The child reports only its state (`prompting` with its own PID, `unlocked`) on a
  separate inherited pipe; no secret passes through the supervising process. When no
  gesture comes within `prompt_timeout` seconds (default 90) of `prompting`, or the caller
  gives up (parent gone; stdin EOF where `grace` > 0 counts it as leaving; for lazy
  targets also a `notifications/cancelled` for the triggering request), the child is
  ended. Windows releases the mutex as abandoned, and the next prompt can come. The
  supervisor then removes the holder record of the ended child, if it still names that
  process. The child also refuses at once, without a prompt, when the Windows session is
  locked.
- **The dialog belongs to hellogate and goes away with the unlock.** The dialog runs in
  `CredentialUIBroker.exe` and does not close when the process that asked for it dies.
  The unlock child therefore gives it an owner window of its own (1x1 pixel, centred on
  the monitor of the foreground window, and itself owned by the foreground window), not
  the foreground window directly: a dialog owned by the editor blocks the editor, while a
  dialog whose owner is not linked to the foreground window never gets the focus, and
  then Windows Hello reads a finger without accepting it. The dialog itself is not listed
  in Alt+Tab, so the owner window is, as "hellogate - Windows Hello"; picking it hands the
  focus on to the dialog. Before ending a child, the supervisor asks the dialog whose
  owner belongs to that child to close, the way its own close button does
  (`WM_SYSCOMMAND`/`SC_CLOSE`; `WM_CLOSE` is refused across the process boundary), and
  waits up to 2 s for it to go. The timeout error says which happened: the dialog was
  closed, a dialog may still be open (cancel it), or none was ever shown.

## Threat model — read this before relying on it

**Defended**

- **Disk theft / offline copies.** The sealed blob is useless without the Windows Hello
  key, which never leaves the Hello container, plus a gesture.
- **Silent reads by malware running as you.** DPAPI, the Windows Credential Manager and
  most keychains hand secrets to any process of the same user without asking — compare
  Bitwarden's CVE-2023-27706. hellogate cannot be opened without a gesture, so malware
  has to cause a prompt you did not expect.
- **Over-broad grants.** A service account reads only the vaults it was created for, and
  each program gets only its configured references.

**Not defended**

- **The prompt text is not proof of origin.** Any process running as you can open the
  same Hello key and show the same text. Treat a prompt you did not trigger as an attack
  and cancel it.
- **Memory of running processes.** After the gesture, the target holds its secrets in
  plaintext, as it must, and code running as you can read another process's memory.
  The service account token is zeroed where Python allows (bytearrays), but the `str`
  copy the SDK needs cannot be wiped and lingers until the memory is reused.
- **Environment variables** of the child are visible to same-user tools such as Process
  Explorer, and are inherited by anything the child starts. Prefer an installed
  executable over a wrapper such as `uvx`, which adds a resolver process. Note that
  Python tools installed by uv or pip on Windows are themselves a chain (launcher →
  venv redirector → interpreter), and every link carries the environment.
- **Parent detection is shallow.** hellogate itself usually runs behind such a launcher,
  so its direct parent is the launcher rather than the client. The grace check relies
  mainly on stdin EOF; the parent check is a fallback.
- **The bridge trusts its `cafile` completely.** Whoever can replace that file (the same
  user) can point the bridge at a server of their own, which then receives the headers
  with the next gesture. This is the same exposure as a changed config or `PATH`.
- **The lazy cache is not authenticated.** It is replayed to the MCP client as the
  server's self-description, so whoever can write `%LOCALAPPDATA%\hellogate\cache` can
  change the tool descriptions and instructions the agent sees. That is the same user who
  could already replace the server's own installation; delete the cache to rebuild it.
- **Administrator / SYSTEM compromise** is out of scope.

Keep the service account's vault small: everything in it is what an attacker who wins
one gesture can read.

## Install

Run it through `uvx`, pinned to an exact version or commit, on a **uv-managed** Python:

```powershell
uvx --managed-python --python 3.13 --from "hellogate @ git+https://example.org/you/hellogate@<commit-hash>" hellogate check
```

- **`--managed-python`.** A venv copies packages, not the interpreter: `pyvenv.cfg`
  points at a base Python whose standard library runs inside hellogate. Without the flag
  uv takes the first matching `python3.x` on PATH, which may belong to another
  application that updates or replaces it on its own.
- **Pin a commit hash.** A tag can be moved; a hash cannot. Never run hellogate from an
  editable install for real secrets: whoever can edit the checkout, an AI agent
  included, would change the code that unseals them.
- **Local repository on Windows:** percent-encode the drive colon,
  `git+file:///C%3A/path/to/hellogate@<hash>`. uv rejects `C:` followed by `@<hash>`.
- **`uvx` is fine for hellogate itself**, because it is hellogate's parent and never
  sees a secret. The wrapped program is hellogate's child and gets the secrets, so
  install it as a tool and point `command` at its executable.

## Configure

`--config`, else `$HELLOGATE_CONFIG`, else `%APPDATA%\hellogate\config.toml`. The file
holds references only, never secret values, so it can live in a repository.

```toml
[profiles.homelab]                     # one sealed service account token
# key_name = "hellogate/profile/homelab"  # Windows Hello key, '<domain>/<subdomain>/<name>' (default)
# sealed   = "homelab.sealed"          # default %LOCALAPPDATA%\hellogate\<profile>.sealed

[targets.ha-mcp]                       # used with: hellogate exec ha-mcp
profile = "homelab"
prompt  = "ha-mcp: read Home Assistant token from 1Password"
command = ["ha-mcp"]
env     = { HOMEASSISTANT_URL = "http://192.168.1.10:8123", READ_ONLY_MODE = "true" }
secrets = { HOMEASSISTANT_TOKEN = "op://Agent/Home Assistant/password" }
# grace = 1.5                          # seconds; skip the prompt if the caller left by then (0 = off)
# lazy  = true                         # MCP server: no prompt until first use (see How it works)
# prompt_timeout = 90                  # seconds for the gesture, then give up (> 0; no "forever")
# env values (not secrets) expand %VAR% / $VAR, e.g. HA_MCP_CONFIG_DIR = "%USERPROFILE%\\.ha-mcp-write"
# command[0] is a bare name looked up in absolute PATH entries, or an absolute path.
# The current directory is never searched: a planted ha-mcp.cmd there would get the secrets.

[targets.ha-builtin]                   # used with: hellogate headers ha-builtin
profile = "homelab"
prompt  = "Home Assistant MCP: read token from 1Password"
headers = { Authorization = "Bearer {op://Agent/Home Assistant/mcp_token}" }

[targets.tools]                        # used with: hellogate exec tools (HTTP MCP server)
profile = "homelab"
prompt  = "tools: read bearer token from 1Password"
url     = "https://tools.example.internal/mcp"   # https only
cafile  = "%USERPROFILE%\\certs\\tools.pem"   # the one certificate trusted; %VAR% / $VAR expanded
headers = { Authorization = "Bearer {op://Agent/Tools/password}" }
lazy    = true
# request_timeout = 1500               # seconds per step of a request (connect, each read), not in total
```

## Use

```powershell
hellogate enroll homelab      # paste the service account token; one prompt creates the key
hellogate check               # validate config and enrolment, no prompt
hellogate status              # who holds the Hello prompt, is a dialog process running; no prompt
hellogate exec ha-mcp         # one prompt, then run the command
hellogate headers ha-builtin  # one prompt, then print {"Authorization": "Bearer ..."}
hellogate forget homelab      # delete the key and the sealed token
```

Claude Code `.mcp.json`:

```json
{
  "mcpServers": {
    "ha-mcp": { "type": "stdio", "command": "hellogate", "args": ["exec", "ha-mcp"] },
    "tools": { "type": "stdio", "command": "hellogate", "args": ["exec", "tools"] },
    "home-assistant": {
      "type": "http",
      "url": "http://192.168.1.10:8123/api/mcp",
      "headersHelper": "hellogate headers ha-builtin"
    }
  }
}
```

hellogate writes its own messages to stderr only. stdout belongs to the wrapped program
(`exec`) or to the header JSON (`headers`). Exit codes: the child's code for `exec`, `2`
for configuration and secret errors, `3` when the Hello prompt is cancelled, `4` when no
gesture came within `prompt_timeout`, `5` when the session is locked (no prompt shown),
`6` when the caller went away during the prompt, `7` when another hellogate's prompt
held the prompt mutex for the whole wait (the message names it). `status` also writes to
stderr.

## Service account setup

1. In 1Password create a vault that holds **only** what this machine's programs may read.
   Never put a service account token into it, including this one.
2. Create a service account (1Password.com → Developer → Directory → Service account)
   with *Read Items* on that vault only. One per machine makes revocation precise.
3. Save the token in your private vault, then run `hellogate enroll <profile>`. Enrolment
   lists the vaults the token can see — check that list.

Revoke a lost machine by deleting its service account in 1Password.

## Development

```powershell
uv run --managed-python --python 3.13 pytest
```

The tests replace Windows Hello and 1Password with fakes. They cause no prompts and run
on any OS.

## License

[The Unlicense](LICENSE): public domain, no rights reserved, no warranty.
