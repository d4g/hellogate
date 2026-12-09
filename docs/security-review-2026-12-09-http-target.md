# Security review — 2026-12-09, HTTP targets

The delta since `security-review-2026-12-09.md`: HTTP targets and the stdio-to-HTTP
bridge (version 0.5.0). The earlier files stay as they are; read them first for
everything this one does not touch.

## Scope

- **Code:** the diff of branch `claude/http-target` against `main` at `6a554e3`.
  New module `bridge.py` (the bridge: one HTTPS POST per JSON-RPC line, TLS context,
  answer handling, its own error answers); changes to `config.py` (`url`, `cafile`,
  `request_timeout`, `Target.kind`, a relative `cafile` resolved against the config
  file), `cli.py` (`server_argv`, the rendered headers in `HELLOGATE_HEADERS` for the
  bridge, `cache_fingerprint`, `check`), `lazy.py` (`fingerprint` takes extra files
  whose size and mtime count), `README.md`. Tests were read for context only.
- **Why a review:** `AGENTS.md` asks for one for a new subprocess, a new place a secret
  is formatted into a string and a change to `lazy.py`'s cache. This change does all
  three, and it is the first path on which hellogate itself sends a secret over the
  network.
- **Method:** static reading by an AI reviewer (Claude Code `/security-review`): one
  identification pass by a sub-agent with read-only access. False-positive filtering
  was planned for each candidate, but there were none to filter. The bridge's
  behaviour is covered by tests against a local HTTPS test server with throwaway
  certificates; no real secret and no real server were used.
- **Bar:** HIGH or MEDIUM findings with confidence at least 0.8; DoS, hardening
  wishes and theoretical races are out of scope, as in the earlier reviews.

## Threat model the code was measured against

Unchanged from the earlier reviews and the README. The questions for this change:
**does any new path let same-user code obtain a secret without a Windows Hello prompt
the user expects, let a gesture release more than its target's references, send a
secret to a server other than the configured one, or put a secret into argv, logs,
stdout/stderr or exception text?**

## Findings

None at or above the bar.

## Checked and dropped

| Candidate | Why dropped |
|---|---|
| A secret on the bridge's command line | The command line holds the URL, the `cafile` path and the timeout only. The rendered headers go in `HELLOGATE_HEADERS`, set last in `_child_env` (a `target.env` entry cannot override it), and the bridge removes the variable from its own environment at start. |
| Extra `exec` arguments swapping the URL or `cafile` (`exec t -- --url …`) | `server_argv` refuses any extra argument for an HTTP target. `cafile` is always an absolute path, so it cannot be read as an option. |
| TLS bypass | `SSLContext(PROTOCOL_TLS_CLIENT)` checks the host name and requires a certificate. Only `load_verify_locations(cafile)` is called; `load_default_certs` and `set_default_verify_paths` are not, so `SSL_CERT_FILE`, `SSL_CERT_DIR` and the Windows store play no part. SNI and the host name check use the configured host. |
| The token reaching another server | `http.client` follows no redirect and reads no proxy variables; a 3xx answer becomes the error `http`. `https://` is enforced when the config loads. |
| Header injection by the MCP client | `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` have fixed names and cannot replace `Authorization`. `putheader` refuses CR/LF in values. The request still goes only to the configured server. |
| A secret in exception text | A `ValueError` from `putheader` would quote the header value, but the bridge reports `type(e).__name__` only. TLS errors report `e.reason` only. Every other text of the bridge's own holds host, port, timeout or HTTP status. |
| A gesture releasing more than the target's references | An HTTP target may not have `secrets`, must have `headers` and cannot have a `command`, so only the header references are resolved. |
| The server breaking the stdout framing | Each answer is re-serialised with `json.dumps`, which escapes newlines. The configured server is trusted with the token anyway. |
| A planted module or interpreter | The bridge starts as `sys.executable -I -m hellogate.bridge`: no `PYTHONPATH`, no user site, not the current directory. |
| The lazy cache key without the interpreter | The cache holds no secret. Another `cafile` (path, size, mtime) gives another key. The cache is not authenticated, which the README already concedes. |
| `%VAR%` in `cafile`, `OPENSSL_CONF`, a replaced `cafile` | Each needs same-user control of hellogate's environment or files, the exposure the README already concedes for the config and `PATH`. The README now names the `cafile` among them. |
| A relative `cafile` planted in the client's directory | A relative `cafile` resolves against the config file's directory, never the current directory (tested). |
| One thread per line, answers up to 32 MiB | Resource use only; excluded. |

## Remark below the bar

The bridge's own error answers never hold a header value. A JSON answer of the server
is passed on as written, 4xx/5xx included, so a server that echoed the request headers
would show the token to the agent. That server is the configured one and holds the
token already; the README now says the guarantee covers the bridge's own errors only.

## Verified properties

- A request carries the configured headers, `Content-Type`, `Accept`, and for modern
  (2026-07-28+) requests `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` (base64
  form for non-ASCII); a legacy request carries none of the three (tests).
- A server whose certificate is not the `cafile` gets no request at all (test).
- Unreachable server, wrong certificate, 401 without JSON, redirect, SSE answer,
  oversized answer, timeout and a line that is not a JSON-RPC object each give an
  error answer with its `data.reason` and without the token (tests).
- Python's `ssl` accepts a self-signed `CA:FALSE` certificate as its trust anchor
  (test, with a throwaway certificate of that shape).
- The fingerprints of exec targets are unchanged by this release (compared against
  `main`), and an HTTP target's fingerprint does not change with the interpreter (test).

## For the next review

- `request_timeout` limits each step of a request (connect, send, each read), not the
  whole request; a server that trickles bytes can keep a request open longer. Only
  availability is affected.
- The header target kind (`hellogate headers`) is unchanged and still prints secrets
  on stdout for a `headersHelper`; a deployment that moves to an HTTP target may drop
  its header target.
