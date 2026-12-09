"""stdio-to-HTTP bridge: the server of an HTTP target.

`hellogate exec` of a target with a `url` runs this module as the target's
command, so the lazy proxy, the supervisor and the job object treat it like
any MCP server. It reads one JSON-RPC message per line from stdin, sends each
as one HTTPS POST (on its own thread) and writes each answer as one line.

The rendered secret headers arrive in the environment variable
HELLOGATE_HEADERS (JSON), never on the command line.
"""
from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import ssl
import sys
import threading
from urllib.parse import urlsplit

HEADERS_ENV = "HELLOGATE_HEADERS"
ERR_BRIDGE = -32000  # JSON-RPC implementation-defined server error, as lazy.py uses
# The largest answer the bridge passes on. A broken server cannot fill memory beyond it.
MAX_ANSWER = 32 * 1024 * 1024
META_VERSION = "io.modelcontextprotocol/protocolVersion"


def identity(target) -> list[str]:
    """The bridge's module and arguments for an HTTP target, without the interpreter:
    what its lazy cache depends on. A new pin runs another python.exe, and that must
    not empty the cache."""
    return ["hellogate.bridge", "--url", target.url, "--cafile", target.cafile,
            "--timeout", f"{target.request_timeout:g}"]


def command(target) -> list[str]:
    """The bridge as an HTTP target's server: this interpreter by absolute path, isolated
    mode, list arguments only. No secret is on it; the headers go in HEADERS_ENV."""
    return [sys.executable, "-I", "-m", *identity(target)]


def _header_value(text: str) -> str:
    """Plain if printable ASCII, else the =?base64?...?= form of the 2026-07-28 transport."""
    if text.isascii() and text.isprintable():
        return text
    return "=?base64?" + base64.b64encode(text.encode("utf-8")).decode("ascii") + "?="


class Bridge:
    def __init__(self, url: str, cafile: str, timeout: float, headers: dict[str, str], out):
        parts = urlsplit(url)
        self.host, self.port = parts.hostname, parts.port or 443
        self.path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        self.timeout = timeout
        self.headers = headers
        self.out = out
        self.out_lock = threading.Lock()
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # hostname check, cert required
        self.ctx.load_verify_locations(cafile=cafile)       # this file only, no system store

    def request_headers(self, msg: dict) -> dict[str, str]:
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
             **self.headers}
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        if META_VERSION in meta:
            h["MCP-Protocol-Version"] = str(meta[META_VERSION])
            h["Mcp-Method"] = str(msg.get("method"))
            if msg.get("method") == "tools/call":
                h["Mcp-Name"] = _header_value(str(params.get("name")))
        return h

    def handle(self, line: bytes) -> None:
        try:
            msg = json.loads(line)
        except ValueError:
            msg = None
        if not isinstance(msg, dict):  # not one JSON-RPC object: nothing to send
            self.write(self.error({}, "invalid", "the line is not a JSON-RPC message object"))
            return
        try:
            got = self.post(line, msg)
        except ssl.SSLError as e:  # an OSError too: catch it first
            answer = self.error(msg, "tls", f"TLS check of {self.host} failed "
                                            f"({getattr(e, 'reason', None) or type(e).__name__})")
        except TimeoutError:  # an OSError too
            answer = self.error(msg, "timeout", f"no answer within {self.timeout:g}s")
        except OSError as e:
            answer = self.error(msg, "unreachable",
                                f"cannot reach {self.host}:{self.port} ({type(e).__name__})")
        except Exception as e:  # noqa: BLE001 - every request gets an answer, never a hang
            answer = self.error(msg, "error", f"the request failed ({type(e).__name__})")
        else:
            answer = self.answer(msg, *got)
        if "id" not in msg or answer is None:
            return  # a notification: the stdio transport expects no answer
        self.write(answer)

    def post(self, line: bytes, msg: dict) -> tuple[int, str, bytes]:
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout,
                                           context=self.ctx)
        try:
            conn.request("POST", self.path, body=line, headers=self.request_headers(msg))
            resp = conn.getresponse()
            return resp.status, resp.getheader("Content-Type", ""), resp.read(MAX_ANSWER + 1)
        finally:
            conn.close()

    def answer(self, msg: dict, status: int, ctype: str, body: bytes) -> dict | None:
        """What to write for an HTTP answer; None for nothing (a notification's 202)."""
        if len(body) > MAX_ANSWER:
            return self.error(msg, "too-large", f"the answer is larger than {MAX_ANSWER} bytes")
        media = ctype.split(";")[0].strip().lower()
        if body and media == "application/json":
            try:
                return json.loads(body)  # passed on whatever the status: errors come as JSON too
            except ValueError:
                return self.error(msg, "http", f"HTTP {status} with a body that is not JSON")
        if media == "text/event-stream":
            return self.error(msg, "http", "the server answered with text/event-stream (SSE), "
                                           "which the bridge does not support")
        if 200 <= status < 300 and not body:
            return None
        if status == 401:
            return self.error(msg, "unauthorized", "the server refused the token (HTTP 401)")
        return self.error(msg, "http", f"HTTP {status} without a JSON-RPC answer")

    @staticmethod
    def error(msg: dict, reason: str, text: str) -> dict:
        """The bridge's own answer for a request it could not complete. Never holds a header."""
        return {"jsonrpc": "2.0", "id": msg.get("id"),
                "error": {"code": ERR_BRIDGE, "message": f"hellogate bridge: {text}",
                          "data": {"reason": reason}}}

    def write(self, answer) -> None:
        data = (json.dumps(answer, separators=(",", ":")) + "\n").encode()
        with self.out_lock:
            self.out.write(data)
            self.out.flush()

    def run(self, inp) -> int:
        threads = []
        for line in inp:
            if not line.strip():
                continue
            t = threading.Thread(target=self.handle, args=(line,), daemon=True)
            t.start()
            threads.append(t)
        for t in threads:
            t.join()
        return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="hellogate.bridge")
    p.add_argument("--url", required=True)
    p.add_argument("--cafile", required=True)
    p.add_argument("--timeout", type=float, required=True)
    args = p.parse_args(argv)
    headers = json.loads(os.environ.pop(HEADERS_ENV, "{}"))
    return Bridge(args.url, args.cafile, args.timeout, headers, sys.stdout.buffer).run(sys.stdin.buffer)


if __name__ == "__main__":
    sys.exit(main())
