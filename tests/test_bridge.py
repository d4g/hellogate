"""The stdio-to-HTTP bridge, end to end, against a local HTTPS test server.

The bridge is started the way the unlock child starts it: this interpreter, isolated
mode, the rendered headers in its environment. No Windows Hello, no 1Password.
"""
import json
import ssl
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

DATA = Path(__file__).parent / "data"
TOKEN = "Bearer test-token-123"


class Recorder:
    def __init__(self):
        self.requests = []      # (headers dict, parsed body)
        self.paths = []
        self.lock = threading.Lock()
        self.respond = lambda msg, headers: (200, "application/json",
                                             json.dumps({"jsonrpc": "2.0", "id": msg.get("id"),
                                                         "result": {"echo": msg.get("method")}}))


@pytest.fixture
def server():
    rec = Recorder()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            msg = json.loads(body)
            headers = {k: v for k, v in self.headers.items()}
            with rec.lock:
                rec.requests.append((headers, msg))
                rec.paths.append(self.path)
            status, ctype, text = rec.respond(msg, headers)
            data = text.encode() if text is not None else b""
            self.send_response(status)
            if ctype:
                self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(DATA / "server-cert.pem", DATA / "server-key.pem")
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    rec.url = f"https://127.0.0.1:{httpd.server_address[1]}/mcp"
    yield rec
    httpd.shutdown()


def bridge_argv(url, cafile=DATA / "server-cert.pem", timeout=10):
    """The bridge's command line exactly as the unlock child builds it."""
    from hellogate import bridge
    from hellogate.config import Target
    return bridge.command(Target("t", "lab", "p", headers={"Authorization": "{op://v/i/f}"},
                                 url=url, cafile=str(cafile), request_timeout=float(timeout)))


def run_bridge(url, lines, cafile=DATA / "server-cert.pem", timeout=10, headers=None):
    env = {"HELLOGATE_HEADERS": json.dumps(headers or {"Authorization": TOKEN})}
    import os
    env.update({k: v for k, v in os.environ.items() if k in ("SYSTEMROOT", "PATH", "TEMP", "TMP")})
    proc = subprocess.run(
        bridge_argv(url, cafile, timeout),
        input="".join(json.dumps(m) + "\n" for m in lines), capture_output=True, text=True,
        env=env, timeout=60)
    out = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    return proc, out


def modern(id_, method, **params):
    params["_meta"] = {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}
    return {"jsonrpc": "2.0", "id": id_, "method": method, "params": params}


def test_a_request_line_becomes_one_post_with_token_and_mcp_headers(server):
    proc, out = run_bridge(server.url, [modern(1, "tools/call", name="box_list", arguments={})])

    assert proc.returncode == 0, proc.stderr
    assert out == [{"jsonrpc": "2.0", "id": 1, "result": {"echo": "tools/call"}}]
    (headers, msg), = server.requests
    assert msg["method"] == "tools/call"
    assert headers["Authorization"] == TOKEN
    assert headers["MCP-Protocol-Version"] == "2026-07-28"
    assert headers["Mcp-Method"] == "tools/call"
    assert headers["Mcp-Name"] == "box_list"
    assert headers["Content-Type"] == "application/json"
    assert headers["Accept"] == "application/json, text/event-stream"


def test_a_legacy_request_carries_no_mcp_headers(server):
    proc, out = run_bridge(server.url, [{"jsonrpc": "2.0", "id": 7, "method": "initialize",
                                         "params": {"protocolVersion": "2025-11-25"}}])

    assert out == [{"jsonrpc": "2.0", "id": 7, "result": {"echo": "initialize"}}]
    (headers, _), = server.requests
    assert headers["Authorization"] == TOKEN
    assert not {"MCP-Protocol-Version", "Mcp-Method", "Mcp-Name"} & set(headers)


def test_a_notification_is_sent_but_gets_no_line(server):
    server.respond = lambda msg, headers: (202, None, None)

    proc, out = run_bridge(server.url, [{"jsonrpc": "2.0", "method": "notifications/initialized"}])

    assert proc.returncode == 0
    assert out == []
    assert len(server.requests) == 1
    assert "Traceback" not in proc.stderr


def test_a_json_error_body_is_passed_on_unchanged_whatever_the_status(server):
    error = {"jsonrpc": "2.0", "id": 3, "error": {"code": -32020, "message": "HeaderMismatch"}}
    server.respond = lambda msg, headers: (400, "application/json", json.dumps(error))

    proc, out = run_bridge(server.url, [modern(3, "tools/list")])

    assert out == [error]


def bridge_error(out, id_):
    """The one answer, which must be the bridge's own error for id_; returns data.reason."""
    (answer,) = out
    assert answer["id"] == id_ and "result" not in answer
    assert "test-token-123" not in json.dumps(answer)
    return answer["error"]["data"]["reason"]


def free_port():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_an_unreachable_server_gives_an_error_for_the_request():
    proc, out = run_bridge(f"https://127.0.0.1:{free_port()}/mcp", [modern(4, "tools/call", name="x")])

    assert proc.returncode == 0
    assert bridge_error(out, 4) == "unreachable"


def test_a_server_with_another_certificate_is_refused(server):
    proc, out = run_bridge(server.url, [modern(5, "tools/list")], cafile=DATA / "other-cert.pem")

    assert bridge_error(out, 5) == "tls"
    assert server.requests == []  # the request, and its token, never left the bridge


def test_a_rejected_token_shows_as_unauthorized(server):
    server.respond = lambda msg, headers: (401, "text/plain", "unauthorized")

    proc, out = run_bridge(server.url, [modern(6, "tools/list")])

    assert bridge_error(out, 6) == "unauthorized"


def test_a_redirect_is_not_followed(server):
    def respond(msg, headers):
        return (302, "text/plain", "moved") if len(server.requests) == 1 else \
            (200, "application/json", json.dumps({"jsonrpc": "2.0", "id": 8, "result": {}}))
    server.respond = respond

    proc, out = run_bridge(server.url, [modern(8, "tools/list")])

    assert bridge_error(out, 8) == "http"
    assert len(server.requests) == 1


def test_an_event_stream_answer_is_refused_by_name(server):
    server.respond = lambda msg, headers: (200, "text/event-stream", "data: {}\n\n")

    proc, out = run_bridge(server.url, [modern(9, "tools/list")])

    assert bridge_error(out, 9) == "http"
    assert "event-stream" in out[0]["error"]["message"]


def test_an_answer_above_the_size_limit_fails_the_request(server):
    from hellogate.bridge import MAX_ANSWER
    big = json.dumps({"jsonrpc": "2.0", "id": 10, "result": {"pad": "x" * MAX_ANSWER}})
    server.respond = lambda msg, headers: (200, "application/json", big)

    proc, out = run_bridge(server.url, [modern(10, "tools/list")])

    assert bridge_error(out, 10) == "too-large"


def test_a_server_slower_than_the_request_timeout_gives_a_timeout_error(server):
    import time

    def respond(msg, headers):
        time.sleep(3)
        return 200, "application/json", json.dumps({"jsonrpc": "2.0", "id": 11, "result": {}})
    server.respond = respond

    proc, out = run_bridge(server.url, [modern(11, "tools/call", name="slow")], timeout=1)

    assert bridge_error(out, 11) == "timeout"


def test_a_slow_request_does_not_hold_up_a_quick_one_and_both_answer_after_eof(server):
    import time

    def respond(msg, headers):
        if msg["params"]["name"] == "slow":
            time.sleep(2)
        return 200, "application/json", json.dumps({"jsonrpc": "2.0", "id": msg["id"],
                                                    "result": {}})
    server.respond = respond

    # stdin ends right after the two lines: the slow answer still comes.
    proc, out = run_bridge(server.url, [modern(12, "tools/call", name="slow"),
                                        modern(13, "tools/call", name="quick")])

    assert [a["id"] for a in out] == [13, 12]


def test_a_tool_name_that_is_not_ascii_is_sent_base64_encoded(server):
    import base64
    proc, out = run_bridge(server.url, [modern(14, "tools/call", name="größe")])

    assert out[0]["result"] == {"echo": "tools/call"}
    (headers, _), = server.requests
    assert headers["Mcp-Name"] == "=?base64?" + base64.b64encode("größe".encode()).decode() + "?="


def test_the_query_of_the_url_is_kept(server):
    proc, out = run_bridge(server.url + "?tenant=a", [modern(15, "tools/list")])

    assert out[0]["id"] == 15
    assert server.paths == ["/mcp?tenant=a"]


def test_a_line_that_is_not_a_json_rpc_object_still_gets_an_answer(server):
    import os
    env = {"HELLOGATE_HEADERS": json.dumps({"Authorization": TOKEN})}
    env.update({k: v for k, v in os.environ.items() if k in ("SYSTEMROOT", "PATH", "TEMP", "TMP")})
    proc = subprocess.run(bridge_argv(server.url), input="not json\n[1, 2]\n", capture_output=True,
                          text=True, env=env, timeout=60)
    out = [json.loads(line) for line in proc.stdout.splitlines()]

    assert [a["id"] for a in out] == [None, None]
    assert {a["error"]["data"]["reason"] for a in out} == {"invalid"}
    assert server.requests == []
    assert "Traceback" not in proc.stderr
