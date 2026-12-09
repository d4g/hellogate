"""Lazy MCP exec against a fake server in a real subprocess; Hello and 1Password are stubs."""
import json
import os
import queue
import subprocess
import sys
import threading
import time

import pytest

from hellogate import lazy
from hellogate.errors import CallerCancelled, HelloCancelled, PromptBusy, PromptTimeout, SessionLocked

FAKE_SERVER = r'''
import json, os, sys
ready = False
for line in sys.stdin:
    msg = json.loads(line)
    m, mid = msg.get("method"), msg.get("id")
    modern = bool(((msg.get("params") or {}).get("_meta") or {}).get("io.modelcontextprotocol/protocolVersion"))
    def reply(result=None, error=None):
        out = {"jsonrpc": "2.0", "id": mid}
        out.update({"error": error} if error else {"result": result})
        sys.stdout.write(json.dumps(out) + "\n"); sys.stdout.flush()
    if m == "initialize":
        reply({"protocolVersion": msg["params"]["protocolVersion"],
               "capabilities": {"tools": {"listChanged": True}},
               "serverInfo": {"name": "fake", "version": "1"}, "instructions": "be nice"})
    elif m == "server/discover":
        reply({"resultType": "complete", "supportedVersions": ["2026-07-28"],
               "capabilities": {"tools": {"listChanged": True}}, "instructions": "be nice"})
    elif m == "subscriptions/listen":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/subscriptions/acknowledged",
            "params": {"_meta": {"io.modelcontextprotocol/subscriptionId": mid},
                       "notifications": msg["params"].get("notifications", {})}}) + "\n")
        sys.stdout.flush()
    elif m == "notifications/initialized":
        ready = True
    elif not ready and not modern:
        reply(error={"code": -32002, "message": "not initialized"})
    elif m == "tools/list":
        reply({**({"resultType": "complete"} if modern else {}),
               "tools": [{"name": os.environ["TOOL"]}]})
    elif m == "tools/call":
        reply({"content": [{"type": "text", "text": os.environ["TOKEN"]}]})
'''

INIT_PARAMS = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t"}}


def msg(mid, method, params=None):
    m = {"jsonrpc": "2.0", "method": method}
    if mid is not None:
        m["id"] = mid
    if params is not None:
        m["params"] = params
    return (json.dumps(m) + "\n").encode()


class Out:
    def __init__(self):
        self.q: queue.Queue = queue.Queue()

    def write(self, data):
        for line in data.splitlines():
            self.q.put(json.loads(line))

    def flush(self):
        pass

    def next(self, timeout=10):
        return self.q.get(timeout=timeout)

    def empty_for(self, seconds):
        try:
            self.q.get(timeout=seconds)
            return False
        except queue.Empty:
            return True


class Harness:
    def __init__(self, tmp_path, cache=None, tool="t1", unlock_errors=(), grace_ok=True):
        r, w = os.pipe()
        self.client = os.fdopen(w, "wb", buffering=0)
        self.out = Out()
        self.unlocks = 0
        self.saved = []
        self.errors = list(unlock_errors)
        script = tmp_path / "fake_server.py"
        script.write_text(FAKE_SERVER, encoding="utf-8")

        self.aborts: list[threading.Event] = []

        def start(abort):
            """Stands in for the supervisor: an error, a wait for the caller to give up, or the server."""
            self.unlocks += 1
            self.aborts.append(abort)
            if self.errors:
                err = self.errors.pop(0)
                if err == "pending":  # the gesture never comes; only the caller giving up ends it
                    if not abort.wait(10):
                        raise AssertionError("abort was never set")
                    raise CallerCancelled("the caller gave up")
                raise err
            return subprocess.Popen([sys.executable, str(script)],
                                    env={**os.environ, "TOKEN": "s3cret", "TOOL": tool},
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE)

        self.proxy = lazy.LazyProxy(os.fdopen(r, "rb"), self.out, cache,
                                    lambda e: self.saved.append(json.loads(json.dumps(e))),
                                    start, lambda eof: grace_ok and not eof.wait(0.3))
        self.rc = None
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        self.rc = self.proxy.run()

    def send(self, data):
        self.client.write(data)

    def close(self):
        self.client.close()
        self.thread.join(10)
        return self.rc


CACHE = {
    "2025-06-18|initialize": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {"listChanged": True}},
                   "serverInfo": {"name": "fake", "version": "1"}, "instructions": "be nice"},
    "2025-06-18|tools/list": {"tools": [{"name": "t1"}]},
}


def handshake(h):
    h.send(msg(1, "initialize", INIT_PARAMS))
    assert h.out.next()["result"]["instructions"] == "be nice"
    h.send(msg(None, "notifications/initialized"))
    h.send(msg(2, "tools/list"))
    assert h.out.next() == {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "t1"}]}}


def test_handshake_from_cache_needs_no_unlock(tmp_path):
    h = Harness(tmp_path, cache=CACHE)
    handshake(h)
    h.send(msg(3, "ping"))
    assert h.out.next()["result"] == {}
    assert h.close() == 0
    assert h.unlocks == 0 and h.proxy.child is None


def test_first_tool_call_unlocks_once_and_replays_initialize(tmp_path):
    h = Harness(tmp_path, cache=CACHE)
    handshake(h)
    h.send(msg(3, "tools/call", {"name": "t1"}))
    r = h.out.next()
    assert r["id"] == 3 and r["result"]["content"][0]["text"] == "s3cret"
    h.send(msg(4, "tools/call", {"name": "t1"}))
    assert h.out.next()["id"] == 4
    assert h.out.empty_for(0.5)  # no stray responses to hellogate's own requests
    h.close()
    assert h.unlocks == 1


def test_without_cache_initialize_unlocks_and_fills_the_cache(tmp_path):
    h = Harness(tmp_path, cache=None)
    h.send(msg(1, "initialize", INIT_PARAMS))
    assert h.out.next()["result"]["serverInfo"]["name"] == "fake"
    h.send(msg(None, "notifications/initialized"))
    h.send(msg(2, "tools/list"))
    assert h.out.next()["result"] == {"tools": [{"name": "t1"}]}
    h.close()
    assert h.unlocks == 1
    assert set(h.saved[-1]) == {"2025-06-18|initialize", "2025-06-18|tools/list"}


def test_caller_that_leaves_without_cache_gets_no_prompt(tmp_path):
    h = Harness(tmp_path, cache=None)
    h.send(msg(1, "initialize", INIT_PARAMS))
    assert h.close() == 0
    assert h.unlocks == 0


def test_cancelled_gesture_fails_the_call_and_the_next_one_asks_again(tmp_path):
    h = Harness(tmp_path, cache=CACHE, unlock_errors=[HelloCancelled("Windows Hello prompt cancelled")])
    handshake(h)
    h.send(msg(3, "tools/call", {"name": "t1"}))
    err = h.out.next()
    assert err["id"] == 3 and err["error"]["code"] == lazy.ERR_UNLOCK
    assert "cancelled" in err["error"]["message"]
    h.send(msg(4, "tools/call", {"name": "t1"}))
    assert h.out.next()["result"]["content"][0]["text"] == "s3cret"
    h.close()
    assert h.unlocks == 2


@pytest.mark.parametrize("error, reason, words", [
    (HelloCancelled("Windows Hello prompt was cancelled"), "cancelled", "cancelled"),
    (PromptTimeout("no Windows Hello gesture within 90s"), "timeout", "90s"),
    (SessionLocked("the Windows session is locked"), "locked", "locked"),
    (PromptBusy("another Windows Hello prompt is pending, held by x"), "busy", "held by x"),
])
def test_failed_unlock_fails_the_call_and_the_queue_with_its_reason(tmp_path, error, reason, words):
    h = Harness(tmp_path, cache=CACHE, unlock_errors=[error])
    handshake(h)
    h.send(msg(3, "tools/call", {"name": "t1"}) + msg(4, "tools/call", {"name": "t1"}))
    errs = {e["id"]: e["error"] for e in (h.out.next(), h.out.next())}
    assert set(errs) == {3, 4}
    for e in errs.values():
        assert e["code"] == lazy.ERR_UNLOCK and e["data"]["reason"] == reason and words in e["message"]
    h.send(msg(5, "tools/call", {"name": "t1"}))
    assert h.out.next()["result"]["content"][0]["text"] == "s3cret"
    h.close()
    assert h.unlocks == 2


def test_cancel_of_the_triggering_call_aborts_the_pending_unlock(tmp_path):
    h = Harness(tmp_path, cache=CACHE, unlock_errors=["pending"])
    handshake(h)
    h.send(msg(3, "tools/call", {"name": "t1"}))
    assert h.out.empty_for(0.3)  # still waiting for the gesture
    h.send(msg(None, "notifications/cancelled", {"requestId": 3}))
    err = h.out.next()
    assert err["id"] == 3 and err["error"]["data"]["reason"] == "caller"
    h.send(msg(4, "tools/call", {"name": "t1"}))
    assert h.out.next()["result"]["content"][0]["text"] == "s3cret"
    h.close()
    assert h.unlocks == 2


def test_cancel_of_another_call_does_not_abort_the_unlock(tmp_path):
    h = Harness(tmp_path, cache=CACHE, unlock_errors=["pending"])
    handshake(h)
    h.send(msg(3, "tools/call", {"name": "t1"}))
    h.send(msg(None, "notifications/cancelled", {"requestId": 99}))
    time.sleep(0.3)
    assert not h.aborts[0].is_set()
    h.client.close()  # EOF ends it
    h.thread.join(10)


def test_caller_leaving_aborts_the_pending_unlock(tmp_path):
    h = Harness(tmp_path, cache=CACHE, unlock_errors=["pending"])
    handshake(h)
    h.send(msg(3, "tools/call", {"name": "t1"}))
    assert h.out.empty_for(0.3)
    assert h.close() == 0
    assert h.aborts[0].is_set()


def test_stale_tool_list_is_refreshed_and_announced(tmp_path):
    h = Harness(tmp_path, cache=CACHE, tool="t2")
    handshake(h)  # served t1 from the cache
    h.send(msg(3, "tools/call", {"name": "t1"}))
    got = [h.out.next(), h.out.next()]
    assert {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"} in got
    h.close()
    assert h.saved[-1]["2025-06-18|tools/list"] == {"tools": [{"name": "t2"}]}


def test_protocol_version_mismatch_falls_back_to_the_real_server(tmp_path):
    h = Harness(tmp_path, cache=CACHE)
    h.send(msg(1, "initialize", {**INIT_PARAMS, "protocolVersion": "2099-01-01"}))
    assert h.out.next()["result"]["protocolVersion"] == "2099-01-01"
    h.close()
    assert h.unlocks == 1


def test_cache_round_trip_and_fingerprint(tmp_path):
    p = tmp_path / "c" / "x.json"
    fp = lazy.fingerprint([sys.executable, "-m", "x"], {"A": "1"})
    lazy.save_cache(p, fp, CACHE)
    assert lazy.load_cache(p, fp) == CACHE
    assert lazy.load_cache(p, lazy.fingerprint([sys.executable, "-m", "x"], {"A": "2"})) is None
    p.write_text("not json", encoding="utf-8")
    assert lazy.load_cache(p, fp) is None


def test_cache_survives_a_hellogate_update_but_not_a_format_change(tmp_path, monkeypatch):
    p = tmp_path / "x.json"
    argv, env = [sys.executable, "-m", "x"], {"A": "1"}
    lazy.save_cache(p, lazy.fingerprint(argv, env), CACHE)
    import hellogate
    monkeypatch.setattr(hellogate, "__version__", "99.0.0")
    assert lazy.load_cache(p, lazy.fingerprint(argv, env)) == CACHE
    monkeypatch.setattr(lazy, "CACHE_FORMAT", lazy.CACHE_FORMAT + 1)
    assert lazy.load_cache(p, lazy.fingerprint(argv, env)) is None


@pytest.mark.parametrize("raw,ok", [("true", True), ("false", True), ('"yes"', False)])
def test_lazy_config_value(write_config, raw, ok):
    from hellogate import config as cfg
    from hellogate.errors import ConfigError
    text = f"""
[profiles.lab]
[targets.s]
profile = "lab"
prompt = "p"
command = ["x"]
secrets = {{ T = "op://V/I/f" }}
lazy = {raw}
"""
    if ok:
        assert cfg.load(write_config(text)).target("s").lazy is (raw == "true")
    else:
        with pytest.raises(ConfigError):
            cfg.load(write_config(text))


# -- modern protocol (2026-07-28): no handshake, version in _meta ------------

V = "2026-07-28"
META = {"_meta": {"io.modelcontextprotocol/protocolVersion": V,
                  "io.modelcontextprotocol/clientCapabilities": {}}}
MODERN_CACHE = {
    f"{V}|server/discover": {"resultType": "complete", "supportedVersions": [V],
                             "capabilities": {"tools": {"listChanged": True}},
                             "instructions": "be nice"},
    f"{V}|tools/list": {"resultType": "complete", "tools": [{"name": "t1"}]},
}


def modern_open(h):
    h.send(msg("d", "server/discover", META))
    assert h.out.next()["result"]["instructions"] == "be nice"
    h.send(msg("l", "tools/list", META))
    assert h.out.next()["result"]["tools"] == [{"name": "t1"}]
    h.send(msg("s", "subscriptions/listen",
               {**META, "notifications": {"toolsListChanged": True, "promptsListChanged": True}}))
    ack = h.out.next()
    assert ack["method"] == "notifications/subscriptions/acknowledged"
    assert ack["params"] == {"_meta": {"io.modelcontextprotocol/subscriptionId": "s"},
                             "notifications": {"toolsListChanged": True}}  # prompts not offered


def test_modern_opening_from_cache_needs_no_unlock(tmp_path):
    h = Harness(tmp_path, cache=MODERN_CACHE)
    modern_open(h)
    assert h.close() == 0
    assert h.unlocks == 0


def test_modern_tool_call_unlocks_without_replay_and_swallows_the_second_ack(tmp_path):
    h = Harness(tmp_path, cache=MODERN_CACHE)
    modern_open(h)
    h.send(msg("c1", "tools/call", {**META, "name": "t1"}))
    r = h.out.next()
    assert r["id"] == "c1" and r["result"]["content"][0]["text"] == "s3cret"
    assert h.out.empty_for(0.5)  # no second acknowledgment, no own responses
    h.close()
    assert h.unlocks == 1


def test_modern_stale_list_notifies_on_the_subscription(tmp_path):
    h = Harness(tmp_path, cache=MODERN_CACHE, tool="t2")
    modern_open(h)
    h.send(msg("c1", "tools/call", {**META, "name": "t1"}))
    got = [h.out.next(), h.out.next()]
    assert {"jsonrpc": "2.0", "method": "notifications/tools/list_changed",
            "params": {"_meta": {"io.modelcontextprotocol/subscriptionId": "s"}}} in got
    h.close()
    assert h.saved[-1][f"{V}|tools/list"]["tools"] == [{"name": "t2"}]


def test_modern_without_cache_discover_unlocks_and_fills_the_cache(tmp_path):
    h = Harness(tmp_path, cache=None)
    h.send(msg("d", "server/discover", META))
    assert h.out.next()["result"]["supportedVersions"] == [V]
    h.send(msg("l", "tools/list", META))
    assert h.out.next()["result"]["tools"] == [{"name": "t1"}]
    h.close()
    assert h.unlocks == 1
    assert set(h.saved[-1]) == {f"{V}|server/discover", f"{V}|tools/list"}


def test_modern_cancelled_listen_is_not_forwarded(tmp_path):
    h = Harness(tmp_path, cache=MODERN_CACHE)
    modern_open(h)
    h.send(msg(None, "notifications/cancelled", {"requestId": "s"}))
    h.send(msg("c1", "tools/call", {**META, "name": "t1"}))
    assert h.out.next()["id"] == "c1"
    assert h.out.empty_for(0.5)
    h.close()


def test_http_target_cache_depends_on_url_certificate_and_request_timeout(tmp_path):
    import dataclasses
    import os
    from hellogate.config import Target
    pem = tmp_path / "api.pem"
    pem.write_text("one")
    t = Target("api", "lab", "p", headers={"H": "{op://v/i/f}"}, url="https://a.example/mcp",
               cafile=str(pem))

    def fp(target):
        from hellogate import cli
        return cli.cache_fingerprint(target, cli.server_argv(target, []))

    first = fp(t)
    assert fp(t) == first
    assert fp(dataclasses.replace(t, url="https://b.example/mcp")) != first
    assert fp(dataclasses.replace(t, request_timeout=60.0)) != first
    pem.write_text("two, longer")
    os.utime(pem, ns=(1, 1))
    assert fp(t) != first


def test_http_target_cache_survives_a_new_interpreter(tmp_path, monkeypatch):
    """A new pin runs hellogate from another environment: another python.exe."""
    from hellogate import cli
    from hellogate.config import Target
    pem = tmp_path / "api.pem"
    pem.write_text("one")
    t = Target("api", "lab", "p", headers={"H": "{op://v/i/f}"}, url="https://a.example/mcp",
               cafile=str(pem))
    first = cli.cache_fingerprint(t, cli.server_argv(t, []))
    other = tmp_path / "other-env" / "python.exe"
    other.parent.mkdir()
    other.write_bytes(b"not the same interpreter")
    monkeypatch.setattr(sys, "executable", str(other))
    assert cli.cache_fingerprint(t, cli.server_argv(t, [])) == first
