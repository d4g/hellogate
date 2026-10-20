"""Lazy exec for MCP servers: no prompt until the server is actually used.

An MCP client starts every configured server when a session opens and asks
for its tool list at once, but most sessions never call a tool. A target with
`lazy = true` therefore does not start its command right away. hellogate
speaks the stdio transport itself (one JSON-RPC message per line) and answers
the handshake from a cache written by the previous run:

    initialize, notifications/initialized, ping,
    tools/list, resources/list, resources/templates/list, prompts/list
    (first page only - a request with a cursor is a real request)

The first message that is anything else - a tool call, a resource read - is
the moment of use: one Windows Hello gesture, the secrets are resolved, the
command starts, hellogate replays the client's own initialize to it, and from
then on every line is passed through unchanged in both directions.

The cache holds what the server said about itself (capabilities, instructions,
tool schemas), never a secret. It is keyed by a fingerprint of the command,
the executable and the non-secret environment, so a reinstall or a changed
DISABLED_TOOLS starts from scratch. After unlocking, hellogate asks the real
server for every list it served from the cache; if one differs, the cache is
rewritten and the client gets the matching list_changed notification.

Without a usable cache the first initialize unlocks immediately (and fills the
cache), behind the same grace-period check as plain exec.

A cancelled gesture fails the triggering request, and every request already
queued behind it, with a JSON-RPC error; the next request asks again.
"""
from __future__ import annotations

import hashlib
import json
import os
import queue
import subprocess
import sys
import threading
from collections.abc import Callable
from pathlib import Path

from . import __version__
from .errors import HelloCancelled, HellogateError

CACHED = ("tools/list", "resources/list", "resources/templates/list", "prompts/list")
LIST_CHANGED = {
    "tools/list": ("tools", "notifications/tools/list_changed"),
    "resources/list": ("resources", "notifications/resources/list_changed"),
    "resources/templates/list": ("resources", "notifications/resources/list_changed"),
    "prompts/list": ("prompts", "notifications/prompts/list_changed"),
}
OWN = "hellogate:"         # id prefix of requests hellogate sends itself
INIT_TIMEOUT = 120.0       # seconds the real server gets to answer the replayed initialize
ERR_UNLOCK = -32000        # JSON-RPC implementation-defined server error
_CHILD_EXIT = object()


def cache_path(target_name: str) -> Path:
    base = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "hellogate" / "cache"
    return base / f"{target_name}.json"


def fingerprint(argv: list[str], env: dict[str, str]) -> str:
    """What the server's self-description depends on, secrets excluded."""
    try:
        st = os.stat(argv[0])
        stamp = [st.st_size, st.st_mtime_ns]
    except OSError:
        stamp = None
    blob = json.dumps({"hellogate": __version__, "argv": argv, "exe": stamp,
                       "env": sorted(env.items())}, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()


def load_cache(path: Path, fp: str) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("fingerprint") != fp:
        return None
    entries = data.get("entries")
    if not isinstance(entries, dict) or not isinstance(entries.get("initialize"), dict):
        return None
    return entries


def save_cache(path: Path, fp: str, entries: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"fingerprint": fp, "entries": entries}), encoding="utf-8")
    os.replace(tmp, path)


def _say(msg: str) -> None:
    print(f"hellogate: {msg}", file=sys.stderr, flush=True)


def _is_request(msg: dict) -> bool:
    return "id" in msg and isinstance(msg.get("method"), str)


class LazyProxy:
    """One client connection on `inp`/`out`; the real server is started by `spawn`.

    unlock()      -> environment for the child (one gesture); raises HelloCancelled
    spawn(env)    -> Popen with stdin and stdout as pipes
    save(entries) -> persist the cache
    caller_present() -> grace-period check, used only when there is no cache
    """

    def __init__(self, inp, out, cache: dict | None, save: Callable[[dict], None],
                 unlock: Callable[[], dict], spawn: Callable[[dict], subprocess.Popen],
                 caller_present: Callable[[threading.Event], bool]) -> None:
        self.out = out
        self.cache = dict(cache) if cache else None
        self.entries = dict(cache or {})
        self.save = save
        self.unlock = unlock
        self.spawn = spawn
        self.caller_present = caller_present
        self.child: subprocess.Popen | None = None
        self.q: queue.Queue = queue.Queue()
        self.eof = threading.Event()
        self.write_lock = threading.Lock()
        self.child_lock = threading.Lock()
        self.init_params: dict | None = None
        self.pending: list[bytes] = []   # notifications that arrived before the child
        self.served: set[str] = set()    # list methods answered from the cache
        self.capture: dict = {}          # client request id -> cacheable method
        self.own: dict[str, dict] = {}
        self.own_ready = threading.Event()
        threading.Thread(target=self._read, args=(inp,), name="client-reader", daemon=True).start()

    # -- io ------------------------------------------------------------------
    def _read(self, inp) -> None:
        try:
            while line := inp.readline():
                self.q.put(line)
        except (OSError, ValueError):
            pass
        self.eof.set()
        self.q.put(None)

    def _emit(self, obj: dict) -> None:
        data = json.dumps(obj, separators=(",", ":")).encode() + b"\n"
        with self.write_lock:
            self.out.write(data)
            self.out.flush()

    def _reply(self, mid, result: dict) -> None:
        self._emit({"jsonrpc": "2.0", "id": mid, "result": result})

    def _error(self, mid, text: str) -> None:
        self._emit({"jsonrpc": "2.0", "id": mid, "error": {"code": ERR_UNLOCK, "message": text}})

    def _to_child(self, line: bytes) -> None:
        if not line.endswith(b"\n"):
            line += b"\n"
        with self.child_lock:
            self.child.stdin.write(line)
            self.child.stdin.flush()

    def _own(self, name: str, method: str, params: dict | None = None) -> None:
        msg = {"jsonrpc": "2.0", "id": OWN + name, "method": method}
        if params is not None:
            msg["params"] = params
        self._to_child(json.dumps(msg).encode())

    # -- main loop -----------------------------------------------------------
    def run(self) -> int:
        while True:
            line = self.q.get()
            if isinstance(line, tuple) and line[0] is _CHILD_EXIT:
                if line[1] is self.child:
                    return self.child.wait()
                continue  # a server given up on during unlock
            if line is None:
                if self.child:
                    try:
                        self.child.stdin.close()
                    except OSError:
                        pass
                    return self.child.wait()
                return 0
            if self.child:
                self._forward(line)
            elif self._before_child(line) == "gone":
                return 0

    def _forward(self, line: bytes) -> None:
        try:
            msg = json.loads(line)
        except ValueError:
            msg = None
        if isinstance(msg, dict) and _is_request(msg):
            m = msg["method"]
            if m == "initialize" or (m in CACHED and not (msg.get("params") or {}).get("cursor")):
                self.capture[msg["id"]] = m
        try:
            self._to_child(line)
        except OSError:
            pass  # child gone; the pump reports its exit

    def _before_child(self, line: bytes) -> str | None:
        try:
            msg = json.loads(line)
        except ValueError:
            msg = None
        if not isinstance(msg, dict):
            return self._start(line, None)
        method, mid = msg.get("method"), msg.get("id")
        params = msg.get("params") or {}

        if method == "initialize":
            self.init_params = params
            c = self.cache
            if c and c["initialize"].get("protocolVersion") == params.get("protocolVersion"):
                self._reply(mid, c["initialize"])
                return None
            if not self.caller_present(self.eof):
                _say("caller went away before the server was used - no prompt")
                return "gone"
            return self._start(line, msg, replay_init=False)
        if method == "notifications/initialized" and self.cache:
            return None
        if method == "ping" and _is_request(msg):
            self._reply(mid, {})
            return None
        if (method in CACHED and _is_request(msg) and not params.get("cursor")
                and self.cache and method in self.cache):
            self._reply(mid, self.cache[method])
            self.served.add(method)
            return None
        if not _is_request(msg):
            self.pending.append(line)  # e.g. notifications/cancelled; replayed to the child
            return None
        return self._start(line, msg)

    # -- unlocking -----------------------------------------------------------
    def _start(self, line: bytes, msg: dict | None, replay_init: bool = True) -> None:
        _say(f"first use ({(msg or {}).get('method') or 'unparsed message'}) - asking Windows Hello")
        try:
            env = self.unlock()
        except HelloCancelled as e:
            self._refuse(msg, f"hellogate: {e} - the server was not started; call again to retry")
            return None
        except HellogateError as e:
            self._refuse(msg, f"hellogate: {e}")
            return None
        try:
            self.child = self.spawn(env)
        finally:
            env.clear()
        self.own.clear()
        self.own_ready.clear()
        threading.Thread(target=self._pump, args=(self.child,), name="server-pump",
                         daemon=True).start()

        if not replay_init or self.init_params is None:
            # Eager path: the client's own initialize goes through.
            self._forward(line)
            for n in self.pending:
                self._forward(n)
            self.pending.clear()
            return None

        self._own("init", "initialize", self.init_params)
        if not self.own_ready.wait(INIT_TIMEOUT) or "result" not in self.own.get("init", {}):
            _say("the server did not answer the replayed initialize - stopped it")
            child, self.child = self.child, None
            child.kill()
            child.wait()
            if msg is not None and _is_request(msg):
                self._error(msg.get("id"), "hellogate: the server failed to initialize")
            return None
        self._to_child(b'{"jsonrpc":"2.0","method":"notifications/initialized"}')
        for n in self.pending:
            self._forward(n)
        self.pending.clear()
        self._forward(line)
        for m in sorted(self.served):
            self._own(m, m)
        return None

    def _refuse(self, msg: dict | None, text: str) -> None:
        _say(text.removeprefix("hellogate: "))
        if msg is not None and _is_request(msg):
            self._error(msg.get("id"), text)
        # Fail what is already queued, so one cancel is not followed by a prompt per call.
        held = []
        while True:
            try:
                held.append(self.q.get_nowait())
            except queue.Empty:
                break
        for line in held:
            if line is None:
                self.q.put(None)
                continue
            try:
                queued = json.loads(line)
            except ValueError:
                queued = None
            if isinstance(queued, dict) and _is_request(queued) and queued["method"] not in (
                    "ping", *CACHED):
                self._error(queued.get("id"), text)
            else:
                self.q.put(line)

    # -- server -> client ----------------------------------------------------
    def _pump(self, child: subprocess.Popen) -> None:
        try:
            for line in iter(child.stdout.readline, b""):
                try:
                    msg = json.loads(line)
                except ValueError:
                    msg = None
                if isinstance(msg, dict) and "method" not in msg and "id" in msg:
                    mid = msg["id"]
                    if isinstance(mid, str) and mid.startswith(OWN):
                        self._own_response(mid[len(OWN):], msg)
                        continue
                    method = self.capture.pop(mid, None)
                    if method and isinstance(msg.get("result"), dict):
                        self._store(method, msg["result"], notify=False)
                with self.write_lock:
                    self.out.write(line)
                    self.out.flush()
        except (OSError, ValueError):
            pass
        self.own_ready.set()
        self.q.put((_CHILD_EXIT, child))

    def _own_response(self, name: str, msg: dict) -> None:
        if name == "init":
            self.own["init"] = msg
            if isinstance(msg.get("result"), dict):
                self._store("initialize", msg["result"], notify=False)
            self.own_ready.set()
        elif name in CACHED and isinstance(msg.get("result"), dict):
            self._store(name, msg["result"], notify=True)

    def _store(self, method: str, result: dict, notify: bool) -> None:
        old = self.entries.get(method)
        self.entries[method] = result
        if old == result:
            return
        if "initialize" in self.entries:
            try:
                self.save(self.entries)
            except OSError as e:
                _say(f"could not write the cache: {e}")
        if notify and old is not None:
            cap, note = LIST_CHANGED[method]
            caps = (self.entries.get("initialize") or {}).get("capabilities") or {}
            if (caps.get(cap) or {}).get("listChanged"):
                self._emit({"jsonrpc": "2.0", "method": note})
            _say(f"{method} changed since the cached copy - cache updated")
