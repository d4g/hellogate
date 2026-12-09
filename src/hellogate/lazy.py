"""Lazy exec for MCP servers: no prompt until the server is actually used.

An MCP client starts every configured server when a session opens and asks
what it offers at once, but most sessions never call a tool. A target with
`lazy = true` therefore does not start its command right away. hellogate
speaks the stdio transport itself (one JSON-RPC message per line) and answers
the opening exchange from a cache written by earlier runs.

Both protocol eras are handled:

- Modern (2026-07-28 and later; stateless). Every request carries its
  protocol version in `_meta`. hellogate answers `server/discover` and the
  first page of `tools/list`, `resources/list`, `resources/templates/list`
  and `prompts/list` from the cache, and acknowledges `subscriptions/listen`
  itself (only the list-changed types the cached capabilities advertise),
  holding the subscription until the server runs. After unlocking nothing is
  replayed: held subscriptions are forwarded and the server's duplicate
  acknowledgments swallowed.
- Legacy (2025-11-25 and earlier; `initialize` handshake). hellogate answers
  `initialize`, `notifications/initialized`, `ping` and the same list methods,
  and after unlocking replays the client's own `initialize` to the server.

Cache entries are keyed by protocol version and method. The first message
that is anything else - a tool call, a resource read - is the moment of use:
one Windows Hello gesture, the secrets are resolved, the command starts, and
from then on every line is passed through unchanged in both directions.

The cache holds what the server said about itself (capabilities,
instructions, tool schemas), never a secret. It is keyed by a fingerprint of
the command, the executable, the non-secret environment and a cache format
number, so a reinstall or a changed DISABLED_TOOLS starts from scratch, but a
hellogate update does not. After unlocking, hellogate asks
the real server for every list it served from the cache; if one differs, the
cache is rewritten and the client is told through the matching list_changed
notification (on its subscription, for modern clients).

Without a usable cache the opening message (`server/discover` or
`initialize`) unlocks immediately and the cache fills from the real answers,
behind the same grace-period check as plain exec.

A failed unlock (gesture cancelled, no gesture within the deadline, session
locked, caller gone) fails the triggering request, and every request already
queued behind it, with a JSON-RPC error whose `data.reason` names the outcome;
the next request asks again. While the unlock is pending, a
`notifications/cancelled` for the triggering request or the client's EOF
aborts it (supervisor.py ends the unlock child).
"""
from __future__ import annotations

import hashlib
import json
import os
import queue
import subprocess
import sys
import threading
from collections.abc import Callable, Sequence
from pathlib import Path

from .errors import HellogateError

# Part of the cache fingerprint instead of the hellogate version, so an update
# keeps every cache. Raise it when the cache layout changes, or when the way
# hellogate answers from the cache changes.
CACHE_FORMAT = 1

LISTS = ("tools/list", "resources/list", "resources/templates/list", "prompts/list")
DISCOVER = "server/discover"
LISTEN = "subscriptions/listen"
ACK = "notifications/subscriptions/acknowledged"
META_VERSION = "io.modelcontextprotocol/protocolVersion"
META_SUB = "io.modelcontextprotocol/subscriptionId"
# list method -> (capability, list-changed notification, subscriptions/listen filter key)
LIST_CHANGED = {
    "tools/list": ("tools", "notifications/tools/list_changed", "toolsListChanged"),
    "resources/list": ("resources", "notifications/resources/list_changed", "resourcesListChanged"),
    "resources/templates/list": ("resources", "notifications/resources/list_changed",
                                 "resourcesListChanged"),
    "prompts/list": ("prompts", "notifications/prompts/list_changed", "promptsListChanged"),
}
OWN = "hellogate:"         # id prefix of requests hellogate sends itself
INIT_TIMEOUT = 120.0       # seconds the real server gets to answer the replayed initialize
ERR_UNLOCK = -32000        # JSON-RPC implementation-defined server error
_CHILD_EXIT = object()


def cache_path(target_name: str) -> Path:
    base = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "hellogate" / "cache"
    return base / f"{target_name}.json"


def _stamp(path: str) -> list[int] | None:
    try:
        st = os.stat(path)
        return [st.st_size, st.st_mtime_ns]
    except OSError:
        return None


def fingerprint(argv: list[str], env: dict[str, str], files: Sequence[str] = ()) -> str:
    """What the server's self-description depends on, secrets excluded.

    `files` are further files whose size and mtime count, such as an HTTP
    target's certificate file.
    """
    parts = {"format": CACHE_FORMAT, "argv": argv, "exe": _stamp(argv[0]),
             "env": sorted(env.items())}
    if files:  # only then: the fingerprints of existing exec targets stay as they were
        parts["files"] = [[f, _stamp(f)] for f in files]
    blob = json.dumps(parts, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()


def load_cache(path: Path, fp: str) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("fingerprint") != fp:
        return None
    entries = data.get("entries")
    if not isinstance(entries, dict) or not entries:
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


def _key(version, method: str) -> str:
    return f"{version}|{method}"


class LazyProxy:
    """One client connection on `inp`/`out`; the real server is started by `spawn`.

    start(abort)  -> the running server, Popen with stdin and stdout as pipes (one
                     gesture, see supervisor.py); raises HellogateError, HelloCancelled
                     and its siblings; must give up soon after `abort` is set
    save(entries) -> persist the cache
    caller_present(eof) -> grace-period check, used only when there is no cache
    """

    def __init__(self, inp, out, cache: dict | None, save: Callable[[dict], None],
                 start: Callable[[threading.Event], subprocess.Popen],
                 caller_present: Callable[[threading.Event], bool]) -> None:
        self.out = out
        self.entries = dict(cache or {})
        self.save = save
        self.start = start
        self.abort: threading.Event | None = None  # set while an unlock is pending
        self.trigger = None                        # id of the request that started it
        self.caller_present = caller_present
        self.child: subprocess.Popen | None = None
        self.q: queue.Queue = queue.Queue()
        self.eof = threading.Event()
        self.write_lock = threading.Lock()
        self.child_lock = threading.Lock()
        self.init_params: dict | None = None  # legacy: the client's initialize params
        self.legacy_cached = False             # legacy: initialize answered from the cache
        self.pending: list[bytes] = []         # notifications that arrived before the child
        self.served: dict[str, dict] = {}      # cache key -> params of the request served
        self.held: dict = {}                   # modern: id -> subscriptions/listen line
        self.subs: dict = {}                   # modern: id -> acknowledged filter
        self.swallow_ack: set = set()          # server acks for subscriptions we acked
        self.capture: dict = {}                # client request id -> cache key
        self.own: dict[str, dict] = {}
        self.own_ready = threading.Event()
        threading.Thread(target=self._read, args=(inp,), name="client-reader", daemon=True).start()

    # -- io ------------------------------------------------------------------
    def _read(self, inp) -> None:
        try:
            while line := inp.readline():
                self._watch(line)
                self.q.put(line)
        except (OSError, ValueError):
            pass
        self.eof.set()
        if self.abort is not None:
            self.abort.set()
        self.q.put(None)

    def _watch(self, line: bytes) -> None:
        """Abort a pending unlock when the client cancels the request that started it."""
        abort = self.abort
        if abort is None or b"notifications/cancelled" not in line:
            return
        try:
            msg = json.loads(line)
        except ValueError:
            return
        if (isinstance(msg, dict) and msg.get("method") == "notifications/cancelled"
                and (msg.get("params") or {}).get("requestId") == self.trigger
                and self.trigger is not None):
            abort.set()

    def _emit(self, obj: dict) -> None:
        data = json.dumps(obj, separators=(",", ":")).encode() + b"\n"
        with self.write_lock:
            self.out.write(data)
            self.out.flush()

    def _reply(self, mid, result: dict) -> None:
        self._emit({"jsonrpc": "2.0", "id": mid, "result": result})

    def _error(self, mid, text: str, reason: str = "error") -> None:
        self._emit({"jsonrpc": "2.0", "id": mid,
                    "error": {"code": ERR_UNLOCK, "message": text, "data": {"reason": reason}}})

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

    def _version(self, params: dict):
        """(protocol version, modern?) of a request."""
        v = (params.get("_meta") or {}).get(META_VERSION)
        if v:
            return v, True
        return (self.init_params or {}).get("protocolVersion"), False

    def _cache_key(self, msg: dict) -> str | None:
        """Cache key of a cacheable request, else None."""
        method, params = msg.get("method"), msg.get("params") or {}
        if method == "initialize":
            return _key(params.get("protocolVersion"), method)
        if method == DISCOVER or (method in LISTS and not params.get("cursor")):
            return _key(self._version(params)[0], method)
        return None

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
            key = self._cache_key(msg)
            if key:
                self.capture[msg["id"]] = key
            if msg["method"] == LISTEN:
                self.subs[msg["id"]] = (msg.get("params") or {}).get("notifications") or {}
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
        request = _is_request(msg)

        if method == "initialize":
            self.init_params = params
            key = _key(params.get("protocolVersion"), method)
            if key in self.entries:
                self.legacy_cached = True
                self._reply(mid, self.entries[key])
                return None
            return self._open_uncached(line, msg)
        if method == "notifications/initialized" and self.legacy_cached:
            return None
        if method == "ping" and request:
            self._reply(mid, {})
            return None
        key = self._cache_key(msg) if request else None
        if key:
            if key in self.entries:
                self._reply(mid, self.entries[key])
                if method != DISCOVER:
                    self.served[key] = params
                return None
            if method == DISCOVER:
                return self._open_uncached(line, msg)
            return self._start(line, msg)
        if method == LISTEN and request and self._version(params)[1]:
            return self._hold_listen(line, msg)
        if method == "notifications/cancelled" and params.get("requestId") in self.held:
            rid = params["requestId"]
            del self.held[rid]
            self.subs.pop(rid, None)
            return None
        if not request:
            self.pending.append(line)  # replayed to the child
            return None
        return self._start(line, msg)

    def _open_uncached(self, line: bytes, msg: dict) -> str | None:
        """Opening message with nothing cached: unlock now, unless the caller already left."""
        if not self.caller_present(self.eof):
            _say("caller went away before the server was used - no prompt")
            return "gone"
        return self._start(line, msg)

    def _hold_listen(self, line: bytes, msg: dict) -> None:
        version = self._version(msg.get("params") or {})[0]
        caps = (self.entries.get(_key(version, DISCOVER)) or {}).get("capabilities") or {}
        wanted = (msg.get("params") or {}).get("notifications") or {}
        agreed = {}
        for cap, _, flag in LIST_CHANGED.values():
            if wanted.get(flag) and (caps.get(cap) or {}).get("listChanged"):
                agreed[flag] = True
        self.held[msg["id"]] = line
        self.subs[msg["id"]] = agreed
        self._emit({"jsonrpc": "2.0", "method": ACK,
                    "params": {"_meta": {META_SUB: msg["id"]}, "notifications": agreed}})
        return None

    # -- unlocking -----------------------------------------------------------
    def _start(self, line: bytes, msg: dict | None) -> None:
        _say(f"first use ({(msg or {}).get('method') or 'unparsed message'}) - asking Windows Hello")
        self.trigger = msg.get("id") if isinstance(msg, dict) and _is_request(msg) else None
        self.abort = abort = threading.Event()
        if self.eof.is_set():
            abort.set()
        try:
            self.child = self.start(abort)
        except HellogateError as e:
            suffix = " - the server was not started; call again to retry" if e.reason != "error" else ""
            self._refuse(msg, f"hellogate: {e}{suffix}", e.reason)
            return None
        finally:
            self.abort = None
            self.trigger = None
        self.own.clear()
        self.own_ready.clear()
        threading.Thread(target=self._pump, args=(self.child,), name="server-pump",
                         daemon=True).start()

        triggering_init = isinstance(msg, dict) and msg.get("method") == "initialize"
        if self.legacy_cached and not triggering_init:
            # Legacy client answered from the cache: the server has not been initialised.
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

        for sid, held_line in self.held.items():
            self.swallow_ack.add(sid)
            self._forward(held_line)
        self.held.clear()
        for n in self.pending:
            self._forward(n)
        self.pending.clear()
        self._forward(line)
        for key, params in sorted(self.served.items()):
            self._own(key, key.split("|", 1)[1], params or None)
        return None

    def _refuse(self, msg: dict | None, text: str, reason: str = "error") -> None:
        _say(text.removeprefix("hellogate: "))
        if msg is not None and _is_request(msg):
            self._error(msg.get("id"), text, reason)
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
            if (isinstance(queued, dict) and _is_request(queued)
                    and queued["method"] not in ("ping", LISTEN, "initialize", DISCOVER, *LISTS)):
                self._error(queued.get("id"), text, reason)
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
                if isinstance(msg, dict):
                    if "method" not in msg and "id" in msg:
                        mid = msg["id"]
                        if isinstance(mid, str) and mid.startswith(OWN):
                            self._own_response(mid[len(OWN):], msg)
                            continue
                        key = self.capture.pop(mid, None)
                        if key and isinstance(msg.get("result"), dict):
                            self._store(key, msg["result"], notify=False)
                    elif msg.get("method") == ACK:
                        sid = ((msg.get("params") or {}).get("_meta") or {}).get(META_SUB)
                        if sid in self.swallow_ack:
                            self.swallow_ack.discard(sid)
                            continue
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
                self._store(_key((self.init_params or {}).get("protocolVersion"), "initialize"),
                            msg["result"], notify=False)
            self.own_ready.set()
        elif "|" in name and isinstance(msg.get("result"), dict):
            self._store(name, msg["result"], notify=True)

    def _store(self, key: str, result: dict, notify: bool) -> None:
        old = self.entries.get(key)
        self.entries[key] = result
        if old == result:
            return
        try:
            self.save(self.entries)
        except OSError as e:
            _say(f"could not write the cache: {e}")
        if not (notify and old is not None):
            return
        method = key.split("|", 1)[1]
        cap, note, flag = LIST_CHANGED[method]
        _say(f"{method} changed since the cached copy - cache updated")
        if self.subs:  # modern: only on subscriptions that asked for it
            for sid, flt in self.subs.items():
                if flt.get(flag):
                    self._emit({"jsonrpc": "2.0", "method": note,
                                "params": {"_meta": {META_SUB: sid}}})
            return
        caps = (self.entries.get(_key((self.init_params or {}).get("protocolVersion"),
                                      "initialize")) or {}).get("capabilities") or {}
        if (caps.get(cap) or {}).get("listChanged"):
            self._emit({"jsonrpc": "2.0", "method": note})
