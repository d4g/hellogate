"""hellogate command line.

stdout belongs to the payload: the wrapped program's stdio for `exec` (an MCP
server speaks JSON-RPC on it) and the header JSON for `headers`. Everything
hellogate itself says goes to stderr.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import shutil
import subprocess
import sys
import threading
from pathlib import Path

from . import __version__, sealed, supervisor
from . import config as cfg
from .core import render_headers, resolve_references, secret_env
from .errors import HellogateError

# Never pass these on to a wrapped program.
SCRUB_ENV = ("OP_SERVICE_ACCOUNT_TOKEN", "OP_CONNECT_TOKEN", "OP_SESSION")


def say(msg: str) -> None:
    print(f"hellogate: {msg}", file=sys.stderr, flush=True)


def find_program(name: str) -> str | None:
    """Resolve a target's command without ever looking in the current directory.

    On Windows shutil.which searches the current directory before PATH, so a
    planted ha-mcp.cmd in whatever repository the MCP client starts in would be
    run with the secrets. Only absolute names and absolute PATH entries count.
    """
    if os.path.dirname(name):
        return shutil.which(name) if os.path.isabs(name) else None
    for d in os.environ.get("PATH", "").split(os.pathsep):
        if d and os.path.isabs(d):
            # A name with a directory part is checked there only, PATHEXT applied.
            exe = shutil.which(os.path.join(d, name))
            if exe:
                return exe
    return None


def _backend():
    from .hello import WindowsHello
    return WindowsHello()


def cmd_enroll(conf: cfg.Config, args) -> int:
    from .onepassword import vault_titles

    profile = conf.profile(args.profile)
    backend = _backend()
    if backend.exists(profile.key_name) and not args.force:
        raise HellogateError(f"profile {profile.name!r} is already enrolled - use --force to replace it")

    token = bytearray(getpass.getpass("1Password service account token (input hidden): ").strip().encode())
    try:
        if not token:
            raise HellogateError("no token entered")
        titles = vault_titles(token.decode())
        say(f"service account can read {len(titles)} vault(s): {', '.join(titles)}")
        say("check that this is exactly the set you intend this machine's agent to read")
        backend.create(profile.key_name, f"hellogate: create Windows Hello key for profile "
                                         f"'{profile.name}'", overwrite=args.force)
        sealed.write(profile.sealed, sealed.seal(backend, profile.name, profile.key_name, token))
    finally:
        token[:] = bytes(len(token))
    say(f"enrolled {profile.name!r}: key {profile.key_name}, sealed token at {profile.sealed}")
    return 0


def server_argv(target: cfg.Target, extra: list[str]) -> list[str]:
    """What runs as the target's server: its command, or for an HTTP target the bridge."""
    if target.kind == "http":
        if extra:
            raise HellogateError(f"target {target.name!r} has a url - it takes no extra arguments")
        from . import bridge
        return bridge.command(target)
    if target.kind != "exec":
        raise HellogateError(f"target {target.name!r} has no command or url")
    exe = find_program(target.command[0])
    if not exe:
        raise HellogateError(f"{target.command[0]!r} not found on PATH "
                             f"(the current directory and relative paths are never searched)")
    return [exe, *target.command[1:], *extra]


def cmd_exec(conf: cfg.Config, args) -> int:
    target = conf.target(args.target)
    argv = server_argv(target, args.args)

    from .caller import StdinRelay, still_there

    if args.unlock_child:
        # The supervising hellogate did the grace check and watches the deadline;
        # this process does the gesture and runs the target (lazy targets too).
        relay = StdinRelay()
        env = _child_env(conf, target)
        # stdout/stderr are inherited; stdin is relayed (see caller.py).
        proc = subprocess.Popen(argv, env=env, stdin=subprocess.PIPE)
        _bind(proc)  # first: if this process is ended from now on, the target goes with it
        env.clear()
        relay.attach(proc.stdin)
        supervisor.report(supervisor.UNLOCKED)
        return _wait(proc)

    if target.lazy:
        return _exec_lazy(conf, target, argv, args)

    relay = StdinRelay()  # starts reading at once; see caller.py
    present, why = still_there(target.grace, relay)
    if not present:
        say(f"{target.name}: caller went away during the {target.grace}s grace period "
            f"({why}) - no prompt")
        return 0
    # The unlock child inherits stdout/stderr; stdin is relayed so the grace check can see EOF.
    # Where the grace check counts EOF as "the caller left" (grace > 0), EOF during the
    # prompt does too. With grace = 0 stdin may close at once (a terminal), so it does not.
    abort = relay.eof if target.grace > 0 else None
    proc = _supervised(conf, target, "exec", args.args, abort, stdin=subprocess.PIPE)
    relay.attach(proc.stdin)
    return _wait(proc)


def _wait(proc: subprocess.Popen) -> int:
    while True:
        try:
            return proc.wait()
        except KeyboardInterrupt:
            continue  # the console delivers Ctrl+C to the child too; wait for it to exit


def _unlock_argv(conf: cfg.Config, cmd: str, target: str, extra: list[str]) -> list[str]:
    """hellogate itself as the unlock child: this interpreter by absolute path, isolated
    mode, the config by absolute path, list arguments only. Nothing is looked up in
    the current directory."""
    argv = [sys.executable, "-I", "-m", "hellogate", "--config", str(Path(conf.path).resolve()),
            cmd, "--unlock-child", target]
    return argv + ["--", *extra] if extra else argv


def _supervised(conf: cfg.Config, target: cfg.Target, cmd: str, extra: list[str],
                abort: threading.Event | None = None, **popen) -> subprocess.Popen:
    """Run the unlock child under target.prompt_timeout; return it once unlocked.

    Ends it if hellogate's own parent goes away meanwhile. Raises the outcomes
    of supervisor.start.
    """
    from .caller import parent_gone
    abort = abort or threading.Event()
    done = threading.Event()

    def watch_parent():
        while not done.wait(0.5):
            if parent_gone():
                abort.set()
                return

    threading.Thread(target=watch_parent, name="parent-watch", daemon=True).start()
    try:
        return supervisor.start(_unlock_argv(conf, cmd, target.name, extra),
                                deadline=target.prompt_timeout, abort=abort,
                                on_spawn=_bind, **popen)
    finally:
        done.set()


def cmd_status(conf: cfg.Config | None, args) -> int:
    """Who holds the Windows Hello prompt, and is a dialog process running. No prompt."""
    from .holder import status
    for line in status().splitlines():
        say(line)  # stderr, like every message of hellogate's own
    return 0


def _child_env(conf: cfg.Config, target: cfg.Target) -> dict[str, str]:
    """One gesture; the environment for the wrapped program, secrets included."""
    values = resolve_references(conf, target)
    env = {k: v for k, v in os.environ.items() if k not in SCRUB_ENV}
    # Plain (non-secret) values may reference the environment: %USERPROFILE%, $HOME.
    env.update({k: os.path.expandvars(v) for k, v in target.env.items()})
    env.update(secret_env(target, values))
    if target.kind == "http":
        from .bridge import HEADERS_ENV
        env[HEADERS_ENV] = json.dumps(render_headers(target, values))
    values.clear()
    return env


def _bind(proc: subprocess.Popen) -> None:
    from .winjob import bind_to_lifetime
    if not bind_to_lifetime(int(proc._handle)):
        say("warning: could not bind the child to hellogate's lifetime; "
            "it may outlive hellogate if hellogate is killed")


def cache_fingerprint(target: cfg.Target, argv: list[str]) -> str:
    """The lazy cache key: of the command for an exec target; for an HTTP target of the
    bridge's arguments and the certificate file, not of the interpreter that runs it."""
    from . import lazy
    if target.kind == "http":
        from . import bridge
        return lazy.fingerprint(bridge.identity(target), target.env, files=[target.cafile])
    return lazy.fingerprint(argv, target.env)


def _exec_lazy(conf: cfg.Config, target: cfg.Target, argv: list[str], args) -> int:
    from . import lazy
    from .caller import parent_gone

    fp = cache_fingerprint(target, argv)
    path = lazy.cache_path(target.name)

    def start(abort):
        proc = _supervised(conf, target, "exec", args.args, abort,
                           stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        say(f"{target.name}: unlocked on first use, server started")
        return proc

    def caller_present(eof):
        if target.grace <= 0:
            return True
        return not eof.wait(target.grace) and not parent_gone()

    proxy = lazy.LazyProxy(sys.stdin.buffer, sys.stdout.buffer, lazy.load_cache(path, fp),
                           lambda entries: lazy.save_cache(path, fp, entries),
                           start, caller_present)
    while True:
        try:
            return proxy.run()
        except KeyboardInterrupt:
            continue


def cmd_headers(conf: cfg.Config, args) -> int:
    target = conf.target(args.target)
    if not target.headers:
        raise HellogateError(f"target {target.name!r} has no headers")
    if not args.unlock_child:
        # The child writes the JSON onto the stdout it inherits: no secret passes through here.
        return _wait(_supervised(conf, target, "headers", []))
    values = resolve_references(conf, target)
    sys.stdout.write(json.dumps(render_headers(target, values)))
    sys.stdout.flush()
    values.clear()
    supervisor.report(supervisor.UNLOCKED)
    return 0


def cmd_check(conf: cfg.Config, args) -> int:
    """Validate config and enrolment without any prompt."""
    backend = _backend()
    ok = True
    for p in conf.profiles.values():
        key = backend.exists(p.key_name)
        blob = p.sealed.exists()
        ok &= key and blob
        say(f"profile {p.name}: key {'ok' if key else 'MISSING'}, "
            f"sealed {'ok' if blob else 'MISSING'} ({p.sealed})")
    for t in conf.targets.values():
        mode = f"{t.kind}, lazy" if t.lazy else t.kind
        where = ""
        if t.kind == "http":
            has_ca = Path(t.cafile).is_file()
            ok &= has_ca
            where = f", url {t.url}, cafile {t.cafile}{'' if has_ca else ' NOT FOUND'}"
        if t.command:
            exe = find_program(t.command[0])
            ok &= exe is not None
            where = f", command {exe or 'NOT FOUND: ' + t.command[0]}"
        say(f"target {t.name}: {mode}, profile {t.profile}, {len(t.references())} reference(s){where}")
    return 0 if ok else 1


def cmd_forget(conf: cfg.Config, args) -> int:
    profile = conf.profile(args.profile)
    backend = _backend()
    if backend.exists(profile.key_name):
        backend.delete(profile.key_name)
        say(f"deleted Windows Hello key {profile.key_name}")
    if profile.sealed.exists():
        profile.sealed.unlink()
        say(f"deleted {profile.sealed}")
    say("the service account itself still exists - revoke it in 1Password if it is no longer needed")
    return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hellogate", description=__doc__.splitlines()[0])
    p.add_argument("--version", action="version", version=f"hellogate {__version__}")
    p.add_argument("--config", help="config file (default: $HELLOGATE_CONFIG or "
                                    "%%APPDATA%%\\hellogate\\config.toml)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("enroll", help="seal a service account token under a new Windows Hello key")
    s.add_argument("profile")
    s.add_argument("--force", action="store_true", help="replace an existing enrolment")
    s.set_defaults(fn=cmd_enroll)

    s = sub.add_parser("exec", help="one gesture, then run the target's command with its secrets")
    s.add_argument("--unlock-child", action="store_true", help=argparse.SUPPRESS)
    s.add_argument("target")
    s.add_argument("args", nargs=argparse.REMAINDER, help="extra arguments after --")
    s.set_defaults(fn=cmd_exec)

    s = sub.add_parser("headers", help="one gesture, then print the target's headers as JSON")
    s.add_argument("--unlock-child", action="store_true", help=argparse.SUPPRESS)
    s.add_argument("target")
    s.set_defaults(fn=cmd_headers)

    s = sub.add_parser("status", help="show who holds the Windows Hello prompt (no prompt)")
    s.set_defaults(fn=cmd_status, no_config=True)

    s = sub.add_parser("check", help="validate config and enrolment (no prompt)")
    s.set_defaults(fn=cmd_check)

    s = sub.add_parser("forget", help="delete a profile's Windows Hello key and sealed token")
    s.add_argument("profile")
    s.set_defaults(fn=cmd_forget)
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if getattr(args, "args", None) and args.args[0] == "--":
        args.args = args.args[1:]
    if getattr(args, "unlock_child", False):
        supervisor.claim()  # take the state pipe before anything can start a process
    if getattr(args, "target", None):
        from . import holder
        holder.TARGET = args.target  # what the prompt holder record names
    try:
        conf = None if getattr(args, "no_config", False) else cfg.load(args.config)
        return args.fn(conf, args)
    except HellogateError as e:
        say(str(e))
        return e.exit_code


if __name__ == "__main__":
    sys.exit(main())
