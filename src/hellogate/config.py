"""Configuration: profiles (one sealed service account token each) and targets.

    [profiles.<name>]
    key_name = "hellogate/profile/<name>"  # optional; Windows Hello key, '<domain>/<subdomain>/<name>'
    sealed   = "<path>"                     # optional; default %LOCALAPPDATA%\\hellogate\\<name>.sealed

    [targets.<name>]
    profile = "<profile>"
    prompt  = "text shown in the Windows Hello prompt"
    # exec targets:
    command = ["program", "arg", ...]
    env     = { NAME = "plain value", ... }       # optional, non-secret; %VAR% / $VAR expanded
    secrets = { NAME = "op://vault/item/field" }  # resolved per start
    grace   = 1.5                                 # exec: skip the prompt if the caller left by then
    lazy    = false                               # exec, MCP servers: unseal on first use (lazy.py)
    prompt_timeout = 90                           # seconds for the gesture, then give up (supervisor.py)
    # header targets (e.g. Claude Code headersHelper):
    headers = { Authorization = "Bearer {op://vault/item/field}" }
    # HTTP targets (an MCP server over HTTPS, reached through bridge.py):
    url     = "https://host/mcp"
    cafile  = "<path>"           # the one certificate file trusted; %VAR% / $VAR expanded,
                                 # relative to this file's directory
    headers = { ... }            # as above, sent with every request
    request_timeout = 1500       # seconds a request may wait for each step (connect, send,
                                 # each read of the answer); not a cap on the whole request
    # grace, lazy, prompt_timeout and env as for exec targets

Lookup order for the file: --config, then $HELLOGATE_CONFIG, then
%APPDATA%\\hellogate\\config.toml. Relative `sealed` paths resolve against the
config file's directory. The file holds references only, never secret values,
so it may be committed.
"""
from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .errors import ConfigError

REF = re.compile(r"\{(op://[^{}]+)\}")
# exec waits this long before prompting and skips the prompt if the caller has
# already gone (see caller.py). 0 disables the check.
DEFAULT_GRACE = 1.5
# Seconds a Windows Hello prompt may stay unanswered before hellogate gives up
# and ends the unlock child (see supervisor.py). Must be positive: there is no "wait forever".
DEFAULT_PROMPT_TIMEOUT = 90.0
# Seconds an HTTP target's request may wait for each step (connect, send, each read of
# the answer). Above the longest approval wait of the server this was built for (1400 s),
# so a request waiting for a human is not cut off. Not a cap on the whole request.
DEFAULT_REQUEST_TIMEOUT = 1500.0
NAME = re.compile(r"^[A-Za-z0-9_.-]+$")
KEY_NAME = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


@dataclass(frozen=True)
class Profile:
    name: str
    key_name: str
    sealed: Path


@dataclass(frozen=True)
class Target:
    name: str
    profile: str
    prompt: str
    command: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    secrets: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    grace: float = DEFAULT_GRACE
    lazy: bool = False
    prompt_timeout: float = DEFAULT_PROMPT_TIMEOUT
    url: str = ""
    cafile: str = ""
    request_timeout: float = DEFAULT_REQUEST_TIMEOUT

    @property
    def kind(self) -> str:
        """exec (a command), http (a url, served through bridge.py) or headers."""
        return "exec" if self.command else "http" if self.url else "headers"

    def references(self) -> list[str]:
        refs = list(self.secrets.values())
        for template in self.headers.values():
            refs += REF.findall(template)
        return list(dict.fromkeys(refs))  # dedupe, keep order


@dataclass(frozen=True)
class Config:
    path: Path
    profiles: dict[str, Profile]
    targets: dict[str, Target]

    def target(self, name: str) -> Target:
        try:
            return self.targets[name]
        except KeyError:
            raise ConfigError(f"no target {name!r} in {self.path} "
                              f"(have: {', '.join(sorted(self.targets)) or 'none'})") from None

    def profile(self, name: str) -> Profile:
        try:
            return self.profiles[name]
        except KeyError:
            raise ConfigError(f"no profile {name!r} in {self.path}") from None


def default_path() -> Path:
    if env := os.environ.get("HELLOGATE_CONFIG"):
        return Path(env)
    return Path(os.environ.get("APPDATA", Path.home())) / "hellogate" / "config.toml"


def default_sealed(profile: str) -> Path:
    base = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "hellogate"
    return base / f"{profile}.sealed"


def _str_map(raw, where: str) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict) or not all(isinstance(v, str) for v in raw.values()):
        raise ConfigError(f"{where} must be a table of strings")
    return dict(raw)


def _seconds(raw: dict, key: str, default: float, where: str) -> float:
    value = raw.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not value > 0:
        raise ConfigError(f"{where}.{key} must be a positive number of seconds")
    return float(value)


def _config_relative_path(config_path: Path, value: str) -> str:
    """%VAR% / $VAR expanded; a relative path against the config file's directory, never
    the current directory (that of the MCP client, where a file could be planted)."""
    if not value:
        return ""
    expanded = Path(os.path.expandvars(value))
    return str(expanded if expanded.is_absolute() else config_path.parent / expanded)


def load(path: Path | None = None) -> Config:
    path = Path(path) if path else default_path()
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ConfigError(f"config file not found: {path}") from None
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{path}: {e}") from None

    profiles: dict[str, Profile] = {}
    for name, raw in (data.get("profiles") or {}).items():
        if not NAME.match(name):
            raise ConfigError(f"profile name {name!r}: use letters, digits, . _ -")
        sealed = raw.get("sealed")
        sealed = (path.parent / sealed) if sealed and not Path(sealed).is_absolute() else \
            Path(sealed) if sealed else default_sealed(name)
        key_name = raw.get("key_name", f"hellogate/profile/{name}")
        # The Passport KSP rejects other shapes with NTE_INVALID_PARAMETER (0x80090027).
        if not KEY_NAME.match(key_name):
            raise ConfigError(f"profiles.{name}.key_name {key_name!r} must be "
                              "'<domain>/<subdomain>/<name>'")
        profiles[name] = Profile(name, key_name, sealed)

    targets: dict[str, Target] = {}
    for name, raw in (data.get("targets") or {}).items():
        where = f"targets.{name}"
        profile = raw.get("profile")
        if profile not in profiles:
            raise ConfigError(f"{where}.profile {profile!r} is not a defined profile")
        prompt = raw.get("prompt")
        if not isinstance(prompt, str) or not prompt.strip():
            raise ConfigError(f"{where}.prompt is required - it is what the Hello prompt shows")
        command = raw.get("command", [])
        if not isinstance(command, list) or not all(isinstance(c, str) for c in command):
            raise ConfigError(f"{where}.command must be a list of strings")
        grace = raw.get("grace", DEFAULT_GRACE)
        if isinstance(grace, bool) or not isinstance(grace, (int, float)) or not 0 <= grace <= 30:
            raise ConfigError(f"{where}.grace must be a number of seconds between 0 and 30")
        lazy = raw.get("lazy", False)
        if not isinstance(lazy, bool):
            raise ConfigError(f"{where}.lazy must be true or false")
        timeout = _seconds(raw, "prompt_timeout", DEFAULT_PROMPT_TIMEOUT, where)
        request_timeout = _seconds(raw, "request_timeout", DEFAULT_REQUEST_TIMEOUT, where)
        url = raw.get("url", "")
        cafile = raw.get("cafile", "")
        if not isinstance(url, str) or not isinstance(cafile, str):
            raise ConfigError(f"{where}.url and {where}.cafile must be strings")
        if url:
            if command:
                raise ConfigError(f"{where} has either a command or a url, not both")
            if not url.lower().startswith("https://"):
                raise ConfigError(f"{where}.url must be https:// - the headers carry secrets")
            if not cafile:
                raise ConfigError(f"{where}.cafile is required with a url - "
                                  "the one certificate file the bridge trusts")
            if not raw.get("headers"):
                raise ConfigError(f"{where} needs headers with a url - they carry its secrets")
            if raw.get("secrets"):
                raise ConfigError(f"{where}.secrets apply to a command; use headers with a url")
        elif cafile:
            raise ConfigError(f"{where}.cafile needs a url")
        t = Target(name, profile, prompt, tuple(command), _str_map(raw.get("env"), f"{where}.env"),
                   _str_map(raw.get("secrets"), f"{where}.secrets"),
                   _str_map(raw.get("headers"), f"{where}.headers"), float(grace), lazy,
                   timeout, url, _config_relative_path(path, cafile), request_timeout)
        if not t.command and not t.headers:
            raise ConfigError(f"{where} needs a command (for exec) or headers (for headers)")
        if t.lazy and not (t.command or t.url):
            raise ConfigError(f"{where}.lazy needs a command or a url - it applies to MCP servers")
        for env_name, ref in t.secrets.items():
            if not ref.startswith("op://"):
                raise ConfigError(f"{where}.secrets.{env_name} must be an op:// reference")
            if env_name in t.env:
                raise ConfigError(f"{where}: {env_name} is both in env and secrets")
        for h, template in t.headers.items():
            if not REF.search(template):
                raise ConfigError(f"{where}.headers.{h} contains no {{op://...}} reference")
        if not t.references():
            raise ConfigError(f"{where} references no secrets")
        targets[name] = t

    return Config(path, profiles, targets)
