"""Unseal -> resolve -> hand over. Shared by the CLI and the library API."""
from __future__ import annotations

from collections.abc import Callable

from . import config as cfg
from . import sealed
from .errors import HellogateError

Resolver = Callable[[str, list[str]], dict[str, str]]


def _default_backend():
    from .hello import WindowsHello
    return WindowsHello()


def _default_resolver() -> Resolver:
    from .onepassword import resolve
    return resolve


def resolve_references(conf: cfg.Config, target: cfg.Target, backend=None,
                       resolver: Resolver | None = None) -> dict[str, str]:
    """One Windows Hello gesture, then every op:// reference of `target` resolved.

    The service account token exists in plaintext only inside this call: as a
    bytearray that is zeroed afterwards, and as the str copy the SDK requires,
    which Python cannot wipe and which is dropped on return.
    """
    backend = backend or _default_backend()
    resolver = resolver or _default_resolver()
    profile = conf.profile(target.profile)
    blob = sealed.read(profile.sealed)
    if blob.get("profile") != profile.name or blob.get("key_name") != profile.key_name:
        raise HellogateError(f"{profile.sealed} belongs to profile {blob.get('profile')!r}, "
                             f"key {blob.get('key_name')!r} - re-enroll {profile.name!r}")
    token_bytes = sealed.unseal(backend, blob, target.prompt)
    try:
        token = token_bytes.decode("utf-8")
        try:
            return resolver(token, target.references())
        finally:
            del token
    finally:
        token_bytes[:] = bytes(len(token_bytes))


def secret_env(target: cfg.Target, values: dict[str, str]) -> dict[str, str]:
    return {name: values[ref] for name, ref in target.secrets.items()}


def render_headers(target: cfg.Target, values: dict[str, str]) -> dict[str, str]:
    return {h: cfg.REF.sub(lambda m: values[m.group(1)], t) for h, t in target.headers.items()}


def resolve(target_name: str, config_path=None) -> dict[str, str]:
    """Library API: resolve a target's `secrets` table, one Hello gesture.

    Returns {ENV_NAME: value}. For Python programs that want the secrets
    in-process instead of through `hellogate exec`.
    """
    conf = cfg.load(config_path)
    target = conf.target(target_name)
    return secret_env(target, resolve_references(conf, target))
