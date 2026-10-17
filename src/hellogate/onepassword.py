"""Resolve op:// references with a 1Password service account, in-process.

Uses the official SDK (onepassword-sdk), which takes the token as an argument:
no `op` child process, no OP_SERVICE_ACCOUNT_TOKEN in any environment block.
"""
from __future__ import annotations

import asyncio

from . import __version__
from .errors import SecretSourceError

INTEGRATION = "hellogate"


async def _with_client(token: str, fn):
    from onepassword.client import Client

    try:
        client = await Client.authenticate(auth=token, integration_name=INTEGRATION,
                                           integration_version=__version__)
    except Exception as e:
        raise SecretSourceError(f"1Password service account sign-in failed: {e}") from None
    try:
        return await fn(client)
    finally:
        # SDK 0.4.1 attaches its release finalizer to the class, not the instance,
        # so it never fires on its own. Release the core client explicitly.
        fin = getattr(client, "_finalizer", None)
        if fin is not None:
            fin()


def resolve(token: str, references: list[str]) -> dict[str, str]:
    async def run(client):
        out = {}
        for ref in references:
            try:
                out[ref] = await client.secrets.resolve(ref)
            except Exception as e:
                raise SecretSourceError(f"cannot resolve {ref}: {e}") from None
        return out
    return asyncio.run(_with_client(token, run))


def vault_titles(token: str) -> list[str]:
    async def run(client):
        return sorted(v.title for v in await client.vaults.list())
    return asyncio.run(_with_client(token, run))
