"""Sealed blob: a secret encrypted so that opening it needs a Windows Hello gesture.

Format (JSON, one file per profile):

    {"format": "hellogate-sealed-v1", "profile": ..., "key_name": ...,
     "wrapped_key": b64, "nonce": b64, "ciphertext": b64}

A random AES-256-GCM data key encrypts the secret; the data key itself is
encrypted ("wrapped") with the Hello key's public half. RSA alone cannot hold a
service account token — PKCS#1 v1.5 caps RSA-2048 at 245 bytes of plaintext.
Profile and key name are bound in as associated data, so a blob copied to a
different profile fails to open.
"""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
from typing import Protocol

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import SealedError

FORMAT = "hellogate-sealed-v1"


class KeyBackend(Protocol):
    def exists(self, key_name: str) -> bool: ...
    def create(self, key_name: str, prompt: str, overwrite: bool = False) -> None: ...
    def encrypt(self, key_name: str, data: bytes) -> bytes: ...
    def decrypt(self, key_name: str, data: bytes, prompt: str) -> bytearray: ...
    def delete(self, key_name: str) -> None: ...


def _aad(profile: str, key_name: str) -> bytes:
    return f"{FORMAT}|{profile}|{key_name}".encode()


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def seal(backend: KeyBackend, profile: str, key_name: str, secret: bytes | bytearray) -> dict:
    """Encrypt `secret` for `key_name`. Needs only the public key: no prompt."""
    data_key = bytearray(AESGCM.generate_key(bit_length=256))
    try:
        nonce = os.urandom(12)
        ciphertext = AESGCM(bytes(data_key)).encrypt(nonce, bytes(secret), _aad(profile, key_name))
        wrapped = backend.encrypt(key_name, bytes(data_key))
    finally:
        data_key[:] = bytes(len(data_key))
    return {"format": FORMAT, "profile": profile, "key_name": key_name,
            "wrapped_key": _b64(wrapped), "nonce": _b64(nonce), "ciphertext": _b64(ciphertext)}


def unseal(backend: KeyBackend, blob: dict, prompt: str) -> bytearray:
    """Decrypt a sealed blob. Asks for one Windows Hello gesture showing `prompt`.

    Returns a bytearray so the caller can zero it after use. Copies made by the
    AES implementation are immutable `bytes` and cannot be wiped — best effort.
    """
    if blob.get("format") != FORMAT:
        raise SealedError(f"unknown sealed format {blob.get('format')!r}")
    try:
        wrapped = base64.b64decode(blob["wrapped_key"])
        nonce = base64.b64decode(blob["nonce"])
        ciphertext = base64.b64decode(blob["ciphertext"])
        profile, key_name = blob["profile"], blob["key_name"]
    except (KeyError, ValueError) as e:
        raise SealedError(f"malformed sealed blob: {e}") from None

    data_key = backend.decrypt(key_name, wrapped, prompt)
    try:
        plain = AESGCM(bytes(data_key)).decrypt(nonce, ciphertext, _aad(profile, key_name))
    except Exception:
        raise SealedError("sealed blob failed authentication (tampered, or wrong key)") from None
    finally:
        data_key[:] = bytes(len(data_key))
    return bytearray(plain)


def write(path: Path, blob: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(blob, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def read(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise SealedError(f"no sealed token at {path} - run 'hellogate enroll'") from None
    except ValueError as e:
        raise SealedError(f"{path} is not valid JSON: {e}") from None
