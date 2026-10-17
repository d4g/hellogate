import os

import pytest


class FakeHello:
    """Stands in for Windows Hello: reversible 'wrapping', records every prompt."""

    def __init__(self):
        self.keys: dict[str, bytes] = {}
        self.prompts: list[str] = []

    def exists(self, key_name):
        return key_name in self.keys

    def create(self, key_name, prompt, overwrite=False):
        if key_name in self.keys and not overwrite:
            raise RuntimeError("exists")
        self.prompts.append(prompt)
        self.keys[key_name] = os.urandom(32)

    def _xor(self, key_name, data):
        k = self.keys[key_name]
        return bytes(b ^ k[i % len(k)] for i, b in enumerate(data))

    def encrypt(self, key_name, data):
        return self._xor(key_name, data)

    def decrypt(self, key_name, data, prompt):
        self.prompts.append(prompt)
        return bytearray(self._xor(key_name, data))

    def delete(self, key_name):
        del self.keys[key_name]


@pytest.fixture
def hello():
    return FakeHello()


@pytest.fixture
def write_config(tmp_path):
    def _write(text: str):
        p = tmp_path / "config.toml"
        p.write_text(text, encoding="utf-8")
        return p
    return _write


BASIC = """
[profiles.lab]
sealed = "lab.sealed"

[targets.server]
profile = "lab"
prompt  = "server: read token"
command = ["python", "-c", "pass"]
env     = { URL = "http://example" }
secrets = { TOKEN = "op://Vault/Item/password" }

[targets.web]
profile = "lab"
prompt  = "web: read token"
headers = { Authorization = "Bearer {op://Vault/Item/other}" }
"""
