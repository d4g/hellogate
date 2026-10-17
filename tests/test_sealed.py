import pytest

from hellogate import sealed
from hellogate.errors import SealedError


@pytest.fixture
def key(hello):
    hello.create("hellogate/profile/lab", "create")
    hello.prompts.clear()
    return "hellogate/profile/lab"


def test_roundtrip_prompts_once(hello, key, tmp_path):
    secret = b"ops_" + b"x" * 900  # longer than RSA alone could hold
    blob = sealed.seal(hello, "lab", key, secret)
    assert hello.prompts == []  # sealing needs only the public key
    path = tmp_path / "lab.sealed"
    sealed.write(path, blob)
    out = sealed.unseal(hello, sealed.read(path), "unlock lab")
    assert isinstance(out, bytearray) and bytes(out) == secret
    assert hello.prompts == ["unlock lab"]


def test_blob_bound_to_profile(hello, key):
    blob = sealed.seal(hello, "lab", key, b"secret")
    blob["profile"] = "other"
    with pytest.raises(SealedError, match="failed authentication"):
        sealed.unseal(hello, blob, "p")


def test_tampered_ciphertext(hello, key):
    blob = sealed.seal(hello, "lab", key, b"secret")
    blob["ciphertext"] = sealed._b64(b"\0" * 22)
    with pytest.raises(SealedError, match="failed authentication"):
        sealed.unseal(hello, blob, "p")


def test_unknown_format(hello):
    with pytest.raises(SealedError, match="unknown sealed format"):
        sealed.unseal(hello, {"format": "v0"}, "p")


def test_missing_file(tmp_path):
    with pytest.raises(SealedError, match="hellogate enroll"):
        sealed.read(tmp_path / "none.sealed")
