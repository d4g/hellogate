import pytest

from hellogate import config as cfg
from hellogate import sealed
from hellogate.core import render_headers, resolve_references, secret_env
from hellogate.errors import HellogateError

from .conftest import BASIC

SA_TOKEN = b"ops_fake_service_account_token"
VALUES = {"op://Vault/Item/password": "ha-token-1", "op://Vault/Item/other": "ha-token-2"}


@pytest.fixture
def enrolled(hello, write_config):
    conf = cfg.load(write_config(BASIC))
    p = conf.profile("lab")
    hello.create(p.key_name, "create")
    sealed.write(p.sealed, sealed.seal(hello, p.name, p.key_name, SA_TOKEN))
    hello.prompts.clear()
    return conf


def fake_resolver(calls):
    def resolve(token, refs):
        calls.append((token, list(refs)))
        return {r: VALUES[r] for r in refs}
    return resolve


def test_exec_target_resolves_with_target_prompt(enrolled, hello):
    calls = []
    target = enrolled.target("server")
    values = resolve_references(enrolled, target, backend=hello, resolver=fake_resolver(calls))
    assert hello.prompts == ["server: read token"]
    assert calls == [(SA_TOKEN.decode(), ["op://Vault/Item/password"])]
    assert secret_env(target, values) == {"TOKEN": "ha-token-1"}


def test_header_target_renders(enrolled, hello):
    target = enrolled.target("web")
    values = resolve_references(enrolled, target, backend=hello, resolver=fake_resolver([]))
    assert render_headers(target, values) == {"Authorization": "Bearer ha-token-2"}


def test_sealed_file_of_other_profile_is_rejected(enrolled, hello):
    p = enrolled.profile("lab")
    blob = sealed.read(p.sealed)
    blob["key_name"] = "hellogate/profile/other"
    sealed.write(p.sealed, blob)
    with pytest.raises(HellogateError, match="re-enroll"):
        resolve_references(enrolled, enrolled.target("server"), backend=hello,
                           resolver=fake_resolver([]))
    assert hello.prompts == []  # rejected before any prompt
