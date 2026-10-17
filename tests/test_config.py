import pytest

from hellogate import config as cfg
from hellogate.errors import ConfigError

from .conftest import BASIC


def test_basic_config(write_config):
    path = write_config(BASIC)
    conf = cfg.load(path)
    assert conf.profiles["lab"].key_name == "hellogate/profile/lab"
    assert conf.profiles["lab"].sealed == path.parent / "lab.sealed"
    server = conf.target("server")
    assert server.command == ("python", "-c", "pass")
    assert server.references() == ["op://Vault/Item/password"]
    assert conf.target("web").references() == ["op://Vault/Item/other"]


@pytest.mark.parametrize("snippet, message", [
    ('[targets.t]\nprofile = "nope"\nprompt = "p"\ncommand = ["x"]\nsecrets = { A = "op://v/i/f" }',
     "not a defined profile"),
    ('[targets.t]\nprofile = "lab"\ncommand = ["x"]\nsecrets = { A = "op://v/i/f" }',
     "prompt is required"),
    ('[targets.t]\nprofile = "lab"\nprompt = "p"\nsecrets = { A = "op://v/i/f" }',
     "needs a command"),
    ('[targets.t]\nprofile = "lab"\nprompt = "p"\ncommand = ["x"]\nsecrets = { A = "plain" }',
     "must be an op:// reference"),
    ('[targets.t]\nprofile = "lab"\nprompt = "p"\ncommand = ["x"]\nenv = { A = "1" }\n'
     'secrets = { A = "op://v/i/f" }', "both in env and secrets"),
    ('[targets.t]\nprofile = "lab"\nprompt = "p"\nheaders = { H = "no reference" }',
     "contains no"),
    ('[targets.t]\nprofile = "lab"\nprompt = "p"\ncommand = ["x"]', "references no secrets"),
])
def test_invalid_targets(write_config, snippet, message):
    path = write_config('[profiles.lab]\n' + snippet)
    with pytest.raises(ConfigError, match=message):
        cfg.load(path)


@pytest.mark.parametrize("key_name", ["hellogate/lab", "a/b/c/d", "a//c"])
def test_key_name_shape(write_config, key_name):
    path = write_config(f'[profiles.lab]\nkey_name = "{key_name}"\n')
    with pytest.raises(ConfigError, match="<domain>/<subdomain>/<name>"):
        cfg.load(path)


def test_unknown_target(write_config):
    conf = cfg.load(write_config(BASIC))
    with pytest.raises(ConfigError, match="have: server, web"):
        conf.target("missing")


def test_missing_file(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        cfg.load(tmp_path / "absent.toml")
