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


HTTP = '''
[profiles.lab]

[targets.api]
profile = "lab"
prompt  = "api: read token"
url     = "https://api.example/mcp"
cafile  = "$HG_TEST_DIR/api.pem"
headers = { Authorization = "Bearer {op://Vault/Api/password}" }
lazy    = true
'''


def test_http_target(write_config, monkeypatch, tmp_path):
    monkeypatch.setenv("HG_TEST_DIR", str(tmp_path / "certs"))
    api = cfg.load(write_config(HTTP)).target("api")
    assert api.url == "https://api.example/mcp"
    assert api.cafile == str(tmp_path / "certs" / "api.pem")
    assert api.lazy is True
    assert api.request_timeout == 1500.0
    assert api.command == ()
    assert api.references() == ["op://Vault/Api/password"]


_H = '[targets.t]\nprofile = "lab"\nprompt = "p"\n'
_REF = 'headers = { Authorization = "Bearer {op://v/i/f}" }\n'


@pytest.mark.parametrize("snippet, message", [
    (_H + 'url = "http://api.example/mcp"\ncafile = "c.pem"\n' + _REF, "must be https"),
    (_H + 'url = "https://api.example/mcp"\n' + _REF, "cafile is required"),
    (_H + 'url = "https://api.example/mcp"\ncafile = "c.pem"\ncommand = ["x"]\n' + _REF,
     "either a command or a url"),
    (_H + 'url = "https://api.example/mcp"\ncafile = "c.pem"\nsecrets = { A = "op://v/i/f" }\n',
     "needs headers"),
    (_H + 'url = "https://api.example/mcp"\ncafile = "c.pem"\nrequest_timeout = 0\n' + _REF,
     "request_timeout must be a positive"),
    (_H + 'cafile = "c.pem"\n' + _REF, "cafile needs a url"),
])
def test_invalid_http_targets(write_config, snippet, message):
    with pytest.raises(ConfigError, match=message):
        cfg.load(write_config('[profiles.lab]\n' + snippet))


def test_a_relative_cafile_resolves_against_the_config_file_not_the_current_directory(
        write_config, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path.parent)
    path = write_config(HTTP.replace('"$HG_TEST_DIR/api.pem"', '"certs/api.pem"'))
    assert cfg.load(path).target("api").cafile == str(path.parent / "certs" / "api.pem")
