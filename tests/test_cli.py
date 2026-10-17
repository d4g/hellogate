import sys

import pytest

from hellogate.cli import find_program

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="PATHEXT and current-directory lookup are Windows behaviour")


@pytest.fixture
def dirs(tmp_path, monkeypatch):
    cwd, bindir = tmp_path / "repo", tmp_path / "bin"
    cwd.mkdir()
    bindir.mkdir()
    monkeypatch.chdir(cwd)
    monkeypatch.setenv("PATHEXT", ".COM;.EXE;.BAT;.CMD")
    monkeypatch.setenv("PATH", str(bindir))
    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)
    return cwd, bindir


def test_planted_file_in_current_directory_is_ignored(dirs):
    cwd, bindir = dirs
    (cwd / "ha-mcp.cmd").write_text("@echo planted\n")
    (bindir / "ha-mcp.exe").write_bytes(b"")
    assert find_program("ha-mcp").lower() == str(bindir / "ha-mcp.exe").lower()


def test_current_directory_only_is_not_found(dirs):
    cwd, _ = dirs
    (cwd / "ha-mcp.cmd").write_text("@echo planted\n")
    assert find_program("ha-mcp") is None


def test_relative_path_entry_is_skipped(dirs, monkeypatch):
    cwd, _ = dirs
    (cwd / "ha-mcp.cmd").write_text("@echo planted\n")
    monkeypatch.setenv("PATH", ".")
    assert find_program("ha-mcp") is None


def test_relative_command_is_refused(dirs):
    cwd, _ = dirs
    (cwd / "bin").mkdir()
    (cwd / "bin" / "ha-mcp.exe").write_bytes(b"")
    assert find_program("bin\\ha-mcp") is None
    assert find_program(".\\ha-mcp") is None


def test_absolute_command_is_used(dirs):
    _, bindir = dirs
    (bindir / "ha-mcp.exe").write_bytes(b"")
    assert find_program(str(bindir / "ha-mcp")).lower() == str(bindir / "ha-mcp.exe").lower()
