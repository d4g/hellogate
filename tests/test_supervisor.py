"""The unlock supervisor against a fake unlock child in a real subprocess; no Hello, no 1Password.

The fake child stands in for `hellogate` in its child mode: it reports states through
supervisor.report() and then behaves as the test asks (stay alive, hang, exit with a code).
"""
import os
import subprocess
import sys
import threading
import time

import pytest

from hellogate import supervisor
from hellogate.errors import (CallerCancelled, HelloCancelled, HellogateError, PromptTimeout,
                              SessionLocked)

FAKE_CHILD = r'''
import os, sys, time
from hellogate import supervisor
for step in sys.argv[1:]:
    if step.startswith("pidfile="):
        open(step[8:], "w").write(str(os.getpid()))
    elif step.startswith("sleep="):
        time.sleep(float(step[6:]))
    elif step.startswith("exit="):
        sys.exit(int(step[5:]))
    elif step.startswith("hold="):
        from hellogate import holder
        holder.take(step[5:])
    elif step.startswith("raw="):  # a state line as an older child wrote it, without a pid
        supervisor.claim()
        supervisor._out.write(step[4:] + "\n")
        supervisor._out.flush()
    else:
        supervisor.report(step)
time.sleep(60)
'''


def child(*steps):
    return [sys.executable, "-c", FAKE_CHILD, *steps]


def alive(pid: int) -> bool:
    if sys.platform == "win32":
        out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True,
                             text=True).stdout
        return str(pid) in out
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def pid_of(path) -> int:
    for _ in range(100):
        if path.exists() and path.read_text():
            return int(path.read_text())
        time.sleep(0.05)
    raise AssertionError("the fake child never wrote its pid")


def test_unlocked_child_is_handed_back_running():
    proc = supervisor.start(child("prompting", "unlocked"), deadline=10)
    try:
        assert proc.poll() is None
    finally:
        proc.kill()
        proc.wait()


def test_no_gesture_within_the_deadline_ends_the_child(tmp_path):
    pidfile = tmp_path / "pid"
    t0 = time.monotonic()
    with pytest.raises(PromptTimeout):
        supervisor.start(child(f"pidfile={pidfile}", "prompting"), deadline=1)
    assert 0.9 <= time.monotonic() - t0 < 5
    assert not alive(pid_of(pidfile))


@pytest.mark.parametrize("steps, error", [
    (("prompting", "exit=3"), HelloCancelled),      # the user cancelled the dialog
    (("exit=5",), SessionLocked),                    # locked session: refused before any prompt
    (("prompting", "exit=2"), HellogateError),       # any other failure of the child
])
def test_child_that_ends_before_unlocking_raises_its_outcome(steps, error):
    with pytest.raises(error) as e:
        supervisor.start(child(*steps), deadline=10)
    assert not isinstance(e.value, PromptTimeout)


def test_caller_giving_up_ends_the_pending_child(tmp_path):
    pidfile = tmp_path / "pid"
    abort = threading.Event()
    threading.Timer(0.5, abort.set).start()
    t0 = time.monotonic()
    with pytest.raises(CallerCancelled):
        supervisor.start(child(f"pidfile={pidfile}", "prompting"), deadline=30, abort=abort)
    assert time.monotonic() - t0 < 5
    assert not alive(pid_of(pidfile))


def test_caller_giving_up_closes_the_pending_dialog(tmp_path):
    pidfile = tmp_path / "pid"
    abort = threading.Event()
    threading.Timer(0.5, abort.set).start()
    asked = []
    with pytest.raises(CallerCancelled):
        supervisor.start(child(f"pidfile={pidfile}", "prompting"), deadline=30, abort=abort,
                         dialog_close=lambda pid: asked.append(pid) or True)
    assert asked == [pid_of(pidfile)]


def test_no_dialog_is_closed_before_the_child_prompts():
    abort = threading.Event()
    abort.set()
    asked = []
    with pytest.raises(CallerCancelled):
        supervisor.start(child(), deadline=30, abort=abort,
                         dialog_close=lambda pid: asked.append(pid) or True)
    assert asked == []


TARGET = """
[profiles.lab]
[targets.s]
profile = "lab"
prompt = "p"
command = ["x"]
secrets = {{ T = "op://V/I/f" }}
{line}
"""


@pytest.mark.parametrize("line, expected", [
    ("", 90.0),                      # default when unset
    ("prompt_timeout = 30", 30.0),
    ("prompt_timeout = 2.5", 2.5),
    ("prompt_timeout = 0", None),    # would turn the protection off
    ("prompt_timeout = -1", None),
    ("prompt_timeout = true", None),
    ('prompt_timeout = "90"', None),
])
def test_prompt_timeout_config_value(write_config, line, expected):
    from hellogate import config as cfg
    from hellogate.errors import ConfigError
    path = write_config(TARGET.format(line=line))
    if expected is None:
        with pytest.raises(ConfigError, match="prompt_timeout"):
            cfg.load(path)
    else:
        assert cfg.load(path).target("s").prompt_timeout == expected


def test_child_is_handed_to_on_spawn_before_it_unlocks(tmp_path):
    seen = []
    proc = supervisor.start(child("prompting", "sleep=0.3", "unlocked"), deadline=10,
                            on_spawn=lambda p: seen.append((p, p.poll())))
    try:
        assert seen == [(proc, None)]
    finally:
        proc.kill()
        proc.wait()


# -- who holds the prompt ------------------------------------------------------------
@pytest.fixture
def local_data(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    return tmp_path


def test_holder_record_names_a_live_holder_until_cleared(local_data):
    from hellogate import holder
    holder.take("gitea-mcp")
    h = holder.current()
    assert h.target == "gitea-mcp" and h.pid == os.getpid() and h.since <= time.time()
    holder.release()
    assert holder.current() is None


def test_holder_record_of_a_dead_process_is_stale(local_data):
    from hellogate import holder
    p = subprocess.Popen([sys.executable, "-c", "pass"])
    p.wait()
    holder.record_path().parent.mkdir(parents=True, exist_ok=True)
    holder.record_path().write_text(
        '{"target": "ha-mcp", "pid": %d, "created": 1, "since": 1}' % p.pid, encoding="utf-8")
    assert holder.current() is None


def test_status_names_holder_broker_and_the_command_to_end_it(local_data):
    from hellogate import holder
    holder.take("gitea-mcp")
    try:
        text = holder.status(broker=False, now=holder.current().since + 75)
    finally:
        holder.release()
    assert "gitea-mcp" in text and f"PID {os.getpid()}" in text and "75 s" in text
    assert "no Windows Hello broker" in text
    assert f"taskkill /T /F /PID {os.getpid()}" in text


def test_status_without_a_holder_says_so(local_data):
    from hellogate import holder
    text = holder.status(broker=True)
    assert "no Windows Hello prompt is pending" in text and "broker process is running" in text


@pytest.mark.skipif(sys.platform != "win32", reason="creation times are read on Windows only")
def test_timed_out_child_leaves_no_holder_record(local_data):
    from hellogate import holder
    with pytest.raises(PromptTimeout):
        supervisor.start(child("hold=ha-mcp-write", "prompting"), deadline=1,
                         broker_check=lambda: False)
    assert not holder.record_path().exists()


def test_ending_a_child_without_a_holder_record_writes_none(local_data):
    from hellogate import holder
    with pytest.raises(PromptTimeout):
        supervisor.start(child("prompting"), deadline=1, broker_check=lambda: False)
    assert not holder.record_path().exists()


def test_ending_a_child_keeps_the_record_of_another_holder(local_data):
    from hellogate import holder
    holder.take("gitea-mcp")  # this test process holds the prompt, not the child
    try:
        with pytest.raises(PromptTimeout):
            supervisor.start(child("prompting"), deadline=1, broker_check=lambda: False)
        h = holder.current()
        assert h is not None and h.target == "gitea-mcp" and h.pid == os.getpid()
    finally:
        holder.release()


# -- another prompt holds the mutex ---------------------------------------------------
def test_child_giving_up_on_the_mutex_names_the_holder(local_data):
    from hellogate import holder
    from hellogate.errors import PromptBusy
    holder.take("gitea-mcp")  # this test process plays the holder
    try:
        with pytest.raises(PromptBusy, match="gitea-mcp"):
            supervisor.start(child(f"exit={PromptBusy.exit_code}"), deadline=10)
    finally:
        holder.release()


def test_no_prompt_within_the_wait_limit_is_busy_not_a_timeout(tmp_path):
    from hellogate.errors import PromptBusy
    pidfile = tmp_path / "pid"
    with pytest.raises(PromptBusy) as e:
        supervisor.start(child(f"pidfile={pidfile}"), deadline=10, wait_limit=1)
    assert not isinstance(e.value, PromptTimeout)
    assert not alive(pid_of(pidfile))


def test_broker_is_checked_while_the_timed_out_child_still_runs(tmp_path):
    pidfile = tmp_path / "pid"
    seen = []

    def broker_check():
        seen.append(alive(pid_of(pidfile)))
        return True

    with pytest.raises(PromptTimeout, match="was running"):
        supervisor.start(child(f"pidfile={pidfile}", "prompting"), deadline=1,
                         broker_check=broker_check)
    assert seen == [True]


def test_timeout_closes_the_dialog_of_the_unlocking_process(tmp_path):
    pidfile = tmp_path / "pid"
    asked = []

    def dialog_close(pid):
        asked.append((pid, alive(pid)))  # asked while the child still runs
        return True

    with pytest.raises(PromptTimeout, match="closed the Windows Hello dialog"):
        supervisor.start(child(f"pidfile={pidfile}", "prompting"), deadline=1,
                         broker_check=lambda: True, dialog_close=dialog_close)
    assert asked == [(pid_of(pidfile), True)]


def test_timeout_says_a_dialog_it_could_not_close_may_still_be_open():
    with pytest.raises(PromptTimeout, match="may still be open - cancel it"):
        supervisor.start(child("prompting"), deadline=1, broker_check=lambda: True,
                         dialog_close=lambda pid: False)


def test_a_child_that_names_no_pid_is_addressed_by_the_started_process():
    started, asked = [], []
    with pytest.raises(PromptTimeout):
        supervisor.start(child("raw=prompting"), deadline=1, broker_check=lambda: False,
                         on_spawn=lambda p: started.append(p.pid),
                         dialog_close=lambda pid: asked.append(pid) or False)
    assert asked == started


def test_unlock_reported_at_the_deadline_wins_over_the_timeout():
    # Both words are written at once; the deadline runs out while "unlocked" is in flight.
    proc = supervisor.start(child("prompting", "unlocked"), deadline=0)
    try:
        assert proc.poll() is None
    finally:
        proc.kill()
        proc.wait()
