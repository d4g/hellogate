"""Grace-period detection and stdin relay, in real subprocesses (no prompts)."""
import subprocess
import sys
import time

INIT = b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n'

PRESENCE = [sys.executable, "-c",
            "from hellogate.caller import StdinRelay, still_there; import sys; r = StdinRelay(); "
            "ok, why = still_there(1.0, r); "
            "print('present' if ok else 'gone: ' + why, file=sys.stderr, flush=True)"]


def test_caller_that_stays_is_present():
    p = subprocess.Popen(PRESENCE, stdin=subprocess.PIPE, stderr=subprocess.PIPE)
    p.stdin.write(INIT)
    p.stdin.flush()
    out = p.stderr.read().decode().strip()
    p.stdin.close()
    p.wait()
    assert out == "present"


def test_caller_that_hangs_up_with_unread_data_is_gone():
    # Like the VS Code config-cache process: first message, then close after 0.4 s.
    p = subprocess.Popen(PRESENCE, stdin=subprocess.PIPE, stderr=subprocess.PIPE)
    p.stdin.write(INIT)
    p.stdin.flush()
    time.sleep(0.4)
    p.stdin.close()
    assert p.stderr.read().decode().strip() == "gone: stdin closed by the caller"
    p.wait()


def test_relay_delivers_buffered_then_live_bytes_and_eof():
    echo = ("import sys; d = sys.stdin.buffer.read(); "
            "sys.stdout.buffer.write(d)")
    relay = [sys.executable, "-c",
             "import subprocess, sys; from hellogate.caller import StdinRelay, still_there; "
             "r = StdinRelay(); still_there(1.0, r); "
             f"c = subprocess.Popen([sys.executable, '-c', {echo!r}], stdin=subprocess.PIPE); "
             "r.attach(c.stdin); sys.exit(c.wait())"]
    p = subprocess.Popen(relay, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    p.stdin.write(INIT)  # arrives during the grace period: buffered
    p.stdin.flush()
    time.sleep(1.5)
    p.stdin.write(b"second\n")  # arrives after: relayed live
    p.stdin.close()
    assert p.stdout.read() == INIT + b"second\n"
    assert p.wait() == 0
