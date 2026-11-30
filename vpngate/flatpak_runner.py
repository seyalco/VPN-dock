"""Wait for VPN Dock's private uplink, publish app.pid, and supervise a Flatpak command."""

import ctypes
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import time

PR_SET_CHILD_SUBREAPER = 36


def _enable_subreaper():
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
    except OSError:
        pass


def _publish_pid(path, pid):
    target = Path(path)
    directory = target.parent
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = directory / f".app-{secrets.token_hex(8)}"
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        with os.fdopen(os.open(temporary, flags, 0o600), "w", encoding="utf-8") as stream:
            stream.write(f"{pid}\n")
        temporary.replace(target)
    finally:
        temporary.unlink(missing_ok=True)


def main(argv=None):
    args = sys.argv[1:] if argv is None else list(argv)
    if len(args) < 3:
        sys.exit("Usage: flatpak_runner.py UPLINK_READY APP_PID COMMAND...")
    uplink_ready, app_pid_path, *launch_args = args

    stopped = False
    child = None

    def handle_signal(signum, _frame):
        nonlocal stopped
        stopped = True
        if child is not None and child.poll() is None:
            try:
                os.killpg(child.pid, signum)
            except OSError:
                pass

    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, handle_signal)

    ready_path = Path(uplink_ready)
    deadline = time.monotonic() + 15.0
    while not stopped and not ready_path.is_file():
        if time.monotonic() >= deadline:
            sys.exit("VPN Dock uplink was not ready in time.")
        time.sleep(0.05)
    if stopped:
        return 0

    _enable_subreaper()
    child = subprocess.Popen(launch_args, start_new_session=True)
    marker_pid = child.pid if os.getpid() <= 1 else os.getpid()
    _publish_pid(app_pid_path, marker_pid)

    while True:
        returncode = child.poll()
        if returncode is not None:
            return returncode
        if stopped:
            try:
                os.killpg(child.pid, signal.SIGTERM)
            except OSError:
                pass
            try:
                return child.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except OSError:
                    pass
                return child.wait()
        time.sleep(0.1)


if __name__ == "__main__":
    sys.exit(main())
