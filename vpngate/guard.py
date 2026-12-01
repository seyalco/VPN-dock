"""Arrange for the managed process to stop if its owner exits."""

import ctypes
import os
import signal
import sys

PR_SET_PDEATHSIG = 1
PR_SET_NO_NEW_PRIVS = 38
PR_CAP_AMBIENT = 47
PR_CAP_AMBIENT_RAISE = 2
CLONE_NEWUSER = 0x10000000
CAP_NET_ADMIN = 12
CAP_SYS_ADMIN = 21


def _enter_engine_user_namespace(libc, fd):
    """Join a private user namespace and grant only TUN/netns capabilities there."""
    if os.fstat(fd).st_ino == os.stat("/proc/self/ns/user").st_ino:
        sys.exit("Refused to grant engine capabilities in the current user namespace.")

    class Header(ctypes.Structure):
        _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]

    class Capabilities(ctypes.Structure):
        _fields_ = [
            ("effective", ctypes.c_uint32),
            ("permitted", ctypes.c_uint32),
            ("inheritable", ctypes.c_uint32),
        ]

    mask = (1 << CAP_SYS_ADMIN) | (1 << CAP_NET_ADMIN)
    header = Header(0x20080522, 0)
    data = (Capabilities * 2)(Capabilities(mask, mask, mask), Capabilities())
    if libc.setns(fd, CLONE_NEWUSER) != 0:
        sys.exit("Could not join the private engine user namespace.")
    os.close(fd)
    if libc.capset(ctypes.byref(header), ctypes.byref(data)) != 0:
        sys.exit("Could not restrict private engine capabilities.")
    for capability in (CAP_SYS_ADMIN, CAP_NET_ADMIN):
        if libc.prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, capability, 0, 0) != 0:
            sys.exit("Could not pass private engine capabilities to sing-box.")


def main():
    if len(sys.argv) < 3:
        sys.exit("Usage: guard.py PARENT_PID [--userns FD] COMMAND...")
    parent = int(sys.argv[1])
    command = sys.argv[2:]
    libc = ctypes.CDLL(None, use_errno=True)
    prctl = libc.prctl
    if command[0] == "--userns":
        if len(command) < 3:
            sys.exit("Missing user namespace descriptor or command.")
        if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            sys.exit("Could not restrict engine privileges.")
        _enter_engine_user_namespace(libc, int(command[1]))
        command = command[2:]
    if prctl(PR_SET_PDEATHSIG, signal.SIGTERM, 0, 0, 0) != 0 or os.getppid() != parent:
        sys.exit("VPN Dock stopped before its child process started.")
    os.execv(command[0], command)


if __name__ == "__main__":
    main()
