"""Unit tests for Flatpak local-proxy validation, wildcard listeners, and runner lifecycle."""

import os
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from vpngate import core, flatpak_runner, local_proxy, validation


class _FakeDesktop:
    def __init__(self, filename, fields):
        self._filename = filename
        self._fields = fields

    def get_string(self, key):
        return self._fields.get(key, "")

    def get_filename(self):
        return self._filename


class FlatpakSupportTest(unittest.TestCase):
    def test_flatpak_target_and_private_args_handle_carburetor_and_flags(self):
        exec_args = [
            "/usr/bin/flatpak", "run",
            "--branch=stable", "--arch=x86_64", "--command=gapplication",
            "io.frama.tractor.carburetor", "launch", "io.frama.tractor.carburetor",
        ]
        target = validation.flatpak_target(exec_args)
        self.assertEqual(target, ("/usr/bin/flatpak", "io.frama.tractor.carburetor", 5))
        rewritten, direct = validation.private_flatpak_args(exec_args, target[1], target[2])
        self.assertTrue(direct)
        self.assertEqual(rewritten, [
            "/usr/bin/flatpak", "run", "--branch=stable", "--arch=x86_64",
            "--share=network", "io.frama.tractor.carburetor",
        ])

        split_flag_args = [
            "/usr/bin/flatpak", "run", "--branch", "stable", "--unshare=network",
            "--unshare", "network", "app/io.frama.tractor.carburetor/x86_64/stable", "--verbose",
        ]
        target2 = validation.flatpak_target(split_flag_args)
        self.assertEqual(target2, ("/usr/bin/flatpak", "io.frama.tractor.carburetor", 7))
        rewritten2, direct2 = validation.private_flatpak_args(split_flag_args, target2[1], target2[2])
        self.assertFalse(direct2)
        self.assertEqual(rewritten2, [
            "/usr/bin/flatpak", "run", "--branch", "stable", "--share=network",
            "app/io.frama.tractor.carburetor/x86_64/stable", "--verbose",
        ])

        with self.assertRaises(ValueError):
            validation.flatpak_target(["/usr/bin/flatpak", "install", "io.frama.tractor.carburetor"])
        with self.assertRaises(ValueError):
            validation.flatpak_target(["/usr/bin/flatpak", "run"])

    def test_validate_native_allows_exported_flatpak_and_blocks_snap_or_escapes(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            desktop_dir = root / "flatpak/exports/share/applications"
            desktop_dir.mkdir(parents=True)
            desktop_file = desktop_dir / "io.frama.tractor.carburetor.desktop"
            desktop_file.write_text(
                "[Desktop Entry]\nType=Application\nName=Carburetor\n"
                "Exec=/usr/bin/flatpak run io.frama.tractor.carburetor\n"
                "X-Flatpak=io.frama.tractor.carburetor\n",
                encoding="utf-8",
            )
            fake_desktop = _FakeDesktop(str(desktop_file), {"X-Flatpak": "io.frama.tractor.carburetor"})
            validation.validate_native((), desktop=fake_desktop, directory=root)
            validation.validate_native(
                ["/usr/bin/flatpak", "run", "io.frama.tractor.carburetor"],
                executable="/usr/bin/flatpak",
                directory=root,
            )

            snap_desktop = _FakeDesktop("/var/lib/snapd/desktop/foo.desktop", {"X-SnapInstanceName": "foo"})
            with self.assertRaises(validation.SandboxedPackageError):
                validation.validate_native((), desktop=snap_desktop, directory=root)

            for blocked in (
                ["/snap/bin/firefox"],
                ["/usr/bin/flatpak-spawn", "--host", "id"],
                ["/usr/bin/env", "FLATPAK_ID=io.frama.tractor.carburetor", "/usr/bin/flatpak", "run", "io.frama.tractor.carburetor"],
                ["/bin/sh", "-c", "flatpak run io.frama.tractor.carburetor"],
                ["/var/lib/flatpak/app/io.frama.tractor.carburetor/current/active/files/bin/tor"],
            ):
                with self.assertRaises(validation.SandboxedPackageError, msg=repr(blocked)):
                    validation.validate_native(blocked, directory=root)

    def test_config_argv_requires_auto_interface_for_flatpak(self):
        with patch("vpngate.core.shutil.which", return_value="/usr/bin/flatpak"):
            resolved = core.Config(
                command="/usr/bin/flatpak run io.frama.tractor.carburetor",
                interface="auto",
                port=1089,
            ).argv()
            self.assertEqual(resolved, ["/usr/bin/flatpak", "run", "io.frama.tractor.carburetor"])

            with self.assertRaises(core.GatewayError):
                core.Config(
                    command="/usr/bin/flatpak run io.frama.tractor.carburetor",
                    interface="tun0",
                    port=1089,
                ).argv()

    def test_local_proxy_listeners_accept_loopback_and_wildcard_for_app_children(self):
        with TemporaryDirectory() as tmp:
            marker = Path(tmp) / "app.pid"
            marker.write_text(f"{os.getpid()}\n", encoding="utf-8")
            ss_output = (
                f'LISTEN 0 128 127.0.0.1:9052 0.0.0.0:* users:(("tor",pid={os.getpid()},fd=5)) uid:1000 ino:101 sk:1 <->\n'
                f'LISTEN 0 128 0.0.0.0:9080 0.0.0.0:* users:(("tor",pid={os.getpid()},fd=6)) uid:1000 ino:102 sk:2 <->\n'
                f'LISTEN 0 128 *:9081 0.0.0.0:* users:(("tor",pid={os.getpid()},fd=7)) uid:1000 ino:103 sk:3 <->\n'
                'LISTEN 0 128 127.0.0.1:631 0.0.0.0:* users:(("cupsd",pid=999999,fd=4)) uid:0 ino:104 sk:4 <->\n'
            )
            fake_run = subprocess.CompletedProcess(["ss"], 0, ss_output, "")
            with patch("vpngate.local_proxy.subprocess.run", return_value=fake_run):
                found = local_proxy.listeners(marker, "ss")
            self.assertEqual(found, [
                ("127.0.0.1", 9052, 101),
                ("127.0.0.1", 9080, 102),
                ("127.0.0.1", 9081, 103),
            ])
            self.assertEqual(local_proxy._advertised(marker), set())

    def test_flatpak_runner_waits_for_uplink_publishes_pid_and_propagates_status(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            ready = root / "uplink-ready"
            app_pid = root / "app-state/app.pid"
            out_file = root / "ran.txt"
            proc = subprocess.Popen([
                sys.executable, str(Path(flatpak_runner.__file__)),
                str(ready), str(app_pid),
                sys.executable, "-c", f"from pathlib import Path; Path({str(out_file)!r}).write_text('ok')",
            ])
            try:
                self.assertFalse(app_pid.exists())
                ready.touch()
                self.assertEqual(proc.wait(timeout=5), 0)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
            self.assertEqual(out_file.read_text(encoding="utf-8"), "ok")
            self.assertEqual(stat.S_IMODE(app_pid.stat().st_mode), 0o600)
            self.assertEqual(int(app_pid.read_text(encoding="utf-8").strip()), proc.pid)


if __name__ == "__main__":
    unittest.main()
