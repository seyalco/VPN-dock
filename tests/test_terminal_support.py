"""Tests for terminal/CLI command parsing, sandbox file mounting, terminal wrapping, and dual-stack proxy detection."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from vpngate import core, desktop, local_proxy, validation
from vpngate.settings import (
    SavedClient,
    Settings,
    load_settings,
    save_settings,
    settings_path,
    upsert_saved_client,
)


def _pair_args(args, flag):
    values = []
    index = 0
    while index < len(args):
        if args[index] == flag and index + 2 < len(args) and flag in {"--ro-bind", "--bind", "--setenv", "--symlink"}:
            values.append((args[index + 1], args[index + 2]))
            index += 3
            continue
        if args[index] == flag and index + 1 < len(args):
            values.append(args[index + 1])
            index += 2
            continue
        index += 1
    return values


class _DesktopPathProxy:
    home = staticmethod(Path.home)

    def __init__(self, overrides):
        self._overrides = overrides

    def __call__(self, *parts):
        if parts in self._overrides:
            return self._overrides[parts]
        return Path(*parts)


class TerminalCommandParsingTest(unittest.TestCase):
    def setUp(self):
        scope = ExitStack()
        self.addCleanup(scope.close)
        self.root = Path(scope.enter_context(TemporaryDirectory()))
        self.home = self.root / "home"
        self.home.mkdir()
        scope.enter_context(patch.dict(os.environ, {"HOME": str(self.home)}, clear=False))
        self.app_dir = self.home / "ExApps/WireProxy"
        self.app_dir.mkdir(parents=True)
        self.exe = self.app_dir / "wireproxy"
        self.exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.exe.chmod(0o755)
        self.conf = self.app_dir / "wg-NL-FREE-283.conf"
        self.conf.write_text("[Interface]\n", encoding="utf-8")

    def test_resolve_launch_handles_cd_variants_and_rejects_bare_cd(self):
        commands = [
            f'cd {self.app_dir}/ && ./wireproxy --config "{self.conf}"',
            f'cd "{self.app_dir}"; ./wireproxy --config "{self.conf}"',
            f'cd {self.app_dir}\n./wireproxy --config "{self.conf}"',
            f'cd -- "{self.app_dir}" && ./wireproxy --config "{self.conf}"',
        ]
        for raw in commands:
            spec = core.Config(raw, "auto", 1091).resolve_launch()
            self.assertEqual(spec.argv, [str(self.exe), "--config", str(self.conf)], msg=raw)
            self.assertEqual(spec.executable, str(self.exe), msg=raw)
            self.assertEqual(spec.directory, self.app_dir.resolve(), msg=raw)

        # Bare cd or missing directory or cd binary itself are rejected.
        with self.assertRaisesRegex(core.GatewayError, "after cd"):
            core.Config(f"cd {self.app_dir}", "auto", 1091).resolve_launch()
        with self.assertRaisesRegex(core.GatewayError, "Working folder does not exist"):
            core.Config(f"cd {self.home / 'missing'} && ./wireproxy", "auto", 1091).resolve_launch()
        with self.assertRaises(core.GatewayError):
            core.Config("cd", "auto", 1091).resolve_launch()
        with patch("vpngate.core.shutil.which", return_value="/usr/bin/cd"):
            with self.assertRaisesRegex(core.GatewayError, "VPN executable"):
                core.Config("/usr/bin/cd /tmp", "auto", 1091).resolve_launch()

    def test_resolve_launch_env_assignments_tilde_and_compound_scripts(self):
        # Leading KEY=VAL assignment wraps via env while keeping executable as real binary.
        spec = core.Config(
            f'cd {self.app_dir} && FOO=bar ./wireproxy --config "~/ExApps/WireProxy/wg-NL-FREE-283.conf" --flag=~/ExApps/WireProxy/wg-NL-FREE-283.conf',
            "auto", 1091,
        ).resolve_launch()
        self.assertEqual(Path(spec.argv[0]).name, "env")
        self.assertEqual(spec.argv[1:3], ["FOO=bar", str(self.exe)])
        self.assertEqual(spec.argv[3:], ["--config", str(self.conf), f"--flag={self.conf}"])
        self.assertEqual(spec.executable, str(self.exe))

        # Validation still blocks package escape vars and Snap/Flatpak inside compound scripts.
        with self.assertRaises(validation.SandboxedPackageError):
            core.Config(f'FLATPAK_ID=org.example.App {self.exe}', "auto", 1091).resolve_launch()
        with self.assertRaises(validation.SandboxedPackageError):
            core.Config("echo hi && /snap/bin/firefox", "auto", 1091).resolve_launch()
        with self.assertRaises(validation.SandboxedPackageError):
            core.Config("echo hi | flatpak run org.example.App", "auto", 1091).resolve_launch()

        # Multiple non-cd statements become [shell, -c, remaining_script].
        compound = core.Config(
            f'cd {self.app_dir}\necho starting && ./wireproxy --config "{self.conf}"',
            "auto", 1091,
        ).resolve_launch()
        self.assertIn(Path(compound.executable).name, {"bash", "sh"})
        self.assertEqual(compound.argv[0], compound.executable)
        self.assertEqual(compound.argv[1], "-c")
        self.assertIn("echo starting && ./wireproxy", compound.argv[2])
        self.assertEqual(compound.directory, self.app_dir.resolve())

    def test_resolve_launch_flatpak_rejects_terminal_mode(self):
        with patch("vpngate.core.shutil.which", return_value="/usr/bin/flatpak"):
            with self.assertRaisesRegex(core.GatewayError, "terminal window"):
                core.Config(
                    "/usr/bin/flatpak run io.frama.tractor.carburetor",
                    "auto", 1089, terminal=True,
                ).resolve_launch()

    def test_normalize_terminal_input_and_display_name(self):
        multiline = f'cd {self.app_dir}/\n./wireproxy --config "{self.conf}"\n'
        cleaned_cmd, effective_dir = core.normalize_terminal_input(multiline, "")
        self.assertEqual(cleaned_cmd, f'./wireproxy --config "{self.conf}"')
        self.assertEqual(effective_dir, str(self.app_dir.resolve()))

        self.assertEqual(core.display_command_name(multiline), "wireproxy")
        self.assertEqual(
            core.display_command_name(f'cd {self.app_dir} && FOO=1 {self.exe} --config "{self.conf}"'),
            "wireproxy",
        )


class SandboxArgMountsAndTerminalWrapperTest(unittest.TestCase):
    def setUp(self):
        scope = ExitStack()
        self.addCleanup(scope.close)
        self.root = Path(scope.enter_context(TemporaryDirectory()))
        self.home = self.root / "home"
        self.config_home = self.root / "config"
        self.data_home = self.root / "data"
        self.work = self.root / "work"
        self.fake_nm_etc = self.root / "etc-NetworkManager"
        for d in (self.home, self.config_home, self.data_home, self.work, self.fake_nm_etc):
            d.mkdir(parents=True)
        scope.enter_context(patch.dict(os.environ, {
            "HOME": str(self.home),
            "XDG_CONFIG_HOME": str(self.config_home),
            "XDG_DATA_HOME": str(self.data_home),
        }, clear=False))
        fake_tools = {name: "/usr/bin/true" for name in desktop.DESKTOP_TOOLS}
        scope.enter_context(patch("vpngate.desktop._system_tools", return_value=fake_tools))
        scope.enter_context(patch("vpngate.desktop.Path", new=_DesktopPathProxy({("/etc/NetworkManager",): self.fake_nm_etc})))

        self.app_dir = self.home / "ExApps/WireProxy"
        self.app_dir.mkdir(parents=True)
        self.exe = self.app_dir / "wireproxy"
        self.exe.touch()
        self.exe.chmod(0o755)
        self.conf = self.app_dir / "wg.conf"
        self.conf.write_text("[Interface]\n", encoding="utf-8")
        self.extra_dir = self.home / "Configs"
        self.extra_dir.mkdir()
        self.extra_conf = self.extra_dir / "alt.conf"
        self.extra_conf.write_text("[Interface]\n", encoding="utf-8")

    def test_mounts_arg_files_even_without_working_directory_and_deduplicates(self):
        # Empty working_directory: executable and config file are individually ro-bound, $HOME is never mounted.
        args = desktop.desktop_mounts(
            self.work, "1.1.1.1", "vpngate0",
            working_directory=None,
            executable=str(self.exe),
            command_args=[str(self.exe), "--config", str(self.conf), f"--alt={self.extra_conf}"],
        )
        ro_binds = _pair_args(args, "--ro-bind")
        self.assertIn((str(self.exe.resolve()), str(self.exe)), ro_binds)
        self.assertIn((str(self.conf.resolve()), str(self.conf)), ro_binds)
        self.assertIn((str(self.extra_conf.resolve()), str(self.extra_conf)), ro_binds)
        self.assertFalse(any(dst == str(self.home.resolve()) for _, dst in ro_binds))

        # When working_directory covers app_dir, files inside app_dir are deduplicated.
        work2 = self.root / "work2"
        work2.mkdir()
        args2 = desktop.desktop_mounts(
            work2, "1.1.1.1", "vpngate0",
            working_directory=str(self.app_dir),
            executable=str(self.exe),
            command_args=[str(self.exe), "--config", str(self.conf), "--alt", str(self.extra_conf)],
        )
        ro_binds2 = _pair_args(args2, "--ro-bind")
        self.assertIn((str(self.app_dir.resolve()), str(self.app_dir.resolve())), ro_binds2)
        self.assertNotIn((str(self.conf.resolve()), str(self.conf)), ro_binds2)
        self.assertIn((str(self.extra_conf.resolve()), str(self.extra_conf)), ro_binds2)

        # Compound bash -c script mounts cd directories and referenced config files.
        work3 = self.root / "work3"
        work3.mkdir()
        args3 = desktop.desktop_mounts(
            work3, "1.1.1.1", "vpngate0",
            working_directory=str(self.home),
            executable="/usr/bin/bash",
            command_args=["/usr/bin/bash", "-c", f"cd {self.app_dir} && ./wireproxy --config {self.extra_conf}"],
        )
        ro_binds3 = _pair_args(args3, "--ro-bind")
        self.assertIn((str(self.app_dir.resolve()), str(self.app_dir.resolve())), ro_binds3)
        self.assertIn((str(self.extra_conf.resolve()), str(self.extra_conf)), ro_binds3)

    def test_mounts_set_shell_env_and_reject_protected_or_insecure_paths(self):
        args = desktop.desktop_mounts(
            self.work, "1.1.1.1", "vpngate0",
            executable=str(self.exe),
            command_args=[str(self.exe)],
        )
        envs = dict(_pair_args(args, "--setenv"))
        expected_shell = "/bin/bash" if Path("/bin/bash").is_file() else "/bin/sh"
        self.assertEqual(envs["SHELL"], expected_shell)
        self.assertEqual(envs["TERM"], "xterm-256color")
        passwd = (self.work / "desktop/passwd").read_text(encoding="utf-8")
        self.assertIn(f":{desktop.HOME}:{expected_shell}\n", passwd)

        # Passing a file inside protected profile.root fails closed.
        with desktop.desktop_profile(str(self.exe)) as profile:
            secret = profile.data / "secret.conf"
            secret.write_text("secret", encoding="utf-8")
            bad_work = self.root / "bad_work"
            bad_work.mkdir()
            with self.assertRaisesRegex(desktop.DesktopError, "private configuration"):
                desktop.desktop_mounts(
                    bad_work, "1.1.1.1", "vpngate0",
                    executable=str(self.exe),
                    command_args=[str(self.exe), "--config", str(secret)],
                    profile=profile,
                )

    def test_terminal_command_wrapping_and_dedup(self):
        sample = ["/home/user/wireproxy", "--config", "/home/user/a b.conf"]

        with patch("vpngate.desktop.shutil.which", side_effect=lambda name, **_: (
            "/usr/bin/konsole" if name == "konsole" else None
        )):
            wrapped = desktop.terminal_command(sample, working_directory="/home/user")
            self.assertEqual(wrapped[:5], ["/usr/bin/konsole", "--nofork", "--workdir", "/home/user", "-e"])
            self.assertEqual(wrapped[5:7], ["/bin/sh", "-c"])
            self.assertIn("'/home/user/a b.conf'", wrapped[7])
            # Already a terminal emulator -> not double wrapped.
            self.assertEqual(desktop.terminal_command(["/usr/bin/konsole", "-e", "bash"]), ["/usr/bin/konsole", "-e", "bash"])

        with patch("vpngate.desktop.shutil.which", side_effect=lambda name, **_: (
            "/usr/bin/kitty" if name == "kitty" else None
        )):
            wrapped_kitty = desktop.terminal_command(sample, working_directory="/home/user")
            self.assertEqual(wrapped_kitty[:5], ["/usr/bin/kitty", "--single-instance=no", "--directory", "/home/user", "--"])
            self.assertEqual(wrapped_kitty[5:], sample)

        with patch("vpngate.desktop.shutil.which", return_value=None):
            with self.assertRaisesRegex(desktop.DesktopError, "No supported terminal emulator"):
                desktop.terminal_command(sample)


class DualStackProxyAndSettingsTest(unittest.TestCase):
    def test_local_proxy_listeners_support_dual_stack_and_filter_v6only(self):
        with TemporaryDirectory() as tmp:
            marker = Path(tmp) / "app.pid"
            marker.write_text(f"{os.getpid()}\n", encoding="utf-8")
            ss_output = (
                f'LISTEN 0 128 127.0.0.1:1091 0.0.0.0:* users:(("wireproxy",pid={os.getpid()},fd=5)) uid:1000 ino:101 sk:1 <->\n'
                f'LISTEN 0 128 *:1092 *:* users:(("app",pid={os.getpid()},fd=6)) uid:1000 ino:102 sk:2 v6only:0 <->\n'
                f'LISTEN 0 128 [::]:1093 [::]:* users:(("app",pid={os.getpid()},fd=7)) uid:1000 ino:103 sk:3 v6only:0 <->\n'
                f'LISTEN 0 128 [::ffff:127.0.0.1]:1094 *:* users:(("app",pid={os.getpid()},fd=8)) uid:1000 ino:104 sk:4 v6only:0 <->\n'
                f'LISTEN 0 128 *:1095 *:* users:(("app",pid={os.getpid()},fd=9)) uid:1000 ino:105 sk:5 v6only:1 <->\n'
                f'LISTEN 0 128 [::]:1096 [::]:* users:(("app",pid={os.getpid()},fd=10)) uid:1000 ino:106 sk:6 v6only:1 <->\n'
                f'LISTEN 0 128 [::1]:1097 [::]:* users:(("app",pid={os.getpid()},fd=11)) uid:1000 ino:107 sk:7 v6only:1 <->\n'
                f'LISTEN 0 128 192.168.1.5:1098 0.0.0.0:* users:(("app",pid={os.getpid()},fd=12)) uid:1000 ino:108 sk:8 <->\n'
            )
            fake_run = subprocess.CompletedProcess(["ss"], 0, ss_output, "")
            with patch("vpngate.local_proxy.subprocess.run", return_value=fake_run):
                found = local_proxy.listeners(marker, "ss")
            self.assertEqual(found, [
                ("127.0.0.1", 1091, 101),
                ("127.0.0.1", 1092, 102),
                ("127.0.0.1", 1093, 103),
                ("127.0.0.1", 1094, 104),
            ])

    def test_settings_terminal_flag_and_cd_saved_client_name(self):
        with TemporaryDirectory() as tmp, patch.dict(os.environ, {"XDG_CONFIG_HOME": tmp}, clear=False):
            client = SavedClient(
                name="wireproxy",
                command='cd /opt/wire && ./wireproxy --config "wg.conf"',
                folder="/opt/wire",
                terminal=True,
            )
            saved = Settings(
                command=client.command,
                folder="/opt/wire",
                port=1091,
                terminal=True,
                saved_clients=(client,),
            )
            save_settings(saved)
            loaded = load_settings()
            self.assertTrue(loaded.terminal)
            self.assertTrue(loaded.saved_clients[0].terminal)

            # Old JSON without terminal defaults safely to False.
            settings_path().write_text(json.dumps({
                "command": "openvpn --config a.ovpn",
                "saved_clients": [{"name": "openvpn", "command": "openvpn --config a.ovpn"}],
            }), encoding="utf-8")
            legacy = load_settings()
            self.assertFalse(legacy.terminal)
            self.assertFalse(legacy.saved_clients[0].terminal)

            # Fallback client name skips leading cd / KEY=VAL, and explicit terminal updates cleanly.
            clients = upsert_saved_client(
                (),
                SavedClient(name="", command='cd /tmp && FOO=1 ./wireproxy --config "wg.conf"', terminal=True),
            )
            self.assertEqual(clients[0].name, "wireproxy")
            self.assertTrue(clients[0].terminal)
            clients = upsert_saved_client(
                clients,
                SavedClient(name="", command='cd /tmp && FOO=1 ./wireproxy --config "wg.conf"'),
            )
            self.assertTrue(clients[0].terminal)
            clients = upsert_saved_client(
                clients,
                SavedClient(name="", command='cd /tmp && FOO=1 ./wireproxy --config "wg.conf"'),
                terminal=False,
            )
            self.assertFalse(clients[0].terminal)


if __name__ == "__main__":
    unittest.main()
