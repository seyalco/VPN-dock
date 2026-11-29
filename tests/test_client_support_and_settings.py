"""Tests for UI settings persistence, client profiles, daemons, and icon helpers."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from vpngate import desktop
from vpngate.desktop import (
    DesktopError,
    HOME,
    _host_gtk_appearance,
    _is_proton_client,
    _nordvpn_daemon,
    _seed_nordvpn_template,
    desktop_keyring,
    desktop_mounts,
    desktop_profile,
    ensure_desktop_icon_alias,
)
from vpngate.settings import (
    SavedClient,
    Settings,
    load_settings,
    remove_saved_client,
    sanitize_upstream,
    save_settings,
    settings_path,
    upsert_saved_client,
)


def _pair_args(args, flag):
    values = []
    index = 0
    while index < len(args):
        if args[index] == flag:
            if flag in {"--bind", "--ro-bind", "--symlink", "--setenv"} and index + 2 < len(args):
                values.append((args[index + 1], args[index + 2]))
                index += 3
                continue
            if index + 1 < len(args):
                values.append(args[index + 1])
                index += 2
                continue
        index += 1
    return values


class SettingsTest(unittest.TestCase):
    def setUp(self):
        scope = ExitStack()
        self.addCleanup(scope.close)
        self.root = Path(scope.enter_context(TemporaryDirectory()))
        self.config_home = self.root / "config"
        self.data_home = self.root / "data"
        scope.enter_context(patch.dict(os.environ, {
            "XDG_CONFIG_HOME": str(self.config_home),
            "XDG_DATA_HOME": str(self.data_home),
        }, clear=False))

    def test_defaults_and_corrupt_json_fallback(self):
        self.assertEqual(load_settings(), Settings())
        path = settings_path()
        path.parent.mkdir(parents=True)
        path.write_text("{not valid json", encoding="utf-8")
        self.assertEqual(load_settings(), Settings())
        path.write_text("[1, 2, 3]", encoding="utf-8")
        self.assertEqual(load_settings(), Settings())

    def test_save_load_roundtrip_permissions_and_clearing_upstream(self):
        clients = (
            SavedClient(name="Lantern", command="/usr/bin/lantern", folder="/home/u", icon="lantern"),
            SavedClient(name="Proton VPN", command="/usr/bin/protonvpn-app", icon="proton-vpn-logo"),
        )
        saved = Settings(
            command="/usr/bin/lantern",
            folder="/home/u",
            interface="tun0",
            port=2089,
            upstream="127.0.0.3:2080",
            saved_clients=clients,
        )
        save_settings(saved)
        path = settings_path()
        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

        loaded = load_settings()
        self.assertEqual(loaded.command, "/usr/bin/lantern")
        self.assertEqual(loaded.folder, "/home/u")
        self.assertEqual(loaded.interface, "tun0")
        self.assertEqual(loaded.port, 2089)
        self.assertEqual(loaded.upstream, "socks5://127.0.0.3:2080")
        self.assertEqual(loaded.saved_clients, clients)

        cleared = Settings(**{**loaded.__dict__, "upstream": ""})
        save_settings(cleared)
        self.assertEqual(load_settings().upstream, "")

    def test_upstream_strips_credentials_and_sanitizes_invalid_json_fields(self):
        self.assertEqual(sanitize_upstream("socks5://alice:s3cr3t@127.0.0.3:2080"), "socks5://127.0.0.3:2080")
        self.assertEqual(sanitize_upstream("127.0.0.3:2080"), "socks5://127.0.0.3:2080")
        self.assertEqual(sanitize_upstream("   "), "")
        self.assertIsNone(sanitize_upstream("http://127.0.0.1:8080"))

        save_settings(Settings(upstream="socks5://alice:s3cr3t@127.0.0.3:2080"))
        raw = settings_path().read_text(encoding="utf-8")
        self.assertNotIn("alice", raw)
        self.assertNotIn("s3cr3t", raw)
        self.assertEqual(load_settings().upstream, "socks5://127.0.0.3:2080")

        settings_path().write_text(json.dumps({
            "command": 123,
            "interface": "x" * 20,
            "port": True,
            "upstream": "socks5://bob:pw@127.0.0.1:9050",
            "saved_clients": "bad",
        }), encoding="utf-8")
        loaded = load_settings()
        self.assertEqual(loaded.command, "")
        self.assertEqual(loaded.interface, "auto")
        self.assertEqual(loaded.port, 1089)
        self.assertEqual(loaded.upstream, "socks5://127.0.0.1:9050")
        self.assertEqual(loaded.saved_clients, ())

    def test_upsert_and_remove_saved_clients(self):
        items = ()
        items = upsert_saved_client(items, SavedClient(name="Proton VPN", command="/usr/bin/protonvpn-app", icon="proton-vpn-logo"))
        items = upsert_saved_client(items, SavedClient(name="Lantern", command="/usr/bin/lantern", icon="lantern"))
        # Re-upserting with blank name/icon preserves existing metadata and moves to front.
        items = upsert_saved_client(items, SavedClient(name="", command="/usr/bin/protonvpn-app"))
        self.assertEqual([c.command for c in items], ["/usr/bin/protonvpn-app", "/usr/bin/lantern"])
        self.assertEqual(items[0].name, "Proton VPN")
        self.assertEqual(items[0].icon, "proton-vpn-logo")

        items = remove_saved_client(items, "/usr/bin/protonvpn-app")
        self.assertEqual([c.command for c in items], ["/usr/bin/lantern"])


class DesktopSupportTest(unittest.TestCase):
    def setUp(self):
        scope = ExitStack()
        self.addCleanup(scope.close)
        self.root = Path(scope.enter_context(TemporaryDirectory()))
        self.config_home = self.root / "config"
        self.data_home = self.root / "data"
        self.work = self.root / "work"
        self.work.mkdir()
        scope.enter_context(patch.dict(os.environ, {
            "XDG_CONFIG_HOME": str(self.config_home),
            "XDG_DATA_HOME": str(self.data_home),
        }, clear=False))

    def _make_exec(self, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
        path.chmod(0o755)
        return path

    def test_proton_and_nordvpn_detection_through_symlinks(self):
        opt = self.root / "opt"
        usr_bin = self.root / "usr/bin"
        nord_gui_real = self._make_exec(opt / "nordvpn-gui/nordvpn-gui")
        nord_gui_link = usr_bin / "nordvpn-gui"
        usr_bin.mkdir(parents=True, exist_ok=True)
        nord_gui_link.symlink_to(nord_gui_real)
        nordvpnd = self._make_exec(self.root / "usr/sbin/nordvpnd")
        proton = self._make_exec(usr_bin / "protonvpn-app")
        other = self._make_exec(usr_bin / "openvpn")

        self.assertTrue(_is_proton_client(str(proton)))
        self.assertFalse(_is_proton_client(str(other)))

        with patch("vpngate.desktop.SYSTEM_PATH", str(self.root / "usr/sbin")):
            self.assertEqual(_nordvpn_daemon([str(nord_gui_link)]), str(nordvpnd.resolve()))
            self.assertIsNone(_nordvpn_daemon([str(other)]))

    def test_seed_nordvpn_template_copies_only_xslt_safely(self):
        fake_src_dir = self.root / "host-nord-data"
        fake_src_dir.mkdir()
        xslt = fake_src_dir / "ovpn_template.xslt"
        xslt.write_text("<xsl:stylesheet/>", encoding="utf-8")
        (fake_src_dir / "settings.dat").write_text("host-secret", encoding="utf-8")

        dst = self.root / "profile-nord-data"
        dst.mkdir()
        orig_path = desktop.Path

        def redirect(value):
            if value == "/var/lib/nordvpn/data/ovpn_template.xslt":
                return xslt
            return orig_path(value)

        with patch("vpngate.desktop.Path", side_effect=redirect):
            _seed_nordvpn_template(dst)

        self.assertEqual((dst / "ovpn_template.xslt").read_text(encoding="utf-8"), "<xsl:stylesheet/>")
        self.assertEqual(stat.S_IMODE((dst / "ovpn_template.xslt").stat().st_mode), 0o600)
        self.assertFalse((dst / "settings.dat").exists())

        # Missing host template does not raise.
        dst2 = self.root / "profile-nord-data-2"
        dst2.mkdir()
        with patch("vpngate.desktop.Path", side_effect=lambda v: self.root / "missing" if "ovpn_template" in str(v) else orig_path(v)):
            _seed_nordvpn_template(dst2)
        self.assertFalse((dst2 / "ovpn_template.xslt").exists())

    def test_ensure_desktop_icon_alias_creates_safe_hidden_entries(self):
        lantern = self._make_exec(self.root / "bin/lantern")
        nord = self._make_exec(self.root / "bin/nordvpn-gui")
        other = self._make_exec(self.root / "bin/openvpn")

        self.assertIsNone(ensure_desktop_icon_alias(str(other)))

        lantern_alias = ensure_desktop_icon_alias(str(lantern))
        self.assertEqual(lantern_alias, self.data_home / "applications/org.getlantern.lantern.desktop")
        text = lantern_alias.read_text(encoding="utf-8")
        self.assertIn("Icon=lantern\n", text)
        self.assertIn("NoDisplay=true\n", text)
        self.assertIn("X-VPNDock-IconAlias=true\n", text)

        # Does not overwrite pre-existing non-alias user .desktop files.
        nord_desktop = self.data_home / "applications/com.nordvpn.nordvpn-gui.desktop"
        nord_desktop.write_text("[Desktop Entry]\nName=Custom\n", encoding="utf-8")
        self.assertIsNone(ensure_desktop_icon_alias(str(nord)))
        self.assertEqual(nord_desktop.read_text(encoding="utf-8"), "[Desktop Entry]\nName=Custom\n")

    def test_host_gtk_appearance_filters_to_safe_visual_keys(self):
        gtk3 = self.config_home / "gtk-3.0"
        gtk3.mkdir(parents=True)
        (gtk3 / "settings.ini").write_text(
            "[Other]\n"
            "gtk-icon-theme-name=wrong\n"
            "[Settings]\n"
            "gtk-icon-theme-name=breeze\n"
            "gtk-cursor-theme-name=breeze_cursors\n"
            "gtk-modules=evil-module\n"
            "gtk-application-prefer-dark-theme=true\n",
            encoding="utf-8",
        )
        extracted = _host_gtk_appearance()
        self.assertIn("gtk-icon-theme-name=breeze", extracted)
        self.assertIn("gtk-cursor-theme-name=breeze_cursors", extracted)
        self.assertIn("gtk-application-prefer-dark-theme=true", extracted)
        self.assertNotIn("evil-module", extracted)
        self.assertNotIn("wrong", extracted)

    def test_desktop_profile_layout_locking_and_persistence(self):
        exe = self._make_exec(self.root / "bin/myvpn")
        with desktop_profile(str(exe)) as profile:
            for directory in (profile.root, profile.client, profile.config, profile.data,
                              profile.data / "keyrings", profile.state, profile.system):
                self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            (profile.data / "prefs.json").write_text('{"onboarded": true}', encoding="utf-8")
            with self.assertRaisesRegex(DesktopError, "in use by another VPN Dock session"):
                with desktop_profile(str(exe)):
                    pass

        with desktop_profile(str(exe)) as profile_again:
            self.assertEqual((profile_again.data / "prefs.json").read_text(encoding="utf-8"), '{"onboarded": true}')

    def test_desktop_mounts_with_profile_keyring_and_clients(self):
        bin_dir = self.root / "bin"
        lantern = self._make_exec(bin_dir / "lantern")
        self._make_exec(bin_dir / "lanternd")
        nord = self._make_exec(bin_dir / "nordvpn-gui")
        self._make_exec(bin_dir / "nordvpnd")
        proton = self._make_exec(bin_dir / "protonvpn-app")

        fake_tools = {name: "/usr/bin/true" for name in desktop.DESKTOP_TOOLS}
        gtk3 = self.config_home / "gtk-3.0"
        gtk3.mkdir(parents=True)
        (gtk3 / "settings.ini").write_text("[Settings]\ngtk-icon-theme-name=breeze\n", encoding="utf-8")

        with patch("vpngate.desktop._system_tools", return_value=fake_tools), \
             patch("vpngate.desktop.SYSTEM_PATH", str(bin_dir)):
            # 1. Lantern + profile + keyring + WebKitGTK + dotfile symlinks + protected profile.root
            work1 = self.work / "lantern"
            work1.mkdir()
            with desktop_profile(str(lantern)) as profile, \
                 patch("vpngate.desktop.shutil.which", side_effect=lambda name, **_: (
                     str(bin_dir / name) if name in {"lantern", "lanternd"} else "/usr/bin/gnome-keyring-daemon"
                     if name == "gnome-keyring-daemon" else None
                 )), \
                 desktop_keyring(str(lantern)) as keyring:
                args = desktop_mounts(work1, "1.1.1.1", "vpngate0", executable=str(lantern),
                                      keyring=keyring, profile=profile)
                binds = _pair_args(args, "--bind")
                self.assertIn((str(profile.config), f"{HOME}/config"), binds)
                self.assertIn((str(profile.data), f"{HOME}/data"), binds)
                self.assertIn((str(profile.state), f"{HOME}/state"), binds)
                self.assertIn((str(keyring.data), f"{HOME}/data/keyrings"), binds)
                self.assertLess(
                    binds.index((str(profile.data), f"{HOME}/data")),
                    binds.index((str(keyring.data), f"{HOME}/data/keyrings")),
                )
                self.assertIn((str(profile.system / "lantern"), "/var/lib/lantern"), binds)
                symlinks = _pair_args(args, "--symlink")
                self.assertIn((f"{HOME}/config", f"{HOME}/.config"), symlinks)
                self.assertIn((f"{HOME}/data", f"{HOME}/.local/share"), symlinks)
                envs = dict(_pair_args(args, "--setenv"))
                self.assertEqual(envs["WEBKIT_DISABLE_DMABUF_RENDERER"], "1")
                ro_binds = _pair_args(args, "--ro-bind")
                self.assertIn((str(work1 / "desktop/gtk-settings.ini"), f"{HOME}/config/gtk-3.0/settings.ini"), ro_binds)

                bad_work = self.work / "bad"
                bad_work.mkdir()
                with self.assertRaisesRegex(DesktopError, "Choose a program folder"):
                    desktop_mounts(bad_work, "1.1.1.1", "vpngate0",
                                   working_directory=str(profile.root.parent), executable=str(lantern),
                                   profile=profile)

            # 2. NordVPN binds /var/lib/nordvpn and adds nordvpn group
            work2 = self.work / "nord"
            work2.mkdir()
            with desktop_profile(str(nord)) as profile, patch("vpngate.desktop.shutil.which", return_value=str(bin_dir / "nordvpnd")):
                args = desktop_mounts(work2, "1.1.1.1", "vpngate0", executable=str(nord), profile=profile)
                binds = _pair_args(args, "--bind")
                self.assertIn((str(profile.system / "nordvpn"), "/var/lib/nordvpn"), binds)
                self.assertIn("nordvpn:x:0:root", (work2 / "desktop/group").read_text(encoding="utf-8"))

            # 3. Proton VPN binds /etc/Proton (and fails clearly if /etc/Proton is missing)
            work3 = self.work / "proton"
            work3.mkdir()
            with desktop_profile(str(proton)) as profile:
                if Path("/etc/Proton").is_dir():
                    args = desktop_mounts(work3, "1.1.1.1", "vpngate0", executable=str(proton), profile=profile)
                    self.assertIn((str(profile.system / "proton"), "/etc/Proton"), _pair_args(args, "--bind"))
                orig_path = desktop.Path
                with patch("vpngate.desktop.Path", side_effect=lambda *p: (
                    self.root / "no-such-etc-proton" if p == ("/etc/Proton",) else orig_path(*p)
                )):
                    work4 = self.work / "proton-missing"
                    work4.mkdir()
                    with self.assertRaisesRegex(DesktopError, "/etc/Proton"):
                        desktop_mounts(work4, "1.1.1.1", "vpngate0", executable=str(proton), profile=profile)


if __name__ == "__main__":
    unittest.main()
