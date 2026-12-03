"""Tests for UI settings persistence, client profiles, daemons, and icon helpers."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
import stat
import struct
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from vpngate import __version__, core, desktop, ui
from vpngate.desktop import (
    DesktopError,
    HOME,
    NM_BRIDGE,
    NM_VETH_PEER,
    NM_VETH_PORT,
    _host_gtk_appearance,
    _is_proton_client,
    _nm_config,
    _nordvpn_daemon,
    _seed_nordvpn_template,
    _stage_nm_vpn_plugins,
    _stage_xauthority,
    _uplink_default_route,
    _x11_display_socket,
    desktop_dependencies,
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
            if flag in {"--bind", "--ro-bind", "--dev-bind", "--symlink", "--setenv"} and index + 2 < len(args):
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


class _DesktopPathProxy:
    home = staticmethod(Path.home)

    def __init__(self, overrides):
        self._overrides = overrides

    def __call__(self, *parts):
        if parts in self._overrides:
            return self._overrides[parts]
        return Path(*parts)


class DesktopSupportTest(unittest.TestCase):
    def setUp(self):
        scope = ExitStack()
        self.addCleanup(scope.close)
        self.root = Path(scope.enter_context(TemporaryDirectory()))
        self.config_home = self.root / "config"
        self.data_home = self.root / "data"
        self.work = self.root / "work"
        self.work.mkdir()
        self.fake_nm_etc = self.root / "etc-NetworkManager"
        self.fake_nm_etc.mkdir()
        scope.enter_context(patch.dict(os.environ, {
            "XDG_CONFIG_HOME": str(self.config_home),
            "XDG_DATA_HOME": str(self.data_home),
        }, clear=False))

    def _desktop_path_patch(self, extra=None):
        overrides = {("/etc/NetworkManager",): self.fake_nm_etc}
        if extra:
            overrides.update(extra)
        return patch("vpngate.desktop.Path", new=_DesktopPathProxy(overrides))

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
                              profile.data / "keyrings", profile.state, profile.system, profile.cache):
                self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(profile.machine_id.stat().st_mode), 0o600)
            first_machine_id = profile.machine_id.read_text(encoding="utf-8")
            self.assertRegex(first_machine_id, r"^[0-9a-f]{32}\n$")
            if Path("/etc/machine-id").is_file():
                self.assertNotEqual(first_machine_id, Path("/etc/machine-id").read_text(encoding="utf-8"))
            (profile.data / "prefs.json").write_text('{"onboarded": true}', encoding="utf-8")
            with self.assertRaisesRegex(DesktopError, "in use by another VPN Dock session"):
                with desktop_profile(str(exe)):
                    pass

        with desktop_profile(str(exe)) as profile_again:
            self.assertEqual((profile_again.data / "prefs.json").read_text(encoding="utf-8"), '{"onboarded": true}')
            self.assertEqual(profile_again.machine_id.read_text(encoding="utf-8"), first_machine_id)

        # Pre-existing legacy profiles without machine-id or cache upgrade cleanly.
        legacy_exe = self._make_exec(self.root / "bin/legacyvpn")
        with desktop_profile(str(legacy_exe)) as legacy:
            legacy_mid = legacy.machine_id
            legacy_cache = legacy.cache
        legacy_mid.unlink()
        legacy_cache.rmdir()
        with desktop_profile(str(legacy_exe)) as upgraded:
            self.assertTrue(upgraded.cache.is_dir())
            self.assertEqual(stat.S_IMODE(upgraded.machine_id.stat().st_mode), 0o600)

        other_exe = self._make_exec(self.root / "bin/othervpn")
        with desktop_profile(str(other_exe)) as other_profile:
            self.assertNotEqual(other_profile.machine_id.read_text(encoding="utf-8"), first_machine_id)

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
             patch("vpngate.desktop.SYSTEM_PATH", str(bin_dir)), \
             self._desktop_path_patch():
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
                self.assertIn((str(profile.cache), f"{HOME}/cache"), binds)
                self.assertIn((str(profile.state), f"{HOME}/state"), binds)
                self.assertEqual(
                    (work1 / "desktop/machine-id").read_text(encoding="utf-8"),
                    profile.machine_id.read_text(encoding="utf-8"),
                )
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
                self.assertEqual(envs["DOTNET_BUNDLE_EXTRACT_BASE_DIR"], f"{HOME}/cache/dotnet")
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
                with self._desktop_path_patch({("/etc/Proton",): self.root / "no-such-etc-proton"}):
                    work4 = self.work / "proton-missing"
                    work4.mkdir()
                    with self.assertRaisesRegex(DesktopError, "/etc/Proton"):
                        desktop_mounts(work4, "1.1.1.1", "vpngate0", executable=str(proton), profile=profile)

    def test_nm_config_leaves_bridge_managed_and_peer_unmanaged(self):
        cfg = _nm_config("vpd-ingress")
        unmanaged_line = next(line for line in cfg.splitlines() if line.startswith("unmanaged-devices="))
        self.assertIn(f"interface-name:{NM_VETH_PEER}", unmanaged_line)
        self.assertIn("interface-name:vpngate0", unmanaged_line)
        self.assertIn("interface-name:vpd-ingress", unmanaged_line)
        self.assertNotIn(f"interface-name:{NM_BRIDGE}", unmanaged_line)
        self.assertNotIn(f"interface-name:{NM_VETH_PORT}", unmanaged_line)

    def test_stage_nm_vpn_plugins_copies_regular_specs_and_libs_only(self):
        plugin_dir = self.root / "vpn-specs"
        plugin_dir.mkdir()
        (plugin_dir / "nm-protun.name").write_text("[VPN Connection]\nname=protun\n", encoding="utf-8")
        (plugin_dir / "ignore.txt").write_text("ignored", encoding="utf-8")
        (plugin_dir / "symlink.name").symlink_to(plugin_dir / "nm-protun.name")

        lib_dir = self.root / "nm-libs"
        lib_dir.mkdir()
        so_file = lib_dir / "libnm-vpn-plugin-openvpn.so"
        so_file.write_bytes(b"ELF")
        so_file.chmod(0o755)
        (lib_dir / "libnm-vpn-plugin-link.so").symlink_to(so_file)
        (lib_dir / "libnm-device-plugin-wifi.so").write_bytes(b"ELF")

        data = self.root / "desktop-data"
        data.mkdir()
        # Pass duplicate/symlinked paths to verify resolved deduplication.
        link_plugin_dir = self.root / "vpn-specs-link"
        link_plugin_dir.symlink_to(plugin_dir)

        args = _stage_nm_vpn_plugins(
            data,
            plugin_dirs=(str(plugin_dir), str(link_plugin_dir), str(self.root / "missing")),
            lib_dirs=(str(lib_dir), str(self.root / "missing-libs")),
        )
        ro_binds = dict(_pair_args(args, "--ro-bind"))
        staged_spec_dirs = [src for src, dst in ro_binds.items() if dst == str(plugin_dir.resolve())]
        self.assertEqual(len(staged_spec_dirs), 1)
        staged_dir = Path(staged_spec_dirs[0])
        self.assertTrue((staged_dir / "nm-protun.name").is_file())
        self.assertEqual(stat.S_IMODE((staged_dir / "nm-protun.name").stat().st_mode), 0o644)
        self.assertFalse((staged_dir / "ignore.txt").exists())
        self.assertFalse((staged_dir / "symlink.name").exists())

        staged_libs = [src for src, dst in ro_binds.items() if dst == str(so_file.resolve())]
        self.assertEqual(len(staged_libs), 1)
        self.assertEqual(stat.S_IMODE(Path(staged_libs[0]).stat().st_mode), 0o755)
        self.assertFalse(any("link.so" in dst or "device-plugin" in dst for dst in ro_binds.values()))

    def test_desktop_mounts_includes_nm_openvpn_identity_uplink_and_plugins(self):
        fake_tools = {name: "/usr/bin/true" for name in desktop.DESKTOP_TOOLS}
        exe = self._make_exec(self.root / "bin/openvpn")
        work = self.work / "nm"
        work.mkdir()
        with patch("vpngate.desktop._system_tools", return_value=fake_tools), \
             self._desktop_path_patch():
            args = desktop_mounts(work, "1.1.1.1", "vpd-ingress", executable=str(exe))

        passwd_text = (work / "desktop/passwd").read_text(encoding="utf-8")
        group_text = (work / "desktop/group").read_text(encoding="utf-8")
        self.assertIn("nm-openvpn:x:0:0:", passwd_text)
        self.assertIn("nm-openvpn:x:0:", group_text)
        envs = dict(_pair_args(args, "--setenv"))
        self.assertEqual(envs["VPNDOCK_UPLINK"], "vpd-ingress")
        if Path("/usr/lib/NetworkManager/VPN").is_dir() and any(Path("/usr/lib/NetworkManager/VPN").glob("*.name")):
            ro_binds = dict(_pair_args(args, "--ro-bind"))
            self.assertIn(str(Path("/usr/lib/NetworkManager/VPN").resolve()), ro_binds.values())

    def test_uplink_default_route_parses_gateway_onlink_and_fallback(self):
        with patch("vpngate.desktop.subprocess.run", return_value=subprocess.CompletedProcess(
            ["ip"], 0, json.dumps([{"dst": "default", "gateway": "10.0.0.1", "flags": ["onlink"]}]), "",
        )):
            self.assertEqual(_uplink_default_route("ip", "vpngate0"), ("10.0.0.1", True))

        with patch("vpngate.desktop.subprocess.run", return_value=subprocess.CompletedProcess(
            ["ip"], 0, json.dumps([{"dst": "default", "dev": "vpd-ingress"}]), "",
        )):
            self.assertEqual(_uplink_default_route("ip", "vpd-ingress"), (None, False))

        with patch("vpngate.desktop.subprocess.run", side_effect=[
            subprocess.CompletedProcess(["ip"], 0, "[]", ""),
            subprocess.CompletedProcess(["ip"], 0, json.dumps([{"dst": "1.1.1.1", "gateway": "198.51.100.2", "dev": "vpd-ingress"}]), ""),
        ]):
            self.assertEqual(_uplink_default_route("ip", "vpd-ingress"), ("198.51.100.2", False))

    def test_core_excludes_internal_nm_interfaces(self):
        for iface in (NM_BRIDGE, NM_VETH_PORT, NM_VETH_PEER):
            self.assertFalse(core.Gateway._vpn_link({"ifname": iface, "linkinfo": {"info_kind": "tun", "info_data": {"type": "tun"}}}))
            with self.assertRaises(core.GatewayError):
                core.Config(command="/bin/true", interface=iface, port=1089).argv()

    def test_version_and_help_sections_cover_clients_and_protocols(self):
        self.assertEqual(__version__, "1.0.1")
        self.assertGreaterEqual(len(ui.HELP_SECTIONS), 5)
        rendered = "\n".join(
            f"{title}\n" + "\n".join(f"{lead}: {detail}" for lead, detail in items)
            for title, items in ui.HELP_SECTIONS
        )
        for expected in (
            "127.0.0.1",
            "Proton VPN",
            "Use Proton VPN protocols",
            "Lantern",
            "NordVPN",
            "Carburetor",
            "v2rayN",
            "Throne",
            "X11/XWayland",
            "Flatpak",
            "~/.config/vpndock/",
            "wireproxy",
            "openvpn",
            "--auth-user-pass",
            "chmod 600",
            "update-resolv-conf",
            "--disable-dco",
            "UDP ASSOCIATE",
            "Run in terminal window",
            ".tcp.ovpn",
            "machine-id",
            "Add custom command",
        ):
            self.assertIn(expected, rendered)

    @staticmethod
    def _pack_xauth(records):
        blob = bytearray()
        for fam, addr, num, name, data in records:
            blob.extend(struct.pack(">HH", fam, len(addr)))
            blob.extend(addr)
            blob.extend(struct.pack(">H", len(num)))
            blob.extend(num)
            blob.extend(struct.pack(">H", len(name)))
            blob.extend(name)
            blob.extend(struct.pack(">H", len(data)))
            blob.extend(data)
        return bytes(blob)

    @staticmethod
    def _unpack_xauth(raw):
        out = []
        idx = 0
        while idx < len(raw):
            fam, alen = struct.unpack_from(">HH", raw, idx)
            idx += 4
            addr = raw[idx:idx + alen]
            idx += alen
            nlen = struct.unpack_from(">H", raw, idx)[0]
            idx += 2
            num = raw[idx:idx + nlen]
            idx += nlen
            mlen = struct.unpack_from(">H", raw, idx)[0]
            idx += 2
            name = raw[idx:idx + mlen]
            idx += mlen
            dlen = struct.unpack_from(">H", raw, idx)[0]
            idx += 2
            data = raw[idx:idx + dlen]
            idx += dlen
            out.append((fam, addr, num, name, data))
        return out

    def test_x11_display_resolution_xauthority_rewriting_and_desktop_mounts(self):
        fake_tools = {name: "/usr/bin/true" for name in desktop.DESKTOP_TOOLS}
        rt_dir = self.root / "rt"
        rt_dir.mkdir(mode=0o700)
        wayland_sock = rt_dir / "wayland-5"
        with socket.socket(socket.AF_UNIX) as srv:
            srv.bind(str(wayland_sock))

        x11_dir = self.root / "x11-unix"
        x11_dir.mkdir()
        x11_sock = x11_dir / "X7"
        with socket.socket(socket.AF_UNIX) as srv:
            srv.bind(str(x11_sock))

        cookie = b"\x11" * 16
        wild_cookie = b"\x22" * 16
        src_xauth = rt_dir / "xauth_src"
        src_xauth.write_bytes(self._pack_xauth([
            (desktop._XAUTH_FAMILY_LOCAL, b"fedora", b"7", b"MIT-MAGIC-COOKIE-1", cookie),
            (desktop._XAUTH_FAMILY_LOCAL, b"fedora", b"7", b"MIT-MAGIC-COOKIE-1", cookie),
            (desktop._XAUTH_FAMILY_LOCAL, b"fedora", b"9", b"MIT-MAGIC-COOKIE-1", b"\x33" * 16),
            (0x0000, b"\x7f\x00\x00\x01", b"7", b"MIT-MAGIC-COOKIE-1", b"\x44" * 16),
            (desktop._XAUTH_FAMILY_WILD, b"", b"7", b"MIT-MAGIC-COOKIE-1", wild_cookie),
        ]))
        src_xauth.chmod(0o600)

        staged = _stage_xauthority(src_xauth, "7", self.root / "staged_xauth")
        self.assertIsNotNone(staged)
        self.assertEqual(stat.S_IMODE(staged.stat().st_mode), 0o600)
        parsed = self._unpack_xauth(staged.read_bytes())
        self.assertEqual(parsed, [
            (desktop._XAUTH_FAMILY_LOCAL, b"vpndock", b"7", b"MIT-MAGIC-COOKIE-1", cookie),
            (desktop._XAUTH_FAMILY_WILD, b"", b"7", b"MIT-MAGIC-COOKIE-1", wild_cookie),
        ])

        bad_xauth = rt_dir / "xauth_bad"
        bad_xauth.write_bytes(b"\x01\x00\x00\x10short")
        self.assertIsNone(_stage_xauthority(bad_xauth, "7", self.root / "staged_bad"))
        big_xauth = rt_dir / "xauth_big"
        big_xauth.write_bytes(b"\x00" * (desktop._MAX_XAUTH_BYTES + 1))
        self.assertIsNone(_stage_xauthority(big_xauth, "7", self.root / "staged_big"))

        # Verify _dri_render_nodes returns only regular char renderD* nodes (no card* or symlinks).
        fake_dri = self.root / "fake-dri"
        fake_dri.mkdir()
        render128 = fake_dri / "renderD128"
        card1 = fake_dri / "card1"
        render_link = fake_dri / "renderD129"
        render128.touch()
        card1.touch()
        render_link.symlink_to(render128)
        with patch("vpngate.desktop.stat.S_ISCHR", return_value=True), \
             self._desktop_path_patch({("/dev/dri",): fake_dri}):
            self.assertEqual(desktop._dri_render_nodes(), [render128])

        with patch("vpngate.desktop._system_tools", return_value=fake_tools), \
             patch("vpngate.desktop._dri_render_nodes", return_value=[render128]), \
             self._desktop_path_patch({("/tmp/.X11-unix",): x11_dir}):
            # 1. Both Wayland and X11 active -> exposes Wayland + X11 (MIT-SHM without --unshare-ipc) + renderD*.
            with patch.dict(os.environ, {
                "XDG_RUNTIME_DIR": str(rt_dir),
                "WAYLAND_DISPLAY": "wayland-5",
                "DISPLAY": "unix:7.0",
                "XAUTHORITY": str(src_xauth),
            }, clear=False):
                dep_both = desktop_dependencies(require_display=True)
                self.assertEqual(dep_both.wayland, wayland_sock.resolve())
                self.assertEqual(dep_both.x11_socket, x11_sock)
                self.assertEqual(dep_both.x11_display, ":7.0")
                self.assertEqual(dep_both.x11_authority, src_xauth.resolve())

                work1 = self.work / "both"
                work1.mkdir()
                args1 = desktop_mounts(work1, "1.1.1.1", "vpngate0", require_display=True)
                ro_binds1 = _pair_args(args1, "--ro-bind")
                dev_binds1 = _pair_args(args1, "--dev-bind")
                envs1 = dict(_pair_args(args1, "--setenv"))
                self.assertNotIn("--unshare-ipc", args1)
                self.assertIn((str(render128), str(render128)), dev_binds1)
                self.assertIn((str(wayland_sock.resolve()), f"{desktop.RUNTIME}/wayland"), ro_binds1)
                self.assertIn((str(x11_sock), "/tmp/.X11-unix/X7"), ro_binds1)
                self.assertIn((str(work1 / "desktop/Xauthority"), f"{desktop.RUNTIME}/Xauthority"), ro_binds1)
                self.assertEqual(envs1["DISPLAY"], ":7.0")
                self.assertEqual(envs1["XAUTHORITY"], f"{desktop.RUNTIME}/Xauthority")
                self.assertEqual(envs1["QT_QPA_PLATFORM"], "wayland;xcb")

            # 2. Pure X11 without Wayland -> X11 environment variables are set, no --unshare-ipc, renderD* bound.
            with patch.dict(os.environ, {
                "XDG_RUNTIME_DIR": str(rt_dir),
                "WAYLAND_DISPLAY": "",
                "DISPLAY": ":7",
                "XAUTHORITY": str(src_xauth),
            }, clear=False):
                dep_x11 = desktop_dependencies(require_display=True)
                self.assertIsNone(dep_x11.wayland)
                self.assertEqual(dep_x11.x11_socket, x11_sock)

                work2 = self.work / "x11only"
                work2.mkdir()
                args2 = desktop_mounts(work2, "1.1.1.1", "vpngate0", require_display=True)
                envs2 = dict(_pair_args(args2, "--setenv"))
                dev_binds2 = _pair_args(args2, "--dev-bind")
                self.assertNotIn("--unshare-ipc", args2)
                self.assertIn((str(render128), str(render128)), dev_binds2)
                self.assertNotIn("WAYLAND_DISPLAY", envs2)
                self.assertEqual(envs2["XDG_SESSION_TYPE"], "x11")
                self.assertEqual(envs2["GDK_BACKEND"], "x11")
                self.assertEqual(envs2["QT_QPA_PLATFORM"], "xcb")
                self.assertEqual(envs2["DISPLAY"], ":7")
                self.assertEqual(envs2["XAUTHORITY"], f"{desktop.RUNTIME}/Xauthority")

            # 3. Pure Wayland (no X11) keeps --unshare-ipc while exposing renderD*.
            with patch.dict(os.environ, {
                "XDG_RUNTIME_DIR": str(rt_dir),
                "WAYLAND_DISPLAY": "wayland-5",
                "DISPLAY": "",
                "XAUTHORITY": "",
            }, clear=False):
                work3 = self.work / "wlonly"
                work3.mkdir()
                args3 = desktop_mounts(work3, "1.1.1.1", "vpngate0", require_display=True)
                self.assertIn("--unshare-ipc", args3)
                self.assertIn((str(render128), str(render128)), _pair_args(args3, "--dev-bind"))

            # 4. Minimal mode keeps --unshare-ipc and never exposes /dev/dri, and no display fails closed.
            with patch.dict(os.environ, {
                "XDG_RUNTIME_DIR": str(rt_dir),
                "WAYLAND_DISPLAY": "",
                "DISPLAY": "",
                "XAUTHORITY": "",
            }, clear=False):
                self.assertEqual(_x11_display_socket(), (None, None, None))
                with self.assertRaisesRegex(DesktopError, "Wayland or X11"):
                    desktop_dependencies(require_display=True)
                work4 = self.work / "minimal"
                work4.mkdir()
                args4 = desktop_mounts(work4, "1.1.1.1", "vpngate0", minimal=True)
                self.assertIn("--unshare-ipc", args4)
                self.assertNotIn("/dev/dri", args4)
                self.assertNotIn((str(render128), str(render128)), _pair_args(args4, "--dev-bind"))


if __name__ == "__main__":
    unittest.main()
