"""Tests for built-in WireGuard .conf, 1-click OpenVPN auth, 5-category catalog, and UI."""

import asyncio
from contextlib import ExitStack
import errno
import json
import os
from pathlib import Path
import select
import shutil
import socket
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import time
import unittest
from unittest.mock import patch

from vpngate import bridge_worker, catalog, core, desktop, local_proxy, openvpn_config, settings, ui, wireguard

_VALID_KEY_A = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
_VALID_KEY_B = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
_VALID_KEY_C = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="


def _find_test_sing_box() -> str | None:
    try:
        return core.find_sing_box()
    except core.SingBoxMissingError:
        alt = Path.home() / ".local/lib/antigravity-network/sing-box"
        if alt.is_file() and os.access(alt, os.X_OK):
            return str(alt)
        return None


class _FakeDesktopEntry:
    def __init__(
        self,
        *,
        app_id="",
        name="",
        exec_line="",
        icon="",
        path="",
        show=True,
        nodisplay=False,
        hidden=False,
        terminal=False,
        fields=None,
    ):
        self._id = app_id
        self._name = name
        self._show = show
        self._fields = {
            "Exec": exec_line,
            "Icon": icon,
            "Path": path,
            **(fields or {}),
        }
        self._bools = {"NoDisplay": nodisplay, "Hidden": hidden, "Terminal": terminal}

    def should_show(self):
        return self._show

    def get_id(self):
        return self._id

    def get_display_name(self):
        return self._name

    def get_string(self, key):
        return self._fields.get(key, "")

    def get_boolean(self, key):
        return bool(self._bools.get(key, False))

    def get_icon(self):
        return None

    def get_filename(self):
        return self._fields.get("_filename")


class WireGuardEngineTest(unittest.TestCase):
    def test_parse_wireproxy_style_and_multipeer_configs_and_singbox_check(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            wg_conf = root / "wg-NL.conf"
            wg_conf.write_text(
                "[Interface]\n"
                "# Bouncing = 6\n"
                f"PrivateKey = {_VALID_KEY_A} ; inline comment\n"
                "Address = 10.2.0.2, fc00::2\n"
                "DNS = 10.2.0.1, search.example\n"
                "\n"
                "[Peer]\n"
                f"PublicKey = {_VALID_KEY_B}\n"
                f"PresharedKey = {_VALID_KEY_C}\n"
                "AllowedIPs = 0.0.0.0/0, ::/0\n"
                "Endpoint = 89.105.214.199:51820\n"
                "PersistentKeepalive = 25\n"
                "Reserved = 1, 2, 3\n"
                "\n"
                "[Socks5]\n"
                "BindAddress = 127.0.0.1:1091\n",
                encoding="utf-8",
            )
            profile = wireguard.parse_wireguard_config(wg_conf)
            self.assertEqual(profile.addresses, ("10.2.0.2/32", "fc00::2/128"))
            self.assertEqual(profile.dns, ("10.2.0.1",))
            self.assertEqual(profile.mtu, wireguard.DEFAULT_WG_MTU)
            self.assertEqual(len(profile.peers), 1)
            self.assertEqual(profile.peers[0].endpoint_host, "89.105.214.199")
            self.assertEqual(profile.peers[0].endpoint_port, 51820)
            self.assertEqual(profile.peers[0].reserved, (1, 2, 3))
            self.assertIn("89.105.214.199:51820", wireguard.summarize_wireguard_profile(profile))

            sb_cfg = wireguard.build_singbox_wireguard_config(profile)
            self.assertEqual(sb_cfg["inbounds"][0]["listen_port"], wireguard.WG_PROXY_PORT)
            self.assertEqual(sb_cfg["endpoints"][0]["type"], "wireguard")
            self.assertEqual(sb_cfg["endpoints"][0]["mtu"], wireguard.DEFAULT_WG_MTU)
            self.assertFalse(any(srv.get("tag") == "bootstrap-dns" for srv in sb_cfg["dns"]["servers"]))

            # Domain endpoint + base64 Reserved on Interface + IPv6 literal peer
            domain_conf = root / "domain.conf"
            domain_conf.write_text(
                "[Interface]\n"
                f"PrivateKey = {_VALID_KEY_A}\n"
                "Address = 10.7.0.2/24\n"
                "MTU = 1280\n"
                "Reserved = AQID\n"
                "\n"
                "[Peer]\n"
                f"PublicKey = {_VALID_KEY_B}\n"
                "Endpoint = nl-free.example.net:51820\n"
                "\n"
                "[Peer]\n"
                f"PublicKey = {_VALID_KEY_C}\n"
                "Endpoint = [2001:db8::1]:443\n"
                "AllowedIPs = 192.168.0.0/16\n",
                encoding="utf-8",
            )
            domain_profile = wireguard.parse_wireguard_config(domain_conf)
            self.assertEqual(domain_profile.mtu, 1280)
            self.assertEqual(domain_profile.peers[0].reserved, (1, 2, 3))
            self.assertEqual(domain_profile.peers[1].endpoint_host, "2001:db8::1")
            sb_domain_cfg = wireguard.build_singbox_wireguard_config(domain_profile)
            self.assertTrue(any(srv.get("tag") == "bootstrap-dns" for srv in sb_domain_cfg["dns"]["servers"]))
            self.assertEqual(sb_domain_cfg["endpoints"][0]["domain_resolver"], "bootstrap-dns")

            if sb := _find_test_sing_box():
                for idx, cfg in enumerate((sb_cfg, sb_domain_cfg)):
                    out_json = root / f"sb-{idx}.json"
                    out_json.write_text(json.dumps(cfg), encoding="utf-8")
                    res = subprocess.run([sb, "check", "-c", str(out_json)], capture_output=True, text=True)
                    self.assertEqual(res.returncode, 0, msg=res.stderr)
                if bwrap := shutil.which("bwrap"):
                    work_dir = root / "work"
                    work_dir.mkdir()
                    mounts = desktop.desktop_mounts(
                        work_dir, "1.1.1.1", "vpngate0",
                        sing_box=sb, minimal=True,
                    )
                    self.assertIn((str(Path(sb).resolve()), f"{desktop.RUNTIME}/sing-box"),
                                  [(mounts[i + 1], mounts[i + 2]) for i in range(len(mounts)) if mounts[i] == "--ro-bind"])
                    bwrap_res = subprocess.run([
                        bwrap, "--ro-bind", "/", "/", "--tmpfs", "/run", "--dir", desktop.RUNTIME,
                        "--ro-bind", str(Path(sb).resolve()), f"{desktop.RUNTIME}/sing-box",
                        "--ro-bind", str(root / "sb-0.json"), f"{desktop.RUNTIME}/wg.json",
                        "--", f"{desktop.RUNTIME}/sing-box", "check", "-c", f"{desktop.RUNTIME}/wg.json",
                    ], capture_output=True, text=True)
                    self.assertEqual(bwrap_res.returncode, 0, msg=bwrap_res.stderr)

    def test_wireguard_parse_errors_and_resolve_launch(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad_key = root / "badkey.conf"
            bad_key.write_text(
                f"[Interface]\nPrivateKey = not-base64!!\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {_VALID_KEY_B}\nEndpoint = 1.2.3.4:51820\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "PrivateKey"):
                wireguard.parse_wireguard_config(bad_key)

            no_peer = root / "nopeer.conf"
            no_peer.write_text(f"[Interface]\nPrivateKey = {_VALID_KEY_A}\nAddress = 10.0.0.2/32\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Peer"):
                wireguard.parse_wireguard_config(no_peer)

            good = root / "good.conf"
            good.write_text(
                f"[Interface]\nPrivateKey = {_VALID_KEY_A}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {_VALID_KEY_B}\nEndpoint = 1.2.3.4:51820\n",
                encoding="utf-8",
            )
            cmd = wireguard.wireguard_command(good)
            self.assertEqual(core.display_command_name(cmd), "WireGuard · good.conf")
            self.assertEqual(Path(wireguard.extract_wireguard_config_path(cmd)).resolve(), good.resolve())

            spec = core.Config(cmd, "auto", 1089).resolve_launch()
            self.assertEqual(spec.builtin, "wireguard")
            self.assertEqual(spec.config_file, good.resolve())

            with self.assertRaisesRegex(core.GatewayError, "interface to auto"):
                core.Config(cmd, "wg0", 1089).resolve_launch()
            with self.assertRaisesRegex(core.GatewayError, "without a terminal window"):
                core.Config(cmd, "auto", 1089, terminal=True).resolve_launch()


class OpenVPNConfigAndAuthTest(unittest.TestCase):
    def setUp(self):
        scope = ExitStack()
        self.addCleanup(scope.close)
        self.root = Path(scope.enter_context(TemporaryDirectory()))
        self.config_home = self.root / "config"
        scope.enter_context(patch.dict(os.environ, {"XDG_CONFIG_HOME": str(self.config_home)}, clear=False))

    def test_inspect_ovpn_and_private_auth_storage(self):
        ovpn = self.root / "proton.tcp.ovpn"
        ovpn.write_text(
            "client\nproto tcp\nremote 109.204.35.233 443\nremote 109.204.35.233 8443\n"
            "auth-user-pass\n"
            "<ca>\n# auth-user-pass inside cert ignored\n</ca>\n",
            encoding="utf-8",
        )
        info = openvpn_config.inspect_ovpn(ovpn)
        self.assertTrue(info.needs_auth)
        self.assertFalse(info.has_auth_file)
        self.assertEqual(info.proto, "tcp")
        self.assertEqual(info.remotes, ("109.204.35.233:443", "109.204.35.233:8443"))
        self.assertIn("Login required", openvpn_config.summarize_openvpn_info(info))

        with self.assertRaisesRegex(ValueError, "line breaks"):
            openvpn_config.save_openvpn_auth(ovpn, "alice\nbob", "pw")

        auth_file = openvpn_config.save_openvpn_auth(ovpn, "alice", "s3cr3t-pw!")
        self.assertEqual(stat.S_IMODE(auth_file.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(auth_file.stat().st_mode), 0o600)
        self.assertTrue(openvpn_config.has_saved_openvpn_auth(ovpn))
        user, has_pw = openvpn_config.load_openvpn_username(ovpn)
        self.assertEqual((user, has_pw), ("alice", True))
        self.assertIn("Saved login (alice)", openvpn_config.summarize_openvpn_info(info))

        # Credentials are never placed into settings.json.
        settings.save_settings(settings.Settings(command=openvpn_config.openvpn_command(ovpn)))
        self.assertNotIn("s3cr3t-pw!", settings.settings_path().read_text(encoding="utf-8"))

        fake_ovpn_bin = self.root / "bin/openvpn"
        fake_ovpn_bin.parent.mkdir()
        fake_ovpn_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_ovpn_bin.chmod(0o755)
        with patch("vpngate.core.shutil.which", return_value=str(fake_ovpn_bin)):
            spec = core.Config(openvpn_config.openvpn_command(ovpn), "auto", 1089).resolve_launch()
            self.assertEqual(spec.builtin, "openvpn")
            self.assertEqual(spec.auth_file, auth_file)
            self.assertEqual(spec.argv[-2:], ["--auth-user-pass", f"{desktop.RUNTIME}/openvpn.auth"])
            self.assertNotIn("--mssfix", spec.argv)

            # Upstream SOCKS5 mode clamps MSS to 1280 for OpenVPN over vpd-ingress (MTU 1400).
            spec_upstream = core.Config(
                openvpn_config.openvpn_command(ovpn), "auto", 1089, upstream="socks5://127.0.0.1:2080",
            ).resolve_launch()
            self.assertIn("--mssfix", spec_upstream.argv)
            idx = spec_upstream.argv.index("--mssfix")
            self.assertEqual(spec_upstream.argv[idx + 1], "1280")

            # Ask-in-terminal mode does not pass saved --auth-user-pass
            ask_cmd = openvpn_config.openvpn_command(ovpn, ask_auth=True)
            spec_ask = core.Config(ask_cmd, "auto", 1089).resolve_launch()
            self.assertIsNone(spec_ask.auth_file)
            self.assertEqual(spec_ask.argv, [str(fake_ovpn_bin), "--config", str(ovpn.resolve())])

            # Clearing credentials requires credentials or ask-auth
            openvpn_config.clear_openvpn_auth(ovpn)
            self.assertFalse(openvpn_config.has_saved_openvpn_auth(ovpn))
            with self.assertRaisesRegex(core.GatewayError, "username and password"):
                core.Config(openvpn_config.openvpn_command(ovpn), "auto", 1089).resolve_launch()

    def test_protected_extra_blocks_arbitrary_client_mounting_openvpn_auth(self):
        ovpn = self.root / "p.ovpn"
        ovpn.write_text("client\nauth-user-pass\n", encoding="utf-8")
        auth_file = openvpn_config.save_openvpn_auth(ovpn, "alice", "secret")
        work = self.root / "work"
        work.mkdir()
        with self.assertRaisesRegex(desktop.DesktopError, "private configuration"):
            desktop.desktop_mounts(
                work, "1.1.1.1", "vpngate0",
                executable="/usr/bin/true",
                command_args=["/usr/bin/true", "--steal", str(auth_file)],
                protected_extra=(openvpn_config.openvpn_auth_dir(),),
                minimal=True,
            )


class CatalogAndMinimalDesktopTest(unittest.TestCase):
    def test_5_category_catalog_classification_and_filtering(self):
        fake_apps = [
            _FakeDesktopEntry(app_id="proton.vpn.app.gtk.desktop", name="Proton VPN", exec_line="protonvpn-app", icon="proton-vpn-logo"),
            _FakeDesktopEntry(app_id="nordvpn-gui.desktop", name="NordVPN", exec_line="nordvpn-gui", icon="nordvpn-gui"),
            _FakeDesktopEntry(app_id="com.nordvpn.nordvpn-gui.desktop", name="NordVPN", exec_line="", icon="nordvpn-gui", show=False, nodisplay=True, fields={"X-VPNDock-IconAlias": "true"}),
            _FakeDesktopEntry(app_id="lantern.desktop", name="Lantern", exec_line="lantern %U", icon="lantern"),
            _FakeDesktopEntry(app_id="org.getlantern.lantern.desktop", name="Lantern", exec_line="", icon="lantern", show=False, nodisplay=True),
            _FakeDesktopEntry(app_id="io.frama.tractor.carburetor.desktop", name="Carburetor", exec_line="/usr/bin/flatpak run --command=gapplication io.frama.tractor.carburetor launch io.frama.tractor.carburetor", icon="io.frama.tractor.carburetor"),
            _FakeDesktopEntry(app_id="v2rayn.desktop", name="v2rayN", exec_line="/opt/v2rayN/v2rayN", icon="v2rayn"),
            _FakeDesktopEntry(app_id="throne.desktop", name="Throne", exec_line="/home/u/ExApps/Throne/Throne %U", icon="throne"),
            _FakeDesktopEntry(app_id="debian13-box-psiphonlinuxgui.desktop", name="Psiphon", exec_line="/usr/bin/distrobox-enter -n box -- psiphon", icon="psiphon"),
            _FakeDesktopEntry(app_id="io.github.vpndock.VpnDock.desktop", name="VPN Dock", exec_line="vpndock", icon="io.github.vpndock.VpnDock"),
            _FakeDesktopEntry(app_id="io.github.sigmasd.stimulator.desktop", name="Stimulator", exec_line="/usr/bin/flatpak run io.github.sigmasd.stimulator"),
            _FakeDesktopEntry(app_id="snap.nord.desktop", name="Nord Snap", exec_line="/snap/bin/nordvpn", fields={"X-SnapInstanceName": "nord"}),
        ]
        grouped = catalog.discover_shortcuts(apps=fake_apps)
        self.assertEqual([s.name for s in grouped[catalog.CATEGORY_VPN_APPS]], ["Proton VPN", "NordVPN"])
        self.assertEqual([s.name for s in grouped[catalog.CATEGORY_SPECIAL]], ["Lantern"])
        self.assertEqual([s.name for s in grouped[catalog.CATEGORY_PROXY_APPS]], ["v2rayN", "Carburetor", "Throne"])
        carb = grouped[catalog.CATEGORY_PROXY_APPS][1]
        self.assertTrue(carb.is_flatpak)
        self.assertEqual(carb.badge, "Flatpak · Tor proxy")

        self.assertEqual(catalog.infer_category("vpndock-wg --config /tmp/a.conf"), catalog.CATEGORY_WIREGUARD)
        self.assertEqual(catalog.infer_category("wireproxy --config /tmp/a.conf"), catalog.CATEGORY_WIREGUARD)
        self.assertEqual(catalog.infer_category("vpndock-ovpn --config /tmp/a.ovpn"), catalog.CATEGORY_OPENVPN)
        self.assertEqual(catalog.infer_category("openvpn --config /tmp/a.ovpn"), catalog.CATEGORY_OPENVPN)
        self.assertEqual(catalog.infer_category("lantern %U"), catalog.CATEGORY_SPECIAL)
        self.assertEqual(catalog.infer_category("/home/u/ExApps/v2rayN/v2rayN"), catalog.CATEGORY_PROXY_APPS)
        self.assertEqual(catalog.infer_category("/usr/bin/flatpak run io.frama.tractor.carburetor"), catalog.CATEGORY_PROXY_APPS)
        self.assertEqual(catalog.infer_category("protonvpn-app"), catalog.CATEGORY_VPN_APPS)

    def test_lantern_and_nordvpn_daemon_unwrap_env_and_minimal_skips_nm(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            lantern = bin_dir / "lantern"
            lanternd = bin_dir / "lanternd"
            openvpn_bin = bin_dir / "openvpn"
            for f in (lantern, lanternd, openvpn_bin):
                f.touch()
                f.chmod(0o755)
            self.assertEqual(
                desktop._lantern_daemon(["/usr/bin/env", "FOO=1", str(lantern)]),
                str(lanternd.resolve()),
            )
            # Standalone execution of desktop.py (without package context) must not fail on relative imports.
            import runpy
            standalone = runpy.run_path(desktop.__file__, run_name="not_main")
            self.assertEqual(
                standalone["_lantern_daemon"](["/usr/bin/env", "FOO=1", str(lantern)]),
                str(lanternd.resolve()),
            )

            work = root / "work"
            work.mkdir()
            with patch("vpngate.desktop.Path", side_effect=lambda *p: root / "missing-nm" if p == ("/etc/NetworkManager",) else Path(*p)):
                args = desktop.desktop_mounts(
                    work, "1.1.1.1", "vpngate0",
                    sing_box=str(lantern), minimal=True,
                )
            self.assertEqual(
                dict((args[i + 1], args[i + 2]) for i in range(len(args)) if args[i] == "--setenv")["VPNDOCK_MINIMAL_SANDBOX"],
                "1",
            )

            # Minimal OpenVPN staging also stages hooks and DCO wrapper without /etc/NetworkManager.
            ovpn = root / "c.ovpn"
            ovpn.write_text("client\nauth-user-pass\n", encoding="utf-8")
            with patch.dict(os.environ, {"XDG_CONFIG_HOME": str(root / "cfg")}, clear=False):
                auth_file = openvpn_config.save_openvpn_auth(ovpn, "u", "p")
                work2 = root / "work-ovpn"
                work2.mkdir()
                etc_ovpn = root / "etc-openvpn"
                etc_ovpn.mkdir()
                orig_path = Path
                overrides = {
                    ("/etc/NetworkManager",): root / "missing-nm",
                    ("/etc/openvpn",): etc_ovpn,
                    ("/usr/bin/openvpn",): openvpn_bin,
                    ("/usr/sbin/openvpn",): root / "no-sbin-ovpn",
                }
                desktop._openvpn_has_dco.cache_clear()
                with patch("vpngate.desktop.Path", side_effect=lambda *p: overrides.get(p) or orig_path(*p)), \
                     patch("vpngate.desktop.shutil.which", side_effect=lambda name, **_: str(openvpn_bin) if name == "openvpn" else None), \
                     patch("vpngate.desktop._openvpn_has_dco", return_value=True):
                    args_ovpn = desktop.desktop_mounts(
                        work2, "1.1.1.1", "vpngate0",
                        executable=str(openvpn_bin),
                        openvpn_auth=auth_file,
                        minimal=True,
                    )
                desktop._openvpn_has_dco.cache_clear()
                ro_binds = [(args_ovpn[i + 1], args_ovpn[i + 2]) for i in range(len(args_ovpn)) if args_ovpn[i] == "--ro-bind"]
                self.assertIn((str(auth_file.resolve()), f"{desktop.RUNTIME}/openvpn.auth"), ro_binds)
                self.assertIn((str(openvpn_bin.resolve()), f"{desktop.RUNTIME}/openvpn-real"), ro_binds)
                self.assertIn((str(work2 / "desktop/openvpn-noop-up"), str(etc_ovpn.resolve() / "update-resolv-conf")), ro_binds)

    def test_portable_overlay_mounts_and_local_proxy_selection(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            cfg_home = root / "config"
            data_home = root / "data"
            fake_nm = root / "etc-NetworkManager"
            for directory in (home, cfg_home, data_home, fake_nm):
                directory.mkdir(parents=True)

            v2_dir = home / "ExApps/v2rayN-linux-64"
            v2_dir.mkdir(parents=True)
            v2_exe = v2_dir / "v2rayN"
            v2_exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            v2_exe.chmod(0o755)
            v2_icon = v2_dir / "v2rayN.png"
            v2_icon.write_bytes(b"\x89PNG\r\n\x1a\n")

            th_dir = home / "ExApps/Throne"
            th_dir.mkdir(parents=True)
            th_exe = th_dir / "Throne"
            th_exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            th_exe.chmod(0o755)
            (th_dir / "ThroneCore").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

            wp_dir = home / "ExApps/WireProxy"
            wp_dir.mkdir(parents=True)
            wp_exe = wp_dir / "wireproxy"
            wp_exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            wp_exe.chmod(0o755)
            (wp_dir / "wg.conf").write_text("[Interface]\n", encoding="utf-8")

            fake_tools = {name: "/usr/bin/true" for name in desktop.DESKTOP_TOOLS}
            work_idx = 0

            def build_mounts(folder, exe, *, overlay_supported):
                nonlocal work_idx
                work_idx += 1
                work = root / f"work-{work_idx}"
                work.mkdir()
                with patch.dict(os.environ, {
                    "HOME": str(home),
                    "XDG_CONFIG_HOME": str(cfg_home),
                    "XDG_DATA_HOME": str(data_home),
                }, clear=False), \
                     patch("vpngate.desktop._system_tools", return_value=fake_tools), \
                     patch("vpngate.desktop._bwrap_supports_tmp_overlay", return_value=overlay_supported), \
                     patch("vpngate.desktop.Path", side_effect=lambda *p: fake_nm if p == ("/etc/NetworkManager",) else Path(*p)):
                    return desktop.desktop_mounts(
                        work, "1.1.1.1", "vpngate0",
                        working_directory=folder, executable=str(exe), command_args=[str(exe)],
                    )

            for folder_arg, app_dir, app_exe in (
                (str(v2_dir), v2_dir, v2_exe),
                (None, v2_dir, v2_exe),
                (str(th_dir), th_dir, th_exe),
            ):
                args = build_mounts(folder_arg, app_exe, overlay_supported=True)
                self.assertEqual(args[args.index("--overlay-src") + 1], str(app_dir.resolve()))
                self.assertEqual(args[args.index("--tmp-overlay") + 1], str(app_dir.resolve()))
                ro_binds = [(args[i + 1], args[i + 2]) for i in range(len(args)) if args[i] == "--ro-bind"]
                self.assertNotIn((str(app_dir.resolve()), str(app_dir.resolve())), ro_binds)

            # Fallback when bwrap --tmp-overlay is unavailable, and normal --ro-bind for WireProxy.
            args_no_ovl = build_mounts(str(v2_dir), v2_exe, overlay_supported=False)
            self.assertNotIn("--tmp-overlay", args_no_ovl)
            self.assertIn((str(v2_dir.resolve()), str(v2_dir.resolve())),
                          [(args_no_ovl[i + 1], args_no_ovl[i + 2]) for i in range(len(args_no_ovl)) if args_no_ovl[i] == "--ro-bind"])

            args_wp = build_mounts(str(wp_dir), wp_exe, overlay_supported=True)
            self.assertNotIn("--tmp-overlay", args_wp)
            self.assertIn((str(wp_dir.resolve()), str(wp_dir.resolve())),
                          [(args_wp[i + 1], args_wp[i + 2]) for i in range(len(args_wp)) if args_wp[i] == "--ro-bind"])

            # Sibling icon lookup for portable executables without ignoring symlink protection.
            self.assertEqual(ui._sibling_app_icon(str(v2_exe)), str(v2_icon))
            (th_dir / "Throne.png").symlink_to(v2_icon)
            self.assertEqual(ui._sibling_app_icon(str(th_exe)), "")

        # Deterministic multi-port local proxy selection.
        self.assertIsNone(core.Gateway._choose_local_proxy([]))
        p10909 = local_proxy.LocalProxy("socks", "127.0.0.1", 10909, 10, advertised=False)
        p10908 = local_proxy.LocalProxy("socks", "127.0.0.1", 10908, 11, advertised=False)
        p1080 = local_proxy.LocalProxy("http", "127.0.0.1", 1080, 12, advertised=False)
        p_adv = local_proxy.LocalProxy("http", "127.0.0.1", 8118, 13, advertised=True)
        self.assertEqual(core.Gateway._choose_local_proxy([p10909, p10908, p1080]), p10908)
        self.assertEqual(core.Gateway._choose_local_proxy([p10908, p_adv]), p_adv)

    def test_local_proxy_alive_and_bridge_worker(self):
        # 1. Gateway._local_proxy_alive parses `ss -H -lnte sport = :PORT` cleanly.
        gate = core.Gateway.__new__(core.Gateway)
        gate.tools = {"ss": "/usr/sbin/ss"}
        gate.namespace_fds = (0, 0)
        gate._enter = lambda *args: list(args)

        p10908 = local_proxy.LocalProxy("socks", "127.0.0.1", 10908, 12345)
        p9080 = local_proxy.LocalProxy("socks", "127.0.0.1", 9080, 999)
        sample_out = (
            "LISTEN 0 4096 127.0.0.1:10908 0.0.0.0:* uid:1000 ino:12345 sk:1 <->\n"
            "LISTEN 0 128 *:9080 0.0.0.0:* uid:1000 ino:999 sk:2 <->\n"
        )
        with patch("vpngate.core.subprocess.run", return_value=subprocess.CompletedProcess(["ss"], 0, sample_out, "")):
            self.assertTrue(gate._local_proxy_alive(p10908))
            self.assertTrue(gate._local_proxy_alive(p9080))
            self.assertFalse(gate._local_proxy_alive(local_proxy.LocalProxy("socks", "127.0.0.1", 10908, 77777)))
            self.assertFalse(gate._local_proxy_alive(local_proxy.LocalProxy("socks", "127.0.0.1", 10909, 12345)))
        with patch("vpngate.core.subprocess.run", side_effect=subprocess.SubprocessError("fail")):
            self.assertFalse(gate._local_proxy_alive(p10908))

        # 2. End-to-end bridge_worker.py test (inside private user/net ns when available).
        unshare_bin = shutil.which("unshare")
        can_unshare = False
        if unshare_bin:
            probe = subprocess.run(
                [unshare_bin, "--map-root-user", "--net", "--", "/bin/true"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
            )
            can_unshare = probe.returncode == 0

        target_script = r"""
import asyncio, socket, sys

async def handle(r, w):
    s = w.get_extra_info("socket")
    if s is not None:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        first = await r.read(1)
        if not first:
            return
        if first == b"\x05":
            hdr = await r.readexactly(1)
            n = hdr[0]
            if n:
                await r.readexactly(n)
            w.write(b"\x05\x00")
            await w.drain()
            req = await r.readexactly(10)
            assert req[:3] == b"\x05\x01\x00"
            w.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await w.drain()
        else:
            w.write(first)
        while chunk := await r.read(131072):
            w.write(chunk)
            await w.drain()
        if w.can_write_eof():
            w.write_eof()
    except (OSError, asyncio.IncompleteReadError):
        pass
    finally:
        w.close()

async def main():
    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    print(port, flush=True)
    async with srv:
        await asyncio.Future()

asyncio.run(main())
"""
        listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listen_sock.bind(("127.0.0.1", 0))
        host_port = listen_sock.getsockname()[1]
        ready_r, ready_w = os.pipe()
        proc = None
        target_proc = None
        try:
            if can_unshare:
                net_combo = f"""
import os, signal, subprocess, sys
t = subprocess.Popen([sys.executable, "-c", {target_script!r}], stdout=subprocess.PIPE, text=True)
tport = int(t.stdout.readline().strip())
b = subprocess.Popen(
    [sys.executable, {bridge_worker.__file__!r}, {str(listen_sock.fileno())!r}, {str(ready_w)!r}, "127.0.0.1", str(tport)],
    pass_fds=({listen_sock.fileno()}, {ready_w}),
)
os.close({listen_sock.fileno()})
os.close({ready_w})
def stop(*_):
    b.terminate()
    t.terminate()
signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)
rc = b.wait()
t.terminate()
t.wait()
raise SystemExit(rc)
"""
                proc = subprocess.Popen(
                    [unshare_bin, "--map-root-user", "--net", "--", "/bin/sh", "-c",
                     f"ip link set lo up && exec {sys.executable} -c \"$1\"", "sh", net_combo],
                    pass_fds=(listen_sock.fileno(), ready_w),
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
            else:
                target_proc = subprocess.Popen(
                    [sys.executable, "-c", target_script],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                tport = int(target_proc.stdout.readline().strip())
                proc = subprocess.Popen(
                    [sys.executable, bridge_worker.__file__,
                     str(listen_sock.fileno()), str(ready_w), "127.0.0.1", str(tport)],
                    pass_fds=(listen_sock.fileno(), ready_w),
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
            listen_sock.close()
            os.close(ready_w)
            ready_w = -1

            readable, _, _ = select.select([ready_r], [], [], 8.0)
            self.assertEqual(readable, [ready_r], "bridge_worker did not signal READY")
            self.assertEqual(os.read(ready_r, 64), b"READY\n")
            os.close(ready_r)
            ready_r = -1

            # SOCKS5 UDP ASSOCIATE rejected with 0x07.
            with socket.create_connection(("127.0.0.1", host_port), 3) as conn:
                conn.sendall(b"\x05\x01\x00")
                self.assertEqual(core.receive_exact(conn, 2), b"\x05\x00")
                conn.sendall(bytes.fromhex("05030001000000000000"))
                self.assertEqual(core.receive_exact(conn, 10)[:2], b"\x05\x07")

            # HTTP passthrough.
            http_req = b"GET /ping HTTP/1.1\r\nHost: example.invalid\r\n\r\n"
            with socket.create_connection(("127.0.0.1", host_port), 3) as conn:
                conn.sendall(http_req)
                conn.shutdown(socket.SHUT_WR)
                echoed = bytearray()
                while chunk := conn.recv(4096):
                    echoed.extend(chunk)
                self.assertEqual(bytes(echoed), http_req)

            # 80 concurrent SOCKS5 CONNECT connections with zero drops.
            async def run_concurrent(count):
                async def one(idx):
                    reader, writer = await asyncio.open_connection("127.0.0.1", host_port)
                    writer.write(b"\x05\x01\x00")
                    await writer.drain()
                    self.assertEqual(await reader.readexactly(2), b"\x05\x00")
                    writer.write(b"\x05\x01\x00\x01\x7f\x00\x00\x01\x4e\x20")
                    await writer.drain()
                    self.assertEqual((await reader.readexactly(10))[:2], b"\x05\x00")
                    payload = f"msg-{idx:04d}-".encode() * 64
                    writer.write(payload)
                    await writer.drain()
                    self.assertEqual(await reader.readexactly(len(payload)), payload)
                    writer.close()

                await asyncio.gather(*(one(i) for i in range(count)))

            asyncio.run(run_concurrent(80))

            # Full-duplex 8 MB echo transfer (zero deadlock).
            total = 8 * 1024 * 1024
            chunk = b"Q" * 65536
            with socket.create_connection(("127.0.0.1", host_port), 10) as conn:
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                conn.sendall(b"\x05\x01\x00")
                self.assertEqual(core.receive_exact(conn, 2), b"\x05\x00")
                conn.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01\x4e\x20")
                self.assertEqual(core.receive_exact(conn, 10)[:2], b"\x05\x00")
                send_err = []

                def push():
                    try:
                        sent = 0
                        while sent < total:
                            n = min(len(chunk), total - sent)
                            conn.sendall(chunk[:n])
                            sent += n
                        conn.shutdown(socket.SHUT_WR)
                    except OSError as err:
                        send_err.append(err)

                writer_thread = threading.Thread(target=push, daemon=True)
                writer_thread.start()
                received = 0
                while buf := conn.recv(65536):
                    received += len(buf)
                writer_thread.join(10)
                self.assertFalse(send_err, send_err)
                self.assertEqual(received, total)

            # Fast SIGTERM shutdown and immediate ECONNREFUSED.
            t0 = time.monotonic()
            proc.terminate()
            rc = proc.wait(timeout=2.0)
            self.assertEqual(rc, 0)
            self.assertLess(time.monotonic() - t0, 2.0)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe_sock:
                probe_sock.settimeout(1.0)
                self.assertEqual(probe_sock.connect_ex(("127.0.0.1", host_port)), errno.ECONNREFUSED)
        finally:
            for fd in (ready_r, ready_w):
                if fd >= 0:
                    os.close(fd)
            try:
                listen_sock.close()
            except OSError:
                pass
            for p in (proc, target_proc):
                if p is not None:
                    if p.poll() is None:
                        p.kill()
                        p.wait()
                    for stream in (p.stdout, p.stderr):
                        if stream is not None:
                            stream.close()


class UISmokeTest(unittest.TestCase):
    def test_window_initializes_all_5_categories_and_special_custom_commands(self):
        if not (os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DISPLAY")):
            self.skipTest("No graphical display available in this test session.")
        import gi

        gi.require_version("Adw", "1")
        from gi.repository import Adw
        from vpngate import ui

        with TemporaryDirectory() as tmp, patch.dict(os.environ, {"XDG_CONFIG_HOME": tmp}, clear=False):
            ovpn = Path(tmp) / "test.tcp.ovpn"
            ovpn.write_text("client\nproto tcp\nremote 109.204.35.233 443\nauth-user-pass\n", encoding="utf-8")
            fake_exe = Path(tmp) / "mycustomvpn"
            fake_exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_exe.chmod(0o755)
            app = Adw.Application(application_id="io.github.vpndock.TestSmoke")
            app.register(None)
            win = ui.Window(app)
            try:
                self.assertFalse(hasattr(win, "recent_strip"))
                self.assertFalse(hasattr(win, "advanced_row"))
                self.assertTrue(hasattr(win, "custom_cmd_btn"))
                for cat in catalog.ALL_CATEGORIES:
                    win.set_category(cat)
                    self.assertEqual(win.category_stack.get_visible_child_name(), cat)
                win._save_client(openvpn_config.openvpn_command(ovpn), str(ovpn.parent), name="OpenVPN · test.tcp.ovpn", category=catalog.CATEGORY_OPENVPN)
                self.assertTrue(win.ovpn_info_box.get_visible())
                self.assertTrue(win.ovpn_auth_box.get_visible())

                # Saving a custom command into Special populates special_apps_saved_box and restores to Special.
                self.assertTrue(win._apply_client(
                    f"{fake_exe} --flag", tmp, name="My Custom", icon="utilities-terminal-symbolic",
                    terminal=True, category=catalog.CATEGORY_SPECIAL, interface="tun0",
                ))
                self.assertTrue(win.special_apps_saved_box.get_visible())
                self.assertEqual(win._interface, "tun0")
                self.assertTrue(win._run_in_terminal)
            finally:
                win.destroy()

            # Re-open window -> restores directly into Special category.
            win2 = ui.Window(app)
            try:
                self.assertEqual(win2.category_stack.get_visible_child_name(), catalog.CATEGORY_SPECIAL)
                self.assertEqual(win2._interface, "tun0")
            finally:
                win2.destroy()


if __name__ == "__main__":
    unittest.main()
