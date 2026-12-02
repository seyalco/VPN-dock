"""Tests for upstream SOCKS5 UDP ASSOCIATE probing, guard --userns mode, and native OpenVPN script staging."""

from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import patch

from vpngate import core, desktop, ingress


@contextmanager
def _mock_socks5_server(*, accept_method=0, auth=None, udp_reply=b"\x05\x00\x00\x01\x7f\x00\x00\x01\x04\x43"):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]
        stop = threading.Event()

        def serve():
            srv.settimeout(0.1)
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with conn:
                    conn.settimeout(1)
                    try:
                        hdr = core.receive_exact(conn, 2)
                        methods = core.receive_exact(conn, hdr[1])
                        if accept_method is None or accept_method not in methods:
                            conn.sendall(b"\x05\xff")
                            continue
                        conn.sendall(bytes((5, accept_method)))
                        if accept_method == 2:
                            ver_ulen = core.receive_exact(conn, 2)
                            user = core.receive_exact(conn, ver_ulen[1]).decode("utf-8")
                            plen = core.receive_exact(conn, 1)[0]
                            pw = core.receive_exact(conn, plen).decode("utf-8")
                            if (user, pw) != auth:
                                conn.sendall(b"\x01\x01")
                                continue
                            conn.sendall(b"\x01\x00")
                        req = core.receive_exact(conn, 4)
                        if req[1] == 3:
                            atyp = req[3]
                            core.receive_exact(conn, 6 if atyp == 1 else 18)
                            conn.sendall(udp_reply)
                    except (OSError, EOFError):
                        pass

        worker = threading.Thread(target=serve, daemon=True)
        worker.start()
        try:
            yield port
        finally:
            stop.set()
            worker.join(2)


class _DesktopPathProxy:
    home = staticmethod(Path.home)

    def __init__(self, overrides):
        self._overrides = overrides

    def __call__(self, *parts):
        if parts in self._overrides:
            return self._overrides[parts]
        return Path(*parts)


class IngressAndOpenVPNTest(unittest.TestCase):
    def test_probe_upstream_udp_supported_tcp_only_auth_and_unreachable(self):
        with _mock_socks5_server() as port:
            upstream = ingress.Upstream.parse(f"socks5://127.0.0.1:{port}")
            self.assertEqual(ingress._probe_upstream(upstream), ("127.0.0.1", True))

        with _mock_socks5_server(udp_reply=b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00") as port:
            upstream = ingress.Upstream.parse(f"socks5://127.0.0.1:{port}")
            self.assertEqual(ingress._probe_upstream(upstream), ("127.0.0.1", False))

        with _mock_socks5_server(accept_method=2, auth=("alice", "secret")) as port:
            good = ingress.Upstream.parse(f"socks5://alice:secret@127.0.0.1:{port}")
            self.assertEqual(ingress._probe_upstream(good), ("127.0.0.1", True))
            bad_pw = ingress.Upstream.parse(f"socks5://alice:wrong@127.0.0.1:{port}")
            with self.assertRaisesRegex(core.GatewayError, "credentials"):
                ingress._probe_upstream(bad_pw)
            no_auth = ingress.Upstream.parse(f"socks5://127.0.0.1:{port}")
            with self.assertRaisesRegex(core.GatewayError, "authentication method"):
                ingress._probe_upstream(no_auth)

        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            closed_port = unused.getsockname()[1]
        self.assertIsNone(ingress._probe_upstream(ingress.Upstream.parse(f"socks5://127.0.0.1:{closed_port}")))

    def test_ingress_configuration_udp_and_tcp_variants(self):
        upstream = ingress.Upstream.parse("socks5://user:pass@127.0.0.3:2080")

        cfg_udp = ingress.ingress_configuration(
            upstream, server="127.0.0.3", netns_path="/proc/self/fd/9", udp=True,
        )
        self.assertEqual(cfg_udp["network_namespaces"], [{"type": "default", "tag": "vpn", "path": "/proc/self/fd/9"}])
        self.assertEqual(cfg_udp["inbounds"][0]["netns"], "vpn")
        self.assertEqual(cfg_udp["inbounds"][0]["mtu"], 1400)
        self.assertNotIn("network", cfg_udp["outbounds"][0])
        self.assertEqual(cfg_udp["outbounds"][0]["server"], "127.0.0.3")
        self.assertEqual(cfg_udp["outbounds"][0]["server_port"], 2080)
        self.assertEqual(cfg_udp["outbounds"][0]["username"], "user")
        self.assertNotIn({"network": "udp", "action": "reject"}, cfg_udp["route"]["rules"])

        cfg_tcp = ingress.ingress_configuration(
            upstream, server="127.0.0.3", netns_path="/proc/self/fd/9", udp=False,
        )
        self.assertEqual(cfg_tcp["outbounds"][0]["network"], "tcp")
        self.assertIn({"network": "udp", "action": "reject"}, cfg_tcp["route"]["rules"])

        # Backwards-compatible legacy default signature still works.
        legacy = ingress.ingress_configuration(upstream)
        self.assertEqual(legacy["outbounds"][0]["server"], "127.0.0.1")
        self.assertEqual(legacy["outbounds"][0]["server_port"], ingress.RELAY_PORT)
        self.assertEqual(legacy["outbounds"][0]["network"], "tcp")
        self.assertNotIn("network_namespaces", legacy)

    def test_vpn_link_accepts_ovpn_and_ovpn_dco_interfaces(self):
        for kind in ("wireguard", "ovpn", "ovpn-dco"):
            self.assertTrue(core.Gateway._vpn_link({"ifname": "tun0", "linkinfo": {"info_kind": kind}}))
        self.assertTrue(core.Gateway._vpn_link({
            "ifname": "tun1", "linkinfo": {"info_kind": "tun", "info_data": {"type": "tun"}},
        }))
        for internal in ("lo", "vpngate0", "vpd-ingress", desktop.NM_BRIDGE):
            self.assertFalse(core.Gateway._vpn_link({
                "ifname": internal, "linkinfo": {"info_kind": "ovpn"},
            }))

    def test_stage_openvpn_scripts_handles_missing_present_and_unreadable(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "desktop"
            data.mkdir()

            # 1. Missing /etc/openvpn -> no mounts added.
            with patch("vpngate.desktop.Path", new=_DesktopPathProxy({("/etc/openvpn",): root / "missing"})):
                self.assertEqual(desktop._stage_openvpn_scripts(data), [])

            # 2. Existing /etc/openvpn without update-resolv-conf (Fedora layout) -> tmpfs + preserved readable + noop hooks.
            etc_ovpn = root / "etc-openvpn"
            etc_ovpn.mkdir()
            (etc_ovpn / "custom.conf").write_text("remote 1.2.3.4\n", encoding="utf-8")
            client_dir = etc_ovpn / "client"
            client_dir.mkdir()
            data2 = root / "desktop2"
            data2.mkdir()
            with patch("vpngate.desktop.Path", new=_DesktopPathProxy({("/etc/openvpn",): etc_ovpn})):
                args = desktop._stage_openvpn_scripts(data2)
            noop = data2 / "openvpn-noop-up"
            self.assertEqual(noop.read_text(encoding="utf-8"), "#!/bin/sh\nexit 0\n")
            self.assertEqual(stat.S_IMODE(noop.stat().st_mode), 0o755)
            self.assertIn("--tmpfs", args)
            self.assertIn(str(etc_ovpn.resolve()), args)
            ro_binds = [(args[i + 1], args[i + 2]) for i in range(len(args)) if args[i] == "--ro-bind"]
            self.assertIn((str((etc_ovpn / "custom.conf").resolve()), str(etc_ovpn.resolve() / "custom.conf")), ro_binds)
            self.assertIn((str(client_dir.resolve()), str(etc_ovpn.resolve() / "client")), ro_binds)
            self.assertIn((str(noop), str(etc_ovpn.resolve() / "update-resolv-conf")), ro_binds)
            self.assertIn((str(noop), str(etc_ovpn.resolve() / "update-systemd-resolved")), ro_binds)

            # 3. Both target scripts already exist as regular files (Debian layout) -> direct ro-bind without tmpfs.
            (etc_ovpn / "update-resolv-conf").write_text("#!/bin/sh\n", encoding="utf-8")
            (etc_ovpn / "update-systemd-resolved").write_text("#!/bin/sh\n", encoding="utf-8")
            data3 = root / "desktop3"
            data3.mkdir()
            with patch("vpngate.desktop.Path", new=_DesktopPathProxy({("/etc/openvpn",): etc_ovpn})):
                args3 = desktop._stage_openvpn_scripts(data3)
            self.assertNotIn("--tmpfs", args3)
            ro_binds3 = [(args3[i + 1], args3[i + 2]) for i in range(len(args3)) if args3[i] == "--ro-bind"]
            self.assertEqual(len(ro_binds3), 2)

    def test_openvpn_has_dco_and_stage_openvpn_wrapper(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_bin = root / "usr-bin-openvpn"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_bin.chmod(0o755)
            missing_bin = root / "missing-sbin-openvpn"

            desktop._openvpn_has_dco.cache_clear()
            self.addCleanup(desktop._openvpn_has_dco.cache_clear)
            with patch("vpngate.desktop.subprocess.run", side_effect=[
                subprocess.CompletedProcess(["openvpn"], 0, "OpenVPN 2.7.6 [SSL] [DCO]\n", ""),
                subprocess.CompletedProcess(["openvpn"], 0, "OpenVPN 2.5.9 [SSL]\n", ""),
                OSError("missing"),
            ]):
                self.assertTrue(desktop._openvpn_has_dco("/fake/dco-openvpn"))
                desktop._openvpn_has_dco.cache_clear()
                self.assertFalse(desktop._openvpn_has_dco("/fake/nodco-openvpn"))
                desktop._openvpn_has_dco.cache_clear()
                self.assertFalse(desktop._openvpn_has_dco("/fake/missing"))

            path_proxy = _DesktopPathProxy({
                ("/usr/bin/openvpn",): fake_bin,
                ("/usr/sbin/openvpn",): missing_bin,
            })

            # Missing / non-DCO openvpn -> empty mount list.
            data_nodco = root / "desktop-nodco"
            data_nodco.mkdir()
            with patch("vpngate.desktop.Path", new=path_proxy), \
                 patch("vpngate.desktop.shutil.which", return_value=None), \
                 patch("vpngate.desktop._openvpn_has_dco", return_value=False):
                self.assertEqual(desktop._stage_openvpn_wrapper(data_nodco), [])

            # DCO-capable openvpn -> stages openvpn-real + 0755 wrapper that adds --disable-dco safely.
            data_dco = root / "desktop-dco"
            data_dco.mkdir()
            with patch("vpngate.desktop.Path", new=path_proxy), \
                 patch("vpngate.desktop.shutil.which", return_value=str(fake_bin)), \
                 patch("vpngate.desktop._openvpn_has_dco", return_value=True):
                args = desktop._stage_openvpn_wrapper(data_dco)

            wrapper = data_dco / "openvpn-wrapper"
            self.assertEqual(stat.S_IMODE(wrapper.stat().st_mode), 0o755)
            ro_binds = [(args[i + 1], args[i + 2]) for i in range(len(args)) if args[i] == "--ro-bind"]
            self.assertIn((str(fake_bin.resolve()), f"{desktop.RUNTIME}/openvpn-real"), ro_binds)
            self.assertIn((str(wrapper), str(fake_bin.resolve())), ro_binds)

            # Verify wrapper argument handling inside bwrap if available, else via rewritten script test.
            echo_real = root / "echo-real"
            echo_real.write_text("#!/bin/sh\nprintf '%s\\n' \"$@\"\n", encoding="utf-8")
            echo_real.chmod(0o755)
            if bwrap := shutil.which("bwrap"):
                run_cfg = subprocess.run([
                    bwrap, "--ro-bind", "/", "/", "--tmpfs", "/run", "--dir", desktop.RUNTIME,
                    "--ro-bind", str(echo_real), f"{desktop.RUNTIME}/openvpn-real",
                    "--ro-bind", str(wrapper), str(wrapper),
                    "--", str(wrapper), "--config", "/tmp/a b.ovpn",
                ], capture_output=True, text=True, check=True)
                self.assertEqual(run_cfg.stdout.splitlines(), ["--disable-dco", "--config", "/tmp/a b.ovpn"])

                run_ver = subprocess.run([
                    bwrap, "--ro-bind", "/", "/", "--tmpfs", "/run", "--dir", desktop.RUNTIME,
                    "--ro-bind", str(echo_real), f"{desktop.RUNTIME}/openvpn-real",
                    "--ro-bind", str(wrapper), str(wrapper),
                    "--", str(wrapper), "--version",
                ], capture_output=True, text=True, check=True)
                self.assertEqual(run_ver.stdout.splitlines(), ["--version"])

                run_dup = subprocess.run([
                    bwrap, "--ro-bind", "/", "/", "--tmpfs", "/run", "--dir", desktop.RUNTIME,
                    "--ro-bind", str(echo_real), f"{desktop.RUNTIME}/openvpn-real",
                    "--ro-bind", str(wrapper), str(wrapper),
                    "--", str(wrapper), "--disable-dco", "--config", "/tmp/a.ovpn",
                ], capture_output=True, text=True, check=True)
                self.assertEqual(run_dup.stdout.splitlines(), ["--disable-dco", "--config", "/tmp/a.ovpn"])


if __name__ == "__main__":
    unittest.main()
