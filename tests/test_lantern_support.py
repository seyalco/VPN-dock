"""Check Lantern daemon discovery and auto_redirect nftables bypass detection."""

import ipaddress
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from vpngate.core import Gateway
from vpngate.desktop import _lantern_daemon
from vpngate.ingress import UPLINK_ADDRESS, UPLINK_GATEWAY


class LanternSupportTest(unittest.TestCase):
    def test_detects_sibling_lanternd_through_symlink(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            install = root / "lib/lantern"
            install.mkdir(parents=True)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            client = install / "lantern"
            daemon = install / "lanternd"
            client.touch()
            daemon.touch()
            client.chmod(0o755)
            daemon.chmod(0o755)
            link = bin_dir / "lantern"
            link.symlink_to(client)

            self.assertEqual(_lantern_daemon([str(link)]), str(daemon.resolve()))
            daemon.chmod(0o644)
            self.assertIsNone(_lantern_daemon([str(link)]))

    def test_ignores_non_lantern_executables(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            other = root / "openvpn"
            daemon = root / "lanternd"
            other.touch()
            daemon.touch()
            other.chmod(0o755)
            daemon.chmod(0o755)
            self.assertIsNone(_lantern_daemon([str(other)]))

    def test_extracts_sing_box_auto_redirect_bypass_mark(self):
        ruleset = {
            "nftables": [
                {"chain": {
                    "family": "inet", "table": "sing-box", "name": "output",
                    "type": "nat", "hook": "output", "prio": -149, "policy": "accept",
                }},
                {"rule": {
                    "family": "inet", "table": "sing-box", "chain": "output",
                    "expr": [
                        {"match": {"op": "==", "left": {"meta": {"key": "mark"}}, "right": 0x2024}},
                        {"counter": {"packets": 0, "bytes": 0}},
                        {"return": None},
                    ],
                }},
                {"rule": {
                    "family": "inet", "table": "sing-box", "chain": "output",
                    "expr": [
                        {"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": "tcp"}},
                        {"redirect": {"port": 34047}},
                    ],
                }},
            ]
        }
        self.assertEqual(Gateway._extract_redirect_bypass_mark(ruleset), 0x2024)

    def test_ignores_nat_chains_without_redirect(self):
        ruleset = {
            "nftables": [
                {"chain": {
                    "family": "inet", "table": "other", "name": "output",
                    "type": "nat", "hook": "output", "prio": -100, "policy": "accept",
                }},
                {"rule": {
                    "family": "inet", "table": "other", "chain": "output",
                    "expr": [
                        {"match": {"op": "==", "left": {"meta": {"key": "mark"}}, "right": 0x2024}},
                        {"return": None},
                    ],
                }},
            ]
        }
        self.assertIsNone(Gateway._extract_redirect_bypass_mark(ruleset))

    def test_uplink_subnet_does_not_overlap_fakeip_range(self):
        fakeip = ipaddress.ip_network("198.18.0.0/15")
        uplink = ipaddress.ip_interface(UPLINK_ADDRESS)
        gateway = ipaddress.ip_address(UPLINK_GATEWAY)
        self.assertFalse(uplink.network.overlaps(fakeip))
        self.assertIn(gateway, uplink.network)


if __name__ == "__main__":
    unittest.main()
