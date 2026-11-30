"""Unit tests for the pure helpers in deploy/gooddns-split."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import tempfile
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path

_MODULE_PATH = Path(__file__).with_name("gooddns-split")
_loader = SourceFileLoader("gooddns_split", str(_MODULE_PATH))
_spec = importlib.util.spec_from_loader("gooddns_split", _loader)
gs = importlib.util.module_from_spec(_spec)
_loader.exec_module(gs)


def write_tmp(text: str) -> str:
    f = tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False)
    f.write(text)
    f.close()
    return f.name


class ConfigTest(unittest.TestCase):
    def test_parses_ints_and_strings(self):
        cfg = gs.load_config(write_tmp(
            "split_fwmark = 0x100\n"
            "split_table = 7125\n"
            "split_pref = 106\n"
            "client_cmd = /usr/bin/client\n"
        ))
        self.assertEqual(cfg["split_fwmark"], 0x100)
        self.assertEqual(cfg["split_table"], 7125)
        self.assertEqual(cfg["split_pref"], 106)
        self.assertEqual(cfg["client_cmd"], "/usr/bin/client")

    def test_missing_file_returns_defaults(self):
        cfg = gs.load_config("/nonexistent/gooddns-split.conf")
        self.assertEqual(cfg["split_fwmark"], 0x100)


class DiscoveryTest(unittest.TestCase):
    def test_overlay_params_skips_own_fwmark(self):
        rules = [
            {"priority": 105, "table": "main"},
            {"priority": 106, "fwmark": "0x100", "table": "7125"},
            {"priority": 110, "fwmark": "0x1bd00", "table": "7120"},
        ]
        self.assertEqual(gs.overlay_params(rules, 0x100), (7120, "0x1bd00"))

    def test_physical_default_skips_overlay(self):
        routes = [
            {"dst": "default", "dev": "wt0", "gateway": "10.0.0.1", "metric": 0},
            {"dst": "default", "dev": "eth0", "gateway": "192.0.2.1", "metric": 100},
        ]
        self.assertEqual(gs.physical_default(routes, "wt0"), ("eth0", "192.0.2.1"))

    def test_overlay_dev(self):
        self.assertEqual(gs.overlay_dev([{"dst": "default", "dev": "wt0"}]), "wt0")
        self.assertIsNone(gs.overlay_dev([]))


class ClientStatusTest(unittest.TestCase):
    def test_dnat_targets_filters_disabled_and_bad_values(self):
        status = {"dnsServers": [
            {"servers": ["203.0.113.1:53", "203.0.113.2:53"], "enabled": True},
            {"servers": ["198.51.100.1:53"], "enabled": False},
            {"servers": ["not-an-ip"]},
        ]}
        self.assertEqual(gs.dnat_targets(status), ["203.0.113.1:53", "203.0.113.2:53"])

    def test_dnat_targets_empty_on_none(self):
        self.assertEqual(gs.dnat_targets(None), [])

    def test_overlay_hosts_from_management_and_relays(self):
        status = {
            "management": {"url": "https://mgmt.example.test:443"},
            "relays": {"details": [
                {"uri": "stun:relay.example.test:3478"},
                {"uri": "rels://ws.example.test:443"},
            ]},
        }
        self.assertEqual(
            gs.overlay_hosts(status),
            ["mgmt.example.test", "relay.example.test", "ws.example.test"],
        )


class GooddnsConfigTest(unittest.TestCase):
    CONF = (
        "server 203.0.113.10 -group cn\n"
        "server 203.0.113.11:5353 -group cn\n"
        "server 198.51.100.10 -group foreign\n"
        "nftset cn #4:inet#gd#cn_v4\n"
        "nftset foreign #4:inet#gd#foreign_v4\n"
    )

    def test_nft_targets(self):
        target = gs.gooddns_targets(write_tmp(self.CONF))
        self.assertEqual(target, {"family": "inet", "table": "gd", "cn": "cn_v4", "foreign": "foreign_v4"})

    def test_cn_servers(self):
        self.assertEqual(
            gs.gooddns_cn_servers(write_tmp(self.CONF)),
            ["203.0.113.10", "203.0.113.11"],
        )

    def test_all_upstreams_for_loop_check(self):
        self.assertEqual(
            gs.gooddns_upstreams(write_tmp(self.CONF)),
            ["198.51.100.10", "203.0.113.10", "203.0.113.11"],
        )


class RenderTest(unittest.TestCase):
    def test_mark_rule_has_guard_and_exclusion(self):
        text = gs.render_mark_rule("inet", "gd", "cn_v4", "overlay_v4", 0x100)
        self.assertIn("meta mark 0", text)
        self.assertIn("ip daddr != @overlay_v4", text)
        self.assertIn("meta mark set 0x100", text)
        self.assertIn("comment \"gooddns-split\"", text)

    def test_dnat_covers_udp_and_tcp(self):
        text = gs.render_dnat(["203.0.113.1:53"])
        self.assertIn("udp dport 53", text)
        self.assertIn("tcp dport 53", text)
        self.assertIn("dnat to 127.0.0.1:1053", text)

    def test_route_uses_replace(self):
        self.assertIn("ip route replace", gs.render_route_commands("eth0", "192.0.2.1", 7125))

    def test_fingerprint_is_order_insensitive(self):
        self.assertEqual(
            gs.dnat_fingerprint(["203.0.113.1:53", "203.0.113.2:53"]),
            gs.dnat_fingerprint(["203.0.113.2:53", "203.0.113.1:53"]),
        )


class FakeRunner:
    def __init__(self, rules: list[dict]) -> None:
        self.rules = rules
        self.calls: list[list[str]] = []

    def __call__(self, argv, *, input_text=None, check=True):
        self.calls.append(argv)
        if argv[:2] == ["ip", "-j"] and "rule" in argv:
            return subprocess.CompletedProcess(argv, 0, json.dumps(self.rules), "")
        return subprocess.CompletedProcess(argv, 0, "", "")


def joined(run: FakeRunner) -> str:
    return " | ".join(" ".join(c) for c in run.calls)


class ActiveGateTest(unittest.TestCase):
    def test_only_active_allows_refresh(self):
        self.assertTrue(gs.split_is_active("active"))
        self.assertFalse(gs.split_is_active("inactive"))
        self.assertFalse(gs.split_is_active("failed"))
        self.assertFalse(gs.split_is_active("activating"))


class EnsureRuleTest(unittest.TestCase):
    CFG = {"split_fwmark": 0x100, "split_table": 7125, "split_pref": 106}

    def test_adds_when_absent(self):
        run = FakeRunner([{"priority": 105, "table": "main"}])
        gs.ensure_rule(run, self.CFG, {})
        self.assertIn("ip rule add fwmark 0x100 lookup 7125 pref 106", joined(run))

    def test_noop_when_ours(self):
        run = FakeRunner([{"priority": 106, "fwmark": "0x100", "table": "7125"}])
        gs.ensure_rule(run, self.CFG, {})
        self.assertNotIn("ip rule add", joined(run))
        self.assertNotIn("ip rule del", joined(run))

    def test_refuses_foreign_rule(self):
        run = FakeRunner([{"priority": 106, "src": "198.51.100.1", "table": "main"}])
        with self.assertRaises(RuntimeError):
            gs.ensure_rule(run, self.CFG, {})
        self.assertNotIn("ip rule add", joined(run))
        self.assertNotIn("ip rule del", joined(run))

    def test_replaces_stale_own_rule(self):
        run = FakeRunner([{"priority": 106, "fwmark": "0x200", "table": "7125"}])
        gs.ensure_rule(run, self.CFG, {"split_fwmark": 0x200, "split_table": 7125})
        self.assertIn("ip rule del pref 106", joined(run))
        self.assertIn("ip rule add fwmark 0x100 lookup 7125 pref 106", joined(run))


if __name__ == "__main__":
    unittest.main()
