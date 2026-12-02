"""Hardware-free unit tests for ARP Spoofing offline S7 detector, live Static ARP/DAI defenses, LAN monitor, and bridge findings."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import bridge
from practice.arp_network import (
    ATTACKER_IP,
    CLIENT_GATEWAY,
    CLIENT_IP,
    SERVER_IP,
    ArpNetwork,
    build_nft_dai_ruleset,
    parse_ebtables_dai_drops,
    parse_nft_dai_drops,
)
from practice.packets import ARP_FIELDS, ArpEvidence, decode
from practice.session import Session

GW_MAC = "aa:11:22:33:44:01"
CL_MAC = "bb:22:33:44:55:02"
ATK_MAC = "de:ad:be:ef:00:03"
SRV_MAC = "cc:33:44:55:66:04"


def _devices():
    return {
        "client": {"role": "client", "ns": "wfsat-client", "iface": "client0", "ip": CLIENT_IP, "mac": CL_MAC},
        "attacker": {"role": "attacker", "ns": "wfsat-attacker", "iface": "atk0", "ip": ATTACKER_IP, "mac": ATK_MAC},
        "gateway": {"role": "gateway", "ns": "wfsat-gateway", "iface": "br-lan", "ip": CLIENT_GATEWAY, "mac": GW_MAC},
        "server": {"role": "server", "ns": "wfsat-server", "iface": "server0", "ip": SERVER_IP, "mac": SRV_MAC},
    }


def _arp_pkt(frame_no, ts_sec, *, source="client", filename=None, **extra):
    vals = {
        "frame.number": str(frame_no),
        "frame.time_epoch": f"{ts_sec:.6f}",
        **{k: str(v) for k, v in extra.items()},
    }
    return decode(ARP_FIELDS, "\t".join(vals.get(field, "") for field in ARP_FIELDS), source, filename or f"{source}.pcapng")


def _arp_reply(frame_no, ts_sec, src_ip, src_mac, dst_ip, dst_mac, *, source="client", eth_src=None):
    return _arp_pkt(
        frame_no,
        ts_sec,
        source=source,
        **{
            "eth.src": eth_src or src_mac,
            "eth.dst": dst_mac,
            "arp.opcode": 2,
            "arp.src.proto_ipv4": src_ip,
            "arp.src.hw_mac": src_mac,
            "arp.dst.proto_ipv4": dst_ip,
            "arp.dst.hw_mac": dst_mac,
        },
    )


def _icmp_reply_client(frame_no, ts_sec, ttl=63, seq=1):
    return _arp_pkt(
        frame_no,
        ts_sec,
        source="client",
        **{
            "eth.src": GW_MAC,
            "eth.dst": CL_MAC,
            "ip.src": SERVER_IP,
            "ip.dst": CLIENT_IP,
            "ip.ttl": ttl,
            "icmp.type": 0,
            "icmp.seq": seq,
        },
    )


def _baseline_evidence():
    ev = ArpEvidence(started=1_000_000, devices=_devices())
    ev.update_neighbors(
        {
            "client": [{"ip": CLIENT_GATEWAY, "mac": GW_MAC, "state": "REACHABLE"}],
            "gateway": [{"ip": CLIENT_IP, "mac": CL_MAC, "state": "REACHABLE"}],
        },
        timestamp=1_000_500,
    )
    ev.ingest(_icmp_reply_client(1, 1001.0, ttl=63, seq=1))
    return ev


class TestArpDefenseEvidence(unittest.TestCase):
    def test_static_arp_defense_verified_when_permanent_and_spoof_ignored(self):
        ev = _baseline_evidence()
        self.assertIsNotNone(ev.baseline)

        ev.begin_attack(1_002_000)
        # Apply static ARP defense
        ev.set_defense(static_arp_enabled=True, timestamp=1_002_100)
        ev.update_neighbors(
            {
                "client": [{"ip": CLIENT_GATEWAY, "mac": GW_MAC, "state": "PERMANENT"}],
                "gateway": [{"ip": CLIENT_IP, "mac": CL_MAC, "state": "PERMANENT"}],
            },
            timestamp=1_002_200,
        )
        # Before spoofed ARP arrives, not yet verified
        self.assertFalse(ev.snapshot()["defense"]["static_arp_verified"])

        # Spoofed ARP Reply arrives but kernel ignores it (tables remain PERMANENT & clean, TTL stays 63)
        ev.ingest(_arp_reply(10, 1002.5, CLIENT_GATEWAY, ATK_MAC, CLIENT_IP, CL_MAC, source="client"))
        ev.ingest(_icmp_reply_client(11, 1003.0, ttl=63, seq=2))

        snap = ev.snapshot()
        self.assertTrue(snap["defense"]["client_static_observed"])
        self.assertTrue(snap["defense"]["gateway_static_observed"])
        self.assertTrue(snap["defense"]["static_arp_verified"])
        self.assertEqual(snap["defense"]["post_static_spoofed_arp"], 1)
        self.assertEqual(snap["client_gw_state"], "PERMANENT")
        self.assertFalse(snap["client_poisoned"])
        self.assertFalse(snap["ttl_dropped"])
        self.assertTrue(any("정적 ARP(PERMANENT)" in e["text"] for e in snap["events"]))

        # If table becomes dynamic and poisoned, verification honestly drops
        ev.update_neighbors(
            {
                "client": [{"ip": CLIENT_GATEWAY, "mac": ATK_MAC, "state": "REACHABLE"}],
                "gateway": [{"ip": CLIENT_IP, "mac": CL_MAC, "state": "REACHABLE"}],
            },
            timestamp=1_004_000,
        )
        self.assertFalse(ev.snapshot()["defense"]["static_arp_verified"])

    def test_dai_defense_verified_by_kernel_drops_and_zero_client_spoof(self):
        ev = _baseline_evidence()
        ev.begin_attack(1_002_000)
        ev.set_defense(dai_enabled=True, dai_backend="nftables", timestamp=1_002_100)

        # Attacker transmits spoofed ARP on atk0, but bridge DAI drops it before client0/br-lan
        ev.ingest(_arp_reply(20, 1002.5, CLIENT_GATEWAY, ATK_MAC, CLIENT_IP, CL_MAC, source="attacker"))
        ev.update_dai_stats({"enabled": True, "backend": "nftables", "dropped": 4, "bindings": []}, timestamp=1_002_800)
        ev.ingest(_icmp_reply_client(21, 1003.0, ttl=63, seq=2))

        snap = ev.snapshot()
        self.assertTrue(snap["defense"]["dai_verified"])
        self.assertEqual(snap["defense"]["dai_dropped_packets"], 4)
        self.assertEqual(snap["defense"]["post_dai_attacker_spoofed_arp"], 1)
        self.assertEqual(snap["defense"]["post_dai_client_spoofed_arp"], 0)
        self.assertTrue(any("브리지 DAI" in e["text"] for e in snap["events"]))

        # If a spoofed ARP leaks onto client0, DAI verification honestly drops to False
        ev.ingest(_arp_reply(22, 1003.5, CLIENT_GATEWAY, ATK_MAC, CLIENT_IP, CL_MAC, source="client"))
        self.assertFalse(ev.snapshot()["defense"]["dai_verified"])

    def test_lan_mode_learns_gateway_and_detects_conflict_and_ttl_drop(self):
        ev = ArpEvidence(
            started=1_000_000,
            mode="lan",
            devices={
                "client": {"role": "client", "ns": "host-lan", "iface": "eth0", "ip": "192.168.10.24", "mac": CL_MAC},
                "gateway": {"role": "gateway", "ns": "host-lan", "iface": "eth0", "ip": "192.168.10.1", "mac": ""},
            },
        )
        # Learns initial gateway MAC from host ip neigh
        ev.update_neighbors(
            {"client": [{"ip": "192.168.10.1", "mac": GW_MAC, "state": "REACHABLE"}], "gateway": []},
            timestamp=1_001_000,
        )
        self.assertIsNotNone(ev.baseline)
        self.assertEqual(ev.devices["gateway"]["mac"], GW_MAC)

        # Normal reply + spoofed reply + ICMP TTL drop
        ev.ingest(_arp_reply(1, 1001.2, "192.168.10.1", GW_MAC, "192.168.10.24", CL_MAC, source="lan"))
        ev.ingest(_arp_reply(2, 1002.0, "192.168.10.1", ATK_MAC, "192.168.10.24", CL_MAC, source="lan"))
        ev.ingest(_arp_pkt(3, 1002.1, source="lan", **{"ip.src": "8.8.8.8", "ip.dst": "192.168.10.24", "ip.ttl": 55, "icmp.type": 0, "icmp.seq": 1}))
        ev.ingest(_arp_pkt(4, 1003.1, source="lan", **{"ip.src": "8.8.8.8", "ip.dst": "192.168.10.24", "ip.ttl": 54, "icmp.type": 0, "icmp.seq": 2}))

        snap = ev.snapshot()
        self.assertEqual(snap["mode"], "lan")
        self.assertEqual(snap["spoofed_arp_count"], 1)
        self.assertIn("192.168.10.1", snap["conflict_ips"])
        self.assertTrue(snap["ttl_dropped"])


class TestArpNetworkDefenseHelpers(unittest.TestCase):
    def test_build_nft_dai_ruleset_and_parsers(self):
        ruleset = build_nft_dai_ruleset(CL_MAC, ATK_MAC)
        self.assertIn("table bridge wfsat_dai", ruleset)
        self.assertIn(f'iifname "atk-br" ether type arp ether saddr {ATK_MAC} arp saddr ether {ATK_MAC} arp saddr ip {ATTACKER_IP} accept', ruleset)
        self.assertIn('iifname "atk-br" ether type arp counter drop', ruleset)
        self.assertIn(f'iifname "cl-br" ether type arp ether saddr {CL_MAC} arp saddr ether {CL_MAC} arp saddr ip {CLIENT_IP} accept', ruleset)

        with self.assertRaises(ValueError):
            build_nft_dai_ruleset("invalid-mac", ATK_MAC)

        nft_json = json.dumps({
            "nftables": [
                {"rule": {"expr": [{"counter": {"packets": 99}}, {"accept": None}]}},
                {"rule": {"expr": [{"counter": {"packets": 12}}, {"drop": None}]}},
                {"rule": {"expr": [{"counter": {"packets": 5}}, {"drop": None}]}},
            ]
        })
        self.assertEqual(parse_nft_dai_drops(nft_json), 17)
        self.assertEqual(parse_nft_dai_drops("not-json"), 0)

        ebt_out = (
            "Bridge chain: WFSAT_DAI, entries: 4, policy: RETURN\n"
            "-p ARP -i atk-br --arp-ip-src 192.0.2.3 -j RETURN , pcnt = 2 -- bcnt = 84\n"
            "-p ARP -i atk-br -j DROP , pcnt = 14 -- bcnt = 588\n"
            "-p ARP -i cl-br -j DROP , pcnt = 1 -- bcnt = 42\n"
        )
        self.assertEqual(parse_ebtables_dai_drops(ebt_out), 15)

    def test_set_static_arp_and_dai_commands(self):
        net = ArpNetwork()
        with mock.patch.object(net, "device_info", return_value=_devices()), \
             mock.patch("practice.arp_network.run", return_value="") as run_mock:
            ok, detail = net.set_static_arp(True)
            self.assertTrue(ok)
            self.assertIn("PERMANENT", detail)
            calls = [c.args for c in run_mock.call_args_list]
            self.assertIn(("ip", "-n", "wfsat-client", "neigh", "replace", CLIENT_GATEWAY, "lladdr", GW_MAC, "nud", "permanent", "dev", "client0"), calls)
            self.assertIn(("ip", "-n", "wfsat-gateway", "neigh", "replace", CLIENT_IP, "lladdr", CL_MAC, "nud", "permanent", "dev", "br-lan"), calls)

            run_mock.reset_mock()
            ok_off, _ = net.set_static_arp(False)
            self.assertTrue(ok_off)
            calls_off = [c.args for c in run_mock.call_args_list]
            self.assertIn(("ip", "-n", "wfsat-client", "neigh", "replace", CLIENT_GATEWAY, "lladdr", GW_MAC, "nud", "reachable", "dev", "client0"), calls_off)


class TestArpBridgeAndSessionIntegration(unittest.TestCase):
    def test_bridge_session_defense_command_routing(self):
        for action in ("defend-static", "defend-dai"):
            with mock.patch.object(bridge, "practice_command", return_value={"ok": True, "queued": action}) as mocked:
                res = bridge.run_command(f"session {action}", scenario="arp-spoofing")
            self.assertTrue(res["ok"])
            mocked.assert_called_once_with(action, "arp-spoofing")

    def test_session_rejects_arp_defense_on_other_scenarios(self):
        session = Session("evil-twin", Path("/tmp/wfsat_test_unused"))
        session.pool = mock.MagicMock()
        for action in ("defend-static", "defend-dai"):
            with self.assertRaises(RuntimeError):
                session.action(action)

    def test_session_arp_defense_actions_toggle_network_and_evidence(self):
        session = Session("arp-spoofing", Path("/tmp/wfsat_test_unused"))
        fake_net = mock.MagicMock()
        fake_net.set_static_arp.return_value = (True, "PERMANENT ok")
        fake_net.set_dai.return_value = (True, "nftables DAI ok")
        fake_net.neighbor_snapshot.return_value = {
            "client": [{"ip": CLIENT_GATEWAY, "mac": GW_MAC, "state": "PERMANENT"}],
            "gateway": [{"ip": CLIENT_IP, "mac": CL_MAC, "state": "PERMANENT"}],
        }
        fake_net.dai_stats.return_value = {"enabled": True, "backend": "nftables", "dropped": 3, "bindings": []}
        session.arp_net = fake_net
        session.evidence.devices = _devices()

        session.action("defend-static")
        fake_net.set_static_arp.assert_called_once_with(True)
        self.assertTrue(session.evidence.defense["static_arp_enabled"])
        self.assertTrue(session.evidence.defense["client_static_observed"])

        session.action("defend-dai")
        fake_net.set_dai.assert_called_once_with(True)
        self.assertTrue(session.evidence.defense["dai_enabled"])
        self.assertEqual(session.evidence.defense["dai_backend"], "nftables")
        self.assertEqual(session.evidence.defense["dai_dropped_packets"], 3)

    def test_bridge_arp_practice_live_data_populates_findings_and_defense_tags(self):
        ev = _baseline_evidence()
        ev.begin_attack(1_002_000)
        ev.ingest(_arp_reply(10, 1002.2, CLIENT_GATEWAY, ATK_MAC, CLIENT_IP, CL_MAC, source="client"))
        ev.update_neighbors(
            {
                "client": [{"ip": CLIENT_GATEWAY, "mac": ATK_MAC, "state": "REACHABLE"}],
                "gateway": [{"ip": CLIENT_IP, "mac": ATK_MAC, "state": "REACHABLE"}],
            },
            timestamp=1_002_300,
        )
        ev.ingest(_icmp_reply_client(11, 1002.5, ttl=62, seq=2))
        ev.ingest(_arp_pkt(12, 1002.6, source="attacker", **{"ip.src": CLIENT_IP, "ip.dst": SERVER_IP, "ip.ttl": 64, "icmp.type": 8, "icmp.seq": 2}))

        session_dict = {
            "id": "session_arp_1",
            "scenario": "arp-spoofing",
            "status": "running",
            "active": True,
            "attack_status": "running",
            "started": 1_000_000,
            "updated": 1_010_000,
            "evidence": ev.snapshot(),
        }
        summary, events, detections = bridge.arp_practice_live_data(session_dict)
        self.assertEqual(summary["scenario"], "arp-spoofing")
        self.assertGreater(len(events), 0)
        patterns = {f["pattern"] for f in detections["findings"]}
        self.assertIn("arp-table-poisoned-client", patterns)
        self.assertIn("arp-table-poisoned-gateway", patterns)
        self.assertIn("mitm-ttl-drop", patterns)
        self.assertIn("mitm-icmp-intercept", patterns)
        self.assertIn("arp-ip-mac-conflict", patterns)
        self.assertEqual(detections["arp_timeline"]["metrics"]["attacker_icmp_count"], 1)

    def test_standalone_script_includes_auto_capture_and_s7_detector(self):
        script = (Path(__file__).resolve().parents[1] / "arp_spoofing" / "et_arp_spoof.sh").read_text(encoding="utf-8")
        self.assertIn("ARP_CAPTURE", script)
        self.assertIn("et_detector.py", script)
        self.assertIn("--scenario arp-spoofing", script)


class TestArpOfflineDetector(unittest.TestCase):
    def test_sample_pcap_triggers_s7_conflict_multi_ip_and_ttl_drop(self):
        try:
            from scapy.all import ARP, Ether, ICMP, IP, wrpcap
            from detector import et_detector, make_sample_pcap
        except ImportError:
            self.skipTest("scapy is not installed in this environment")

        with tempfile.TemporaryDirectory() as tmpdir:
            # 1) Attack sample PCAP
            sample_pcap = Path(tmpdir) / "arp_sample.pcap"
            wrpcap(str(sample_pcap), make_sample_pcap.build_arp_spoofing_frames())
            arp_tl = et_detector.new_arp_timeline()
            aps = et_detector.parse_pcap(str(sample_pcap), arp_timeline=arp_tl)
            findings = et_detector.detect_arp_spoofing(arp_tl)

            self.assertEqual(aps, {})
            self.assertGreaterEqual(len(findings), 2)
            self.assertTrue(all(f["type"] == "ARP Spoofing" for f in findings))
            self.assertTrue(any(f["severity"] == "HIGH" and f["pattern"] == "arp-ip-mac-conflict" for f in findings))
            self.assertEqual(arp_tl["metrics"]["conflict_ips"], 2)
            self.assertEqual(arp_tl["metrics"]["multi_ip_macs"], 1)
            self.assertGreater(arp_tl["metrics"]["ttl_drops"], 0)
            self.assertGreater(arp_tl["metrics"]["unsolicited_replies"], 0)

            # 2) Clean normal ARP + ICMP PCAP produces 0 findings
            clean_pcap = Path(tmpdir) / "arp_clean.pcap"
            clean_frames = [
                Ether(src=CL_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=CLIENT_IP, hwsrc=CL_MAC, pdst=CLIENT_GATEWAY),
                Ether(src=GW_MAC, dst=CL_MAC) / ARP(op=2, psrc=CLIENT_GATEWAY, hwsrc=GW_MAC, pdst=CLIENT_IP, hwdst=CL_MAC),
                Ether(src=CL_MAC, dst=GW_MAC) / IP(src=CLIENT_IP, dst=SERVER_IP, ttl=64) / ICMP(type=8, seq=1),
                Ether(src=GW_MAC, dst=CL_MAC) / IP(src=SERVER_IP, dst=CLIENT_IP, ttl=63) / ICMP(type=0, seq=1),
            ]
            for i, pkt in enumerate(clean_frames):
                pkt.time = 1000.0 + i * 0.1
            wrpcap(str(clean_pcap), clean_frames)
            clean_tl = et_detector.new_arp_timeline()
            et_detector.parse_pcap(str(clean_pcap), arp_timeline=clean_tl)
            self.assertEqual(et_detector.detect_arp_spoofing(clean_tl), [])

            # 3) Mid-attack PCAP (no prior legit MAC captured) still caught via S7-multi-ip
            mid_pcap = Path(tmpdir) / "arp_mid.pcap"
            mid_frames = []
            for k in range(3):
                p1 = Ether(src=ATK_MAC, dst=CL_MAC) / ARP(op=2, psrc=CLIENT_GATEWAY, hwsrc=ATK_MAC, pdst=CLIENT_IP, hwdst=CL_MAC)
                p1.time = 2000.0 + k * 0.5
                p2 = Ether(src=ATK_MAC, dst=GW_MAC) / ARP(op=2, psrc=CLIENT_IP, hwsrc=ATK_MAC, pdst=CLIENT_GATEWAY, hwdst=GW_MAC)
                p2.time = 2000.1 + k * 0.5
                mid_frames.extend([p1, p2])
            wrpcap(str(mid_pcap), mid_frames)
            mid_tl = et_detector.new_arp_timeline()
            et_detector.parse_pcap(str(mid_pcap), arp_timeline=mid_tl)
            mid_findings = et_detector.detect_arp_spoofing(mid_tl)
            self.assertEqual(len(mid_findings), 1)
            self.assertEqual(mid_findings[0]["pattern"], "arp-multi-ip-mac")
            self.assertEqual(mid_findings[0]["severity"], "HIGH")


if __name__ == "__main__":
    unittest.main()
