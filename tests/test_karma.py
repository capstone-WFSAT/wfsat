"""Hardware-free unit tests for KARMA packet evidence, S5 offline detector, and bridge sync."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import bridge
from practice.packets import (
    FIELDS,
    KARMA_PROBE_TEST_PREFIX,
    KarmaEvidence,
    decode,
    decode_ssid,
)


def _make_line(values):
    row = [str(values.get(field, "")) for field in FIELDS]
    return "\t".join(row)


def _pkt(frame_no, ts_sec, *, source="radio", filename="radio.pcapng", **extra):
    vals = {
        "frame.number": frame_no,
        "frame.time_epoch": f"{ts_sec:.6f}",
        **extra,
    }
    return decode(FIELDS, _make_line(vals), source, filename)


class TestKarmaEvidence(unittest.TestCase):
    def test_decode_ssid_hex_and_plain(self):
        self.assertEqual(decode_ssid("436166655f46726565"), "Cafe_Free")
        self.assertEqual(decode_ssid("43:61:66:65"), "Cafe")
        self.assertEqual(decode_ssid("Library_Guest"), "Library_Guest")
        self.assertEqual(decode_ssid("<MISSING>"), "")

    def test_baseline_multi_ssid_controlled_probe_and_dhcp(self):
        ev = KarmaEvidence(started=1_000_000, require_directed_probe=True)
        victim = "de:ca:fb:ad:00:11"
        legit_bssid = "aa:11:22:33:44:01"
        karma_bssid = "02:de:ad:be:ef:99"

        # 1) Normal beacon + directed probe -> auto baseline, legit AP stays normal
        ev.ingest(_pkt(
            1, 1001.000,
            **{
                "wlan.fc.type": 0, "wlan.fc.subtype": 8,
                "wlan.bssid": legit_bssid, "wlan.sa": legit_bssid, "wlan.da": "ff:ff:ff:ff:ff:ff",
                "wlan.ssid": b"Cafe_Free_WiFi".hex(), "wlan.ds.current_channel": 6,
            },
        ))
        ev.ingest(_pkt(
            2, 1001.200,
            **{
                "wlan.fc.type": 0, "wlan.fc.subtype": 4,
                "wlan.bssid": "ff:ff:ff:ff:ff:ff", "wlan.ta": victim, "wlan.sa": victim,
                "wlan.da": "ff:ff:ff:ff:ff:ff", "wlan.ssid": b"Cafe_Free_WiFi".hex(),
            },
        ))
        ev.ingest(_pkt(
            3, 1001.205,
            **{
                "wlan.fc.type": 0, "wlan.fc.subtype": 5,
                "wlan.bssid": legit_bssid, "wlan.ta": legit_bssid, "wlan.sa": legit_bssid,
                "wlan.rx": victim, "wlan.da": victim,
                "wlan.ssid": b"Cafe_Free_WiFi".hex(), "wlan.ds.current_channel": 6,
            },
        ))
        snap_before = ev.snapshot()
        self.assertIsNotNone(snap_before["baseline"])
        self.assertEqual(snap_before["suspect_bssid_count"], 0)
        self.assertIn("Cafe_Free_WiFi", snap_before["exposed_ssids"])

        # 2) Attack starts: KARMA BSSID answers 3 distinct unadvertised SSIDs
        ev.begin_attack(1_002_000)
        for idx, ssid in enumerate(("Cafe_Free_WiFi", "Library_Guest", "Station_Guest")):
            t = 1002.1 + idx * 0.3
            ev.ingest(_pkt(
                10 + idx * 2, t,
                **{
                    "wlan.fc.type": 0, "wlan.fc.subtype": 4,
                    "wlan.bssid": "ff:ff:ff:ff:ff:ff", "wlan.ta": victim, "wlan.sa": victim,
                    "wlan.da": "ff:ff:ff:ff:ff:ff", "wlan.ssid": ssid.encode().hex(),
                },
            ))
            ev.ingest(_pkt(
                11 + idx * 2, t + 0.004,
                **{
                    "wlan.fc.type": 0, "wlan.fc.subtype": 5,
                    "wlan.bssid": karma_bssid, "wlan.ta": karma_bssid, "wlan.sa": karma_bssid,
                    "wlan.rx": victim, "wlan.da": victim,
                    "wlan.ssid": ssid.encode().hex(), "wlan.ds.current_channel": 6,
                },
            ))

        # 3) Controlled Probe Test verification
        test_ssid = f"{KARMA_PROBE_TEST_PREFIX}AABBCC"
        ev.ingest(_pkt(
            30, 1003.500,
            **{
                "wlan.fc.type": 0, "wlan.fc.subtype": 4,
                "wlan.bssid": "ff:ff:ff:ff:ff:ff", "wlan.ta": victim, "wlan.sa": victim,
                "wlan.da": "ff:ff:ff:ff:ff:ff", "wlan.ssid": test_ssid.encode().hex(),
            },
        ))
        ev.ingest(_pkt(
            31, 1003.503,
            **{
                "wlan.fc.type": 0, "wlan.fc.subtype": 5,
                "wlan.bssid": karma_bssid, "wlan.ta": karma_bssid, "wlan.sa": karma_bssid,
                "wlan.rx": victim, "wlan.da": victim,
                "wlan.ssid": test_ssid.encode().hex(), "wlan.ds.current_channel": 6,
            },
        ))

        # 4) Association acceptance + at0 DHCP ACK
        ev.ingest(_pkt(
            40, 1004.000,
            **{
                "wlan.fc.type": 0, "wlan.fc.subtype": 1,
                "wlan.bssid": karma_bssid, "wlan.ta": karma_bssid, "wlan.rx": victim,
                "wlan.fixed.status_code": 0,
            },
        ))
        ev.ingest(_pkt(
            41, 1004.200,
            source="karma_ap", filename="karma_ap.pcapng",
            **{
                "dhcp.option.dhcp": 5,
                "dhcp.hw.mac_addr": victim,
                "dhcp.ip.your": "10.0.0.52",
                "dhcp.option.router": "10.0.0.1",
            },
        ))

        snap = ev.snapshot()
        self.assertEqual(snap["kind"], "karma")
        self.assertEqual(snap["suspect_bssid_count"], 1)
        self.assertEqual(snap["max_ssids_per_bssid"], 4)
        self.assertEqual(snap["controlled_sent"], 1)
        self.assertEqual(snap["controlled_responded"], 1)
        self.assertEqual(len(snap["lured_clients"]), 1)
        self.assertEqual(snap["lured_clients"][0]["dhcp_ip"], "10.0.0.52")

        karma_resp = next(r for r in snap["responders"] if r["bssid"] == karma_bssid)
        legit_resp = next(r for r in snap["responders"] if r["bssid"] == legit_bssid)
        self.assertEqual(karma_resp["verdict"], "attack")
        self.assertEqual(legit_resp["verdict"], "normal")
        self.assertIsNotNone(karma_resp["avg_latency_ms"])


class TestKarmaBridgeProjection(unittest.TestCase):
    def test_karma_practice_live_data(self):
        session = {
            "id": "session_karma_test",
            "scenario": "karma",
            "status": "running",
            "active": True,
            "attack_status": "running",
            "started": 1_000_000,
            "updated": 1_015_000,
            "roles": [
                {"slot": 1, "role": "transmitter", "name": "wlan0", "phy": "phy0", "path": "hwsim"},
                {"slot": 2, "role": "radio", "name": "wlan1", "phy": "phy1", "path": "hwsim"},
            ],
            "evidence": {
                "kind": "karma",
                "exposed_ssids": ["Cafe_Free_WiFi", "Library_Guest", "Station_Guest"],
                "max_ssids_per_bssid": 3,
                "controlled_sent": 3,
                "controlled_responded": 3,
                "lured_clients": [{"mac": "de:ca:fb:ad:00:11", "dhcp_ip": "10.0.0.52"}],
                "responders": [
                    {
                        "bssid": "02:de:ad:be:ef:99",
                        "channel": 6,
                        "rssi": -38,
                        "security": "OPEN",
                        "responded_ssids": ["Cafe_Free_WiFi", "Library_Guest", "Station_Guest"],
                        "unadvertised_ssids": ["Cafe_Free_WiFi", "Library_Guest", "Station_Guest"],
                        "controlled_hits": ["WFSAT_ProbeTest_A1B2"],
                        "probe_resp_count": 4,
                        "verdict": "attack",
                    }
                ],
                "probe_pairs": [],
                "events": [{"time": 1_005_000, "text": "S5 탐지", "ref": "radio:11"}],
                "association_frames": [],
                "counts": {"Probe Request": 6, "Probe Response": 4, "total": 20},
            },
        }
        summary, events, detections = bridge.karma_practice_live_data(session)
        self.assertEqual(summary["scenario"], "karma")
        self.assertEqual(summary["connected_clients"], 1)
        self.assertEqual(len(events), 1)
        self.assertEqual(len(detections["ap_table"]), 1)
        self.assertTrue(detections["ap_table"][0]["signals"]["S5_karma"])
        self.assertEqual(detections["findings"][0]["type"], "KARMA")
        self.assertEqual(detections["karma_timeline"]["metrics"]["controlled_responded"], 3)

    def test_session_probe_test_command_routing(self):
        with mock.patch.object(bridge, "practice_command", return_value={"ok": True, "queued": "probe-test"}) as mocked:
            res = bridge.run_command("session probe-test", scenario="karma")
        self.assertTrue(res["ok"])
        mocked.assert_called_once_with("probe-test", "karma")


class TestKarmaOfflineDetector(unittest.TestCase):
    def test_sample_pcap_triggers_s5_without_false_positives(self):
        try:
            from scapy.all import wrpcap
            from detector import et_detector, make_sample_pcap
        except ImportError:
            self.skipTest("scapy is not installed in this environment")

        frames = make_sample_pcap.build_karma_frames()
        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_path = Path(tmpdir) / "karma_sample.pcap"
            wrpcap(str(pcap_path), frames)

            karma_timeline = {
                "directed_probes": 0,
                "probe_responses": 0,
                "exposed_ssids": [],
                "controlled_ssids": [],
                "pairs": [],
                "responders": [],
                "metrics": {},
            }
            assoc_timeline = {"frames": [], "omitted": 0}
            aps = et_detector.parse_pcap(
                str(pcap_path),
                association_timeline=assoc_timeline,
                karma_timeline=karma_timeline,
            )
            et_detector.apply_signals(aps)
            et_detector.score_aps(aps)
            karma_findings = et_detector.detect_karma(aps, karma_timeline)

            self.assertEqual(len(karma_findings), 1)
            self.assertEqual(karma_findings[0]["type"], "KARMA")
            self.assertEqual(karma_findings[0]["severity"], "HIGH")
            self.assertEqual(karma_findings[0]["suspect_bssid"], "02:DE:AD:BE:EF:99")
            self.assertGreaterEqual(karma_findings[0]["count"], 5)
            self.assertEqual(len(karma_findings[0]["controlled_hits"]), 3)
            self.assertFalse(aps["aa:11:22:33:44:01"].s5_karma)
            self.assertFalse(aps["bb:22:33:44:55:02"].s5_karma)
            self.assertEqual(karma_timeline["metrics"]["controlled_responded"], 3)
            self.assertEqual(len(assoc_timeline["frames"]), 2)


if __name__ == "__main__":
    unittest.main()
