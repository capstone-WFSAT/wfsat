"""Hardware-free unit tests for Beacon Flood real-time WIDS/WIPS detection, impact telemetry, and defenses."""
from pathlib import Path
import unittest
from unittest import mock

import bridge
from practice.beacon_lab import BeaconVirtualLab
from practice.packets import (
    BEACON_DEFAULT_RATELIMIT_PPS,
    BeaconEvidence,
    FIELDS,
    decode,
)
from practice.session import Session

NORMAL_AP = "00:11:22:33:44:55"
NORMAL_SSID_HEX = b"Beacon_Lab_AP".hex()


def _pkt(frame_no, ts_sec, *, source="radio", filename="radio.pcapng", **values):
    raw = {
        "frame.number": str(frame_no),
        "frame.time_epoch": f"{ts_sec:.6f}",
        "frame.len": "128",
        "wlan.bssid": NORMAL_AP,
        "wlan.sa": NORMAL_AP,
        "wlan.da": "ff:ff:ff:ff:ff:ff",
        "wlan.ta": NORMAL_AP,
        "wlan.ra": "ff:ff:ff:ff:ff:ff",
        "wlan.fc.type": "0",
        "wlan.fc.subtype": "8",
        "wlan.ssid": NORMAL_SSID_HEX,
        "wlan.seq": str(frame_no),
        "wlan.fc.retry": "0",
        "wlan.fixed.capabilities": "0x0411",
        "wlan.fixed.beacon": "100",
        "wlan.rsn.version": "1",
        "wlan.rsn.akms.type": "2",
        "wlan.rsn.pcs.type": "4",
        "wlan.ds.current_channel": "6",
    }
    raw.update({k: str(v) for k, v in values.items()})
    return decode(FIELDS, "\t".join(raw.get(field, "") for field in FIELDS), source, filename)


def _baseline_evidence():
    ev = BeaconEvidence(started=1_000_000, normal_bssid=NORMAL_AP, attack_channel=6, clean_channel=11, require_normal_ap=True)
    for i in range(1, 5):
        ev.ingest(_pkt(i, 1001.0 + i * 0.102))
    return ev


class TestBeaconStreamingAndDefense(unittest.TestCase):
    def test_baseline_s4_numeric_allowlist_and_oui_laa_monitoring(self):
        ev = _baseline_evidence()
        snap0 = ev.snapshot()
        self.assertEqual(snap0["kind"], "beacon-flood")
        self.assertIsNotNone(snap0["baseline"])
        self.assertEqual(snap0["authorized_bssids"], [NORMAL_AP])
        self.assertEqual(snap0["authorized_ouis"], ["00:11:22"])
        self.assertEqual(snap0["metrics"]["unauthorized_bssid_count"], 0)
        self.assertTrue(snap0["impact"]["measured"])
        self.assertIsNotNone(snap0["impact"]["normal_ap_interval_ms"])

        # Enable allowlist defense + start flood with 12 numeric SSIDs using LAA MACs (02:aa:bb:...)
        ev.set_defense(allowlist_enabled=True, client_bssid_pinned=True)
        ev.begin_attack(1_002_000)
        for i in range(1, 13):
            fake_bssid = f"02:aa:bb:00:00:{i:02x}"
            ev.ingest(_pkt(
                100 + i, 1002.1 + i * 0.02,
                **{
                    "wlan.bssid": fake_bssid,
                    "wlan.sa": fake_bssid,
                    "wlan.ta": fake_bssid,
                    "wlan.ssid": f"Free_WiFi_{i}".encode().hex(),
                    "wlan.fixed.capabilities": "0x0401",
                    "wlan.rsn.version": "",
                    "wlan.rsn.akms.type": "",
                    "wlan.rsn.pcs.type": "",
                },
            ))

        snap = ev.snapshot()
        self.assertEqual(snap["metrics"]["s4_group_count"], 1)
        self.assertEqual(snap["metrics"]["unauthorized_bssid_count"], 12)
        self.assertEqual(snap["metrics"]["laa_bssid_count"], 12)
        self.assertEqual(snap["defense"]["suppressed_beacons"], 12)
        self.assertEqual(snap["defense"]["quarantined_bssid_count"], 12)
        self.assertTrue(any(f["pattern"] == "numeric-ssid-group" for f in snap["findings"]))
        self.assertTrue(any("실시간 WIDS S4 탐지" in e["text"] for e in snap["events"]))
        self.assertTrue(any(o["oui"] == "02:AA:BB" and o["is_laa"] for o in snap["unauthorized_ouis"]))

    def test_s4_burst_random_ssid_and_wips_ratelimit_containment(self):
        ev = _baseline_evidence()
        ev.set_defense(ratelimit_enabled=True, ratelimit_pps=BEACON_DEFAULT_RATELIMIT_PPS)
        ev.begin_attack(1_002_000)

        # Inject 14 non-numeric random SSIDs with identical IE fingerprint within 1 second (sec=1)
        random_names = [
            "AlphaNet", "BravoSpot", "CharlieHub", "DeltaWave", "EchoZone",
            "FoxtrotAP", "GolfMesh", "HotelGuest", "IndiaLink", "JulietAir",
            "KiloCloud", "LimaBeam", "MikeSignal", "NovemberSky",
        ]
        fno = 200
        for rep in range(3):
            for idx, name in enumerate(random_names):
                fake_bssid = f"06:cc:dd:00:01:{idx:02x}"
                ev.ingest(_pkt(
                    fno, 1002.1 + (rep * 14 + idx) * 0.015,
                    **{
                        "wlan.bssid": fake_bssid,
                        "wlan.sa": fake_bssid,
                        "wlan.ta": fake_bssid,
                        "wlan.ssid": name.encode().hex(),
                        "wlan.fixed.capabilities": "0x0401",
                        "wlan.rsn.version": "",
                        "wlan.rsn.akms.type": "",
                        "wlan.rsn.pcs.type": "",
                    },
                ))
                fno += 1

        should_contain, ref, reason = ev.wips_should_contain()
        self.assertTrue(should_contain)
        self.assertTrue(bool(ref))
        self.assertTrue(bool(reason))

        ev.record_wips_mitigation(1_003_000, reason=reason, ref=ref)
        should_again, _, _ = ev.wips_should_contain()
        self.assertFalse(should_again)

        snap = ev.snapshot()
        self.assertTrue(snap["metrics"]["s4_burst_detected"])
        self.assertTrue(any(f["pattern"] == "burst-new-bssid" for f in snap["findings"]))
        self.assertTrue(snap["defense"]["wips_mitigated"])
        self.assertGreater(snap["defense"]["suppressed_beacons"], 0)
        self.assertTrue(any("WIPS 자동 억제 완료" in e["text"] for e in snap["events"]))

    def test_rrm_clean_channel_switch_and_normal_usage_impact(self):
        ev = _baseline_evidence()
        ev.update_impact({
            "client_connected": True,
            "client_bssid": NORMAL_AP,
            "client_channel": 6,
            "ping_rtt_ms": 1.4,
            "ping_loss_pct": 0.0,
            "scan_total_bss": 1,
            "scan_authorized_bss": 1,
        })
        self.assertEqual(ev.snapshot()["impact"]["baseline_rtt_ms"], 1.4)

        ev.begin_attack(1_002_000)
        ev.update_impact({
            "client_connected": True,
            "client_bssid": NORMAL_AP,
            "client_channel": 6,
            "ping_rtt_ms": 8.6,
            "ping_loss_pct": 20.0,
            "scan_total_bss": 31,
            "scan_authorized_bss": 1,
        })
        snap_hit = ev.snapshot()
        self.assertEqual(snap_hit["impact"]["scan_fake_bss"], 30)
        self.assertIn("지연·손실", snap_hit["impact"]["status"])

        # Switch normal AP to clean channel 11 -> observed Beacon on CH 11 verifies channel hop
        ev.set_defense(channel_hop_enabled=True, normal_channel=11)
        ev.ingest(_pkt(500, 1005.0, **{"wlan.ds.current_channel": "11"}))
        ev.update_impact({
            "client_connected": True,
            "client_bssid": NORMAL_AP,
            "client_channel": 11,
            "ping_rtt_ms": 1.3,
            "ping_loss_pct": 0.0,
            "scan_total_bss": 1,
            "scan_authorized_bss": 1,
        })
        snap_def = ev.snapshot()
        self.assertTrue(snap_def["defense"]["channel_hop_verified"])
        self.assertEqual(snap_def["defense"]["observed_normal_channel"], 11)
        self.assertEqual(snap_def["defense"]["channel_hop_ref"], "radio:500")
        self.assertIn("CH 11", snap_def["impact"]["status"])


class TestBeaconVirtualLabConfig(unittest.TestCase):
    def test_hostapd_and_victim_wpa_conf_pinning(self):
        lab = BeaconVirtualLab(channel=6, clean_channel=11, essid="Beacon_Lab_AP")
        ap_conf_ch6 = lab.build_hostapd_conf("/tmp/ap_ctrl", iface="wlan2", channel=6)
        ap_conf_ch11 = lab.build_hostapd_conf("/tmp/ap_ctrl", iface="wlan2", channel=11)
        self.assertIn("ssid=Beacon_Lab_AP", ap_conf_ch6)
        self.assertIn("channel=6", ap_conf_ch6)
        self.assertIn("channel=11", ap_conf_ch11)

        wpa_open = lab.build_victim_wpa_conf("/tmp/wpa_ctrl")
        self.assertNotIn("bssid=", wpa_open)
        self.assertNotIn("scan_freq=", wpa_open)

        wpa_pinned = lab.build_victim_wpa_conf("/tmp/wpa_ctrl", pinned_bssid=NORMAL_AP, scan_freq=2462)
        self.assertIn(f"bssid={NORMAL_AP}", wpa_pinned)
        self.assertIn("scan_freq=2462", wpa_pinned)
        self.assertIn('bgscan=""', wpa_pinned)


class TestBeaconDefenseRoutingAndProjection(unittest.TestCase):
    def test_bridge_session_defense_command_routing(self):
        for action in ("defend-allowlist", "defend-ratelimit", "defend-channel"):
            with mock.patch.object(bridge, "practice_command", return_value={"ok": True, "queued": action}) as mocked:
                res = bridge.run_command(f"session {action}", scenario="beacon-flood")
            self.assertTrue(res["ok"])
            mocked.assert_called_once_with(action, "beacon-flood")

    def test_session_rejects_beacon_defense_on_other_scenarios(self):
        session = Session("evil-twin", Path("/tmp/wfsat_test_unused"))
        session.pool = mock.MagicMock()
        for action in ("defend-allowlist", "defend-ratelimit", "defend-channel"):
            with self.assertRaises(RuntimeError):
                session.action(action)

    def test_session_wips_ratelimit_containment_stops_attack(self):
        session = Session("beacon-flood", Path("/tmp/wfsat_test_unused"))
        session.pool = mock.MagicMock()
        session.channel = 6
        session.evidence = _baseline_evidence()
        session.evidence.begin_attack(1_002_000)
        for i in range(1, 10):
            fake = f"02:de:ad:00:00:{i:02x}"
            session.evidence.ingest(_pkt(
                300 + i, 1002.1 + i * 0.02,
                **{"wlan.bssid": fake, "wlan.sa": fake, "wlan.ta": fake, "wlan.ssid": f"Free_WiFi_{i}".encode().hex()},
            ))
        session.attack_status = "running"
        with mock.patch.object(session, "stop_process") as stop_mock:
            session.action("defend-ratelimit")
        stop_mock.assert_called_once_with("other-attack")
        self.assertEqual(session.attack_status, "stopped")
        self.assertTrue(session.evidence.wips_mitigated)

    def test_beacon_practice_live_data_projection(self):
        ev = _baseline_evidence()
        ev.set_defense(allowlist_enabled=True, client_bssid_pinned=True)
        ev.begin_attack(1_002_000)
        for i in range(1, 10):
            fake = f"02:aa:bb:00:00:{i:02x}"
            ev.ingest(_pkt(
                400 + i, 1002.1 + i * 0.02,
                **{"wlan.bssid": fake, "wlan.sa": fake, "wlan.ta": fake, "wlan.ssid": f"Free_WiFi_{i}".encode().hex()},
            ))
        session_dict = {
            "id": "session_bf_test",
            "scenario": "beacon-flood",
            "status": "running",
            "active": True,
            "attack_status": "running",
            "started": 1_000_000,
            "updated": 1_010_000,
            "roles": [
                {"slot": 1, "role": "transmitter", "name": "wlan0", "phy": "phy0", "path": "hwsim"},
                {"slot": 2, "role": "radio", "name": "wlan1", "phy": "phy1", "path": "hwsim"},
            ],
            "evidence": ev.snapshot(),
        }
        summary, events, detections = bridge.beacon_practice_live_data(session_dict)
        self.assertEqual(summary["scenario"], "beacon-flood")
        self.assertIn("허용목록", summary["dos_method"])
        self.assertGreater(len(events), 0)
        self.assertEqual(detections["source"], "practice")
        self.assertIsNotNone(detections["beacon_timeline"])
        self.assertTrue(any(r["status"] == "격리됨 (방어)" for r in detections["ap_table"]))
        self.assertTrue(any(f["type"] == "Beacon Flood" for f in detections["findings"]))


if __name__ == "__main__":
    unittest.main()
