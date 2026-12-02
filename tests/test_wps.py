"""Hardware-free unit tests for WPS packet evidence, S6 offline detector, and bridge sync."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import bridge
from practice.packets import (
    FIELDS,
    WpsEvidence,
    decode,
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


class TestWpsEvidence(unittest.TestCase):
    def test_decode_wps_labels_and_fields(self):
        p_m4 = _pkt(
            1, 1001.0,
            **{
                "wlan.fc.type": 2, "wlan.fc.subtype": 0,
                "wlan.bssid": "aa:11:22:33:44:55",
                "wlan.ta": "aa:11:22:33:44:55", "wlan.ra": "de:ad:be:ef:11:07",
                "eap.code": 1, "eap.type": 254, "wps.message_type": "0x08",
            },
        )
        self.assertEqual(p_m4["label"], "WPS M4")
        self.assertEqual(p_m4["wps_msg_name"], "M4")

        p_nack = _pkt(
            2, 1001.1,
            **{
                "wlan.fc.type": 2, "wlan.fc.subtype": 0,
                "wlan.bssid": "aa:11:22:33:44:55",
                "wlan.ta": "de:ad:be:ef:11:07", "wlan.ra": "aa:11:22:33:44:55",
                "eap.code": 2, "eap.type": 254, "wps.message_type": "0x0e",
                "wps.config_error": 18,
            },
        )
        self.assertEqual(p_nack["label"], "WPS WSC_NACK")
        self.assertEqual(p_nack["wps_config_error"], 18)

    def test_baseline_bruteforce_m5_m8_and_lockout(self):
        ev = WpsEvidence(started=1_000_000, require_wps_ap=True)
        safe_ap = "cc:33:44:55:66:01"
        target_ap = "aa:11:22:33:44:55"
        peer = "de:ad:be:ef:11:07"

        # 1) Normal APs: one WPS-OFF, one WPS-ON (Unlocked) -> auto baseline
        ev.ingest(_pkt(
            1, 1001.0,
            **{
                "wlan.fc.type": 0, "wlan.fc.subtype": 8,
                "wlan.bssid": safe_ap, "wlan.sa": safe_ap, "wlan.da": "ff:ff:ff:ff:ff:ff",
                "wlan.ssid": b"Office_Secure".hex(), "wlan.ds.current_channel": 6,
            },
        ))
        ev.ingest(_pkt(
            2, 1001.1,
            **{
                "wlan.fc.type": 0, "wlan.fc.subtype": 8,
                "wlan.bssid": target_ap, "wlan.sa": target_ap, "wlan.da": "ff:ff:ff:ff:ff:ff",
                "wlan.ssid": b"WPS_Lab_AP".hex(), "wlan.ds.current_channel": 6,
                "wlan.rsn.version": 1,
                "wps.wifi_protected_setup_state": 2,
                "wps.ap_setup_locked": 0,
            },
        ))
        snap0 = ev.snapshot()
        self.assertIsNotNone(snap0["baseline"])
        self.assertEqual(snap0["baseline"]["target_bssid"], target_ap)
        self.assertFalse(snap0["baseline"]["target_locked"])
        self.assertEqual(snap0["suspect_count"], 0)
        self.assertEqual(len(snap0["wps_aps"]), 1)

        # 2) Repeated M1..M4 + WSC_NACK attempts -> S6 detection
        ev.begin_attack(1_002_000)
        fno = 10
        for attempt in range(4):
            t0 = 1002.1 + attempt * 0.4
            for idx, (mhex, from_ap) in enumerate((("0x04", False), ("0x05", True), ("0x07", False), ("0x08", True), ("0x0e", False))):
                tx = target_ap if from_ap else peer
                rx = peer if from_ap else target_ap
                ev.ingest(_pkt(
                    fno, t0 + idx * 0.02,
                    **{
                        "wlan.fc.type": 2, "wlan.fc.subtype": 0,
                        "wlan.bssid": target_ap, "wlan.ta": tx, "wlan.ra": rx,
                        "wlan.sa": tx, "wlan.da": rx,
                        "eap.code": 1 if from_ap else 2, "eap.type": 254,
                        "wps.message_type": mhex,
                    },
                ))
                fno += 1

        snap_mid = ev.snapshot()
        self.assertEqual(snap_mid["kind"], "wps")
        self.assertEqual(snap_mid["suspect_count"], 1)
        self.assertEqual(snap_mid["total_attempts"], 4)
        self.assertEqual(snap_mid["total_nacks"], 4)
        self.assertEqual(snap_mid["actors"][0]["verdict"], "attack")
        self.assertEqual(snap_mid["max_stage"], "M4")
        self.assertFalse(snap_mid["first_half_cracked"])

        # 3) Valid PIN progression M5 -> M7 -> WSC_DONE + AP Lockout beacon
        for idx, (mhex, from_ap) in enumerate((("0x09", False), ("0x0b", False), ("0x0f", False))):
            ev.ingest(_pkt(
                fno, 1005.0 + idx * 0.05,
                **{
                    "wlan.fc.type": 2, "wlan.fc.subtype": 0,
                    "wlan.bssid": target_ap, "wlan.ta": peer, "wlan.ra": target_ap,
                    "wlan.sa": peer, "wlan.da": target_ap,
                    "eap.code": 2, "eap.type": 254, "wps.message_type": mhex,
                },
            ))
            fno += 1

        ev.ingest(_pkt(
            fno, 1006.0,
            **{
                "wlan.fc.type": 0, "wlan.fc.subtype": 8,
                "wlan.bssid": target_ap, "wlan.sa": target_ap, "wlan.da": "ff:ff:ff:ff:ff:ff",
                "wlan.ssid": b"WPS_Lab_AP".hex(), "wlan.ds.current_channel": 6,
                "wlan.rsn.version": 1,
                "wps.wifi_protected_setup_state": 2,
                "wps.ap_setup_locked": 1,
            },
        ))

        snap_end = ev.snapshot()
        self.assertTrue(snap_end["first_half_cracked"])
        self.assertTrue(snap_end["pin_cracked"])
        self.assertTrue(snap_end["lockout_detected"])
        self.assertEqual(snap_end["max_stage"], "WSC_DONE")


class TestWpsBridgeProjection(unittest.TestCase):
    def test_wps_practice_live_data(self):
        session = {
            "id": "session_wps_test",
            "scenario": "wps",
            "status": "running",
            "active": True,
            "attack_status": "running",
            "started": 1_000_000,
            "updated": 1_020_000,
            "roles": [
                {"slot": 1, "role": "transmitter", "name": "wlan0", "phy": "phy0", "path": "hwsim"},
                {"slot": 2, "role": "radio", "name": "wlan1", "phy": "phy1", "path": "hwsim"},
                {"slot": 3, "role": "target_ap (가상 WPS AP)", "name": "wlan2", "phy": "phy2", "path": "hwsim"},
            ],
            "evidence": {
                "kind": "wps",
                "target_bssid": "aa:11:22:33:44:55",
                "target_ssid": "WPS_Lab_AP",
                "total_attempts": 6,
                "total_nacks": 6,
                "max_stage": "M4",
                "lockout_detected": True,
                "first_half_cracked": False,
                "pin_cracked": False,
                "wps_aps": [
                    {
                        "bssid": "aa:11:22:33:44:55",
                        "ssid": "WPS_Lab_AP",
                        "channel": 6,
                        "rssi": -42,
                        "security": "RSN",
                        "wps_enabled": True,
                        "wps_state": "Configured",
                        "wps_locked": True,
                    }
                ],
                "aps": [
                    {
                        "bssid": "aa:11:22:33:44:55",
                        "ssid": "WPS_Lab_AP",
                        "channel": 6,
                        "rssi": -42,
                        "security": "RSN",
                        "wps_enabled": True,
                        "wps_locked": True,
                    }
                ],
                "actors": [
                    {
                        "peer": "de:ad:be:ef:11:07",
                        "bssid": "aa:11:22:33:44:55",
                        "ssid": "WPS_Lab_AP",
                        "attempts": 6,
                        "nack_count": 6,
                        "eap_fail_count": 0,
                        "max_stage": "M4",
                        "lockout_seen": True,
                        "pin_cracked": False,
                        "verdict": "attack",
                    }
                ],
                "exchanges": [],
                "credentials": [],
                "events": [{"time": 1_010_000, "text": "S6 탐지", "ref": "radio:20"}],
            },
        }
        summary, events, detections = bridge.wps_practice_live_data(session)
        self.assertEqual(summary["scenario"], "wps")
        self.assertEqual(len(events), 1)
        self.assertEqual(len(detections["ap_table"]), 1)
        self.assertTrue(detections["ap_table"][0]["signals"]["S6_wps"])
        self.assertEqual(detections["findings"][0]["type"], "WPS Attack")
        self.assertEqual(detections["wps_timeline"]["metrics"]["total_nacks"], 6)

    def test_session_wps_commands_routing(self):
        with mock.patch.object(bridge, "practice_command", return_value={"ok": True, "queued": "pin-test"}) as mocked:
            res = bridge.run_command("session pin-test", scenario="wps")
        self.assertTrue(res["ok"])
        mocked.assert_called_once_with("pin-test", "wps")

        with mock.patch.object(bridge, "practice_command", return_value={"ok": True, "queued": "lock-wps"}) as mocked:
            res = bridge.run_command("session lock-wps", scenario="wps")
        self.assertTrue(res["ok"])
        mocked.assert_called_once_with("lock-wps", "wps")


class TestWpsOfflineDetector(unittest.TestCase):
    def test_sample_pcap_triggers_s6_without_false_positives(self):
        try:
            from scapy.all import wrpcap
            from detector import et_detector, make_sample_pcap
        except ImportError:
            self.skipTest("scapy is not installed in this environment")

        frames = make_sample_pcap.build_wps_frames()
        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_path = Path(tmpdir) / "wps_sample.pcap"
            wrpcap(str(pcap_path), frames)

            wps_timeline = {
                "eap_wsc_frames": 0,
                "wps_aps": [],
                "actors": [],
                "exchanges": [],
                "metrics": {},
            }
            aps = et_detector.parse_pcap(str(pcap_path), wps_timeline=wps_timeline)
            et_detector.apply_signals(aps)
            et_detector.score_aps(aps)
            wps_findings = et_detector.detect_wps(aps, wps_timeline)

            self.assertEqual(len(wps_findings), 1)
            self.assertEqual(wps_findings[0]["type"], "WPS Attack")
            self.assertEqual(wps_findings[0]["severity"], "HIGH")
            self.assertEqual(wps_findings[0]["suspect_bssid"], "AA:11:22:33:44:55")
            self.assertGreaterEqual(wps_findings[0]["attempts"], 6)
            self.assertGreaterEqual(wps_findings[0]["nacks"], 6)
            self.assertTrue(wps_findings[0]["pin_cracked"])
            self.assertTrue(wps_findings[0]["lockout_seen"])
            self.assertTrue(aps["aa:11:22:33:44:55"].s6_wps)
            self.assertFalse(aps["cc:33:44:55:66:01"].s6_wps)
            self.assertTrue(wps_timeline["metrics"]["lockout_detected"])


if __name__ == "__main__":
    unittest.main()
