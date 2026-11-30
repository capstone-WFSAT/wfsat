import unittest
from unittest.mock import Mock, patch

import bridge
from test_practice_packets import connected, packet, REAL, FAKE


class PracticeLiveStateTests(unittest.TestCase):
    def session(self):
        e = connected()
        e.ingest(packet(10, **{"wlan.bssid": FAKE, "wlan.rsn.version": ""}))
        return {"id": "current", "scenario": "evil-twin", "status": "running", "attack_status": "running",
                "started": 1000000, "updated": 1004000, "evidence": e.snapshot(),
                "roles": [{"role": "radio", "name": "wlan2"}], "commands": [{"name": "deauth"}]}

    def test_current_session_supplies_all_cards_without_legacy_files(self):
        session = self.session()
        controller = Mock()
        controller.state.return_value = session
        with patch.object(bridge, "REPORT_ONLY", False), patch.object(bridge, "_PRACTICE", controller), \
                patch.object(bridge, "read_summary") as summary, patch.object(bridge, "read_events") as events, \
                patch.object(bridge, "read_detections") as detections:
            data = bridge.build_state("evil-twin")
        summary.assert_not_called()
        events.assert_not_called()
        detections.assert_not_called()
        self.assertEqual(data["summary"]["bssid"], REAL)
        self.assertEqual(data["summary"]["status"], "running")
        self.assertEqual(data["summary"]["interface"], "wlan2")
        self.assertIsNone(data["summary"]["credentials_captured"])
        self.assertTrue(data["events"])
        self.assertEqual(len(data["detections"]["ap_table"]), 2)
        self.assertEqual(data["detections"]["findings"][0]["suspect_bssid"], FAKE)
        self.assertEqual(data["detections"]["association_timeline"]["frames"][0]["ref"], "radio:3")

    def test_preparing_session_does_not_require_packet_evidence(self):
        summary, events, detections = bridge.practice_live_data({"status": "preparing"})
        self.assertEqual(summary["status"], "idle")
        self.assertEqual(events, [])
        self.assertEqual(detections["ap_table"], [])

    def test_old_snapshot_uses_baseline_association_when_recent_window_has_advanced(self):
        session = self.session()
        evidence = session["evidence"]
        del evidence["association_frames"]
        evidence["frames"] = []
        _, _, detections = bridge.practice_live_data(session)
        self.assertEqual(detections["association_timeline"]["frames"][0]["ref"], "radio:3")

    def test_report_only_never_reads_live_session(self):
        controller = Mock()
        with patch.object(bridge, "REPORT_ONLY", True), patch.object(bridge, "_PRACTICE", controller), \
                patch.object(bridge, "read_detections", return_value={"ap_table": [], "findings": []}):
            data = bridge.build_state("evil-twin")
        controller.state.assert_not_called()
        self.assertIsNone(data["practice"])
        self.assertIsNone(data["summary"])


if __name__ == "__main__":
    unittest.main()
