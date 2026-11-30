"""No wireless commands are executed: verify dashboard AP job registration."""
import unittest
from unittest.mock import patch

import bridge


class NormalAPBridgeTests(unittest.TestCase):
    def test_dashboard_and_legacy_ap_are_tracked(self):
        for option in ("--dashboard", "--observe"):
            with self.subTest(option=option), patch.object(bridge, "REPORT_ONLY", False), \
                    patch.object(bridge, "_is_root", return_value=True), \
                    patch.object(bridge, "_active_normal_ap", return_value=(None, None)), \
                    patch.object(bridge, "_run_background", return_value={"ok": True}) as launch:
                result = bridge.run_command(f"ap {option} wlan1", scenario="evil-twin")
                self.assertTrue(result["ok"])
                self.assertTrue(launch.call_args.kwargs["normal_ap"])

    def test_running_ap_is_reused(self):
        with patch.object(bridge, "REPORT_ONLY", False), \
                patch.object(bridge, "_active_normal_ap", return_value=("existing", object())), \
                patch.object(bridge, "_run_background") as launch:
            result = bridge.run_command("ap --dashboard wlan1", scenario="evil-twin")
            self.assertEqual(result["job"], "existing")
            launch.assert_not_called()

    def test_other_scenario_cannot_start_dashboard_ap(self):
        with patch.object(bridge, "REPORT_ONLY", False), patch.object(bridge, "_run_background") as launch:
            result = bridge.run_command("ap --dashboard wlan1", scenario="karma")
            self.assertFalse(result["ok"])
            launch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
