import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import bridge
from practice.control import Controller
from practice.devices import Device, DevicePool
from practice.session import Session


class Hardware:
    def __init__(self, devices):
        self.items = devices
        self.calls = []
        self.missing = set()
        self.routes = {"eth0"}
        self.fail = None
    def devices(self): return self.items
    def uplinks(self): return self.routes
    def same_device(self, d): return d.name not in self.missing
    def run(self, *args, **kwargs):
        self.calls.append(args)
        if self.fail and self.fail == args:
            self.fail = None
            raise RuntimeError("injected failure")
        return ""


def dev(n, **kwargs):
    return Device(f"wlan{n}", f"phy{n}", f"/usb/{n}", n + 10, f"02:00:00:00:00:{n:02x}", "managed", addresses=[], **kwargs)


class DeviceLifecycleTests(unittest.TestCase):
    def test_roles_use_natural_order_and_remain_fixed_when_device_disappears(self):
        hw = Hardware([dev(10), dev(2), dev(1)])
        pool = DevicePool(hw)
        assigned = pool.allocate(("normal", "fake", "radio"))
        self.assertEqual([d.name for d in assigned.values()], ["wlan1", "wlan2", "wlan10"])
        hw.missing.add("wlan2")
        with self.assertRaisesRegex(RuntimeError, "자동 재배정"):
            pool.verify()
        self.assertEqual(pool.roles["fake"].name, "wlan2")

    def test_default_wireless_uplink_and_active_ap_are_not_reconfigured(self):
        items = [dev(0), dev(1), dev(2), dev(3)]
        items[1].mode = "AP"
        hw = Hardware(items)
        hw.routes.add("wlan0")
        pool = DevicePool(hw)
        assigned = pool.allocate(("transmitter", "radio"))
        self.assertEqual([d.name for d in assigned.values()], ["wlan2", "wlan3"])

    def test_failure_mid_prepare_restores_only_allocated_devices(self):
        hw = Hardware([dev(0), dev(1), dev(2)])
        pool = DevicePool(hw)
        pool.allocate(("normal", "radio"))
        hw.fail = ("iw", "dev", "wlan1", "set", "type", "monitor")
        with patch("practice.devices.shutil.which", return_value=None):
            pool.prepare("normal")
            with self.assertRaises(RuntimeError): pool.prepare("radio", "monitor")
            self.assertEqual(pool.restore(), [])
        self.assertFalse(any("wlan2" in call for call in hw.calls))
        self.assertIn(("iw", "dev", "wlan1", "set", "type", "managed"), hw.calls)
        self.assertFalse(any("killall" in call or "modprobe" in call for call in hw.calls))

    def test_multiple_virtual_interfaces_are_not_counted_as_independent_radios(self):
        a, b = dev(0), dev(1)
        b.phy = a.phy
        with self.assertRaises(RuntimeError): DevicePool(Hardware([a, b])).allocate(("normal", "radio"))

    def test_missing_device_during_restore_is_a_failure_not_a_substitution(self):
        hw = Hardware([dev(0)])
        pool = DevicePool(hw)
        pool.allocate(("radio",))
        pool.changed.append(pool.roles["radio"])
        hw.missing.add("wlan0")
        self.assertEqual(len(pool.restore()), 1)
        self.assertEqual(hw.calls, [])

    def test_repeated_start_stop_cycles_do_not_accumulate_roles(self):
        hw = Hardware([dev(0), dev(1), dev(2)])
        with patch("practice.devices.shutil.which", return_value=None):
            for _ in range(3):
                pool = DevicePool(hw)
                pool.allocate(("normal", "fake", "radio"))
                for role in pool.roles: pool.prepare(role, "monitor" if role == "radio" else "managed")
                self.assertEqual(pool.restore(), [])


class WorkerCleanupTests(unittest.TestCase):
    def test_status_write_failure_still_restores_devices(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            (path / "private").mkdir()
            pool = Mock()
            pool.restore.return_value = []
            worker = Session("evil-twin", path, pool)
            worker.publish = Mock(side_effect=OSError("disk full"))
            worker.shutdown()
            pool.restore.assert_called_once()
            self.assertTrue(any("상태 저장 실패" in e for e in worker.errors))

    def test_attack_without_live_capture_does_not_spawn_radio_commands(self):
        worker = Session("evil-twin", ".", Mock())
        worker.ap = Mock()
        with self.assertRaisesRegex(RuntimeError, "캡처"):
            worker.action("attack")
        worker.ap.assert_not_called()


class ControlTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.controller = Controller(".", self.temp.name)
        self.proc = Mock()
        self.proc.poll.return_value = None
        self.proc.stdin = io.BytesIO()

    def start(self):
        with patch("practice.control.subprocess.Popen", return_value=self.proc) as spawn:
            result = self.controller.command("start", "evil-twin")
            self.assertTrue(result["ok"])
            self.assertNotIn("shell", spawn.call_args.kwargs)
        return result

    def manifest(self, **values):
        state = {"status": "running", "evidence": {}}
        state.update(values)
        (self.controller.path / "session.json").write_text(json.dumps(state), encoding="utf-8")

    def test_start_is_idempotent_and_foreign_scenario_cannot_reuse_devices(self):
        first = self.start()
        self.assertEqual(self.controller.command("start", "evil-twin")["session"], first["session"])
        self.assertFalse(self.controller.command("start", "karma")["ok"])

    def test_attack_is_packet_gated_and_stop_uses_fixed_control_pipe(self):
        self.start()
        self.manifest()
        self.assertFalse(self.controller.command("attack", "evil-twin")["ok"])
        self.assertTrue(self.controller.command("stop", "evil-twin")["ok"])
        self.assertEqual(self.proc.stdin.getvalue(), b"stop\n")

    def test_completed_cleanup_can_start_new_session_without_overwriting(self):
        first = self.start()
        self.manifest(status="finished", cleanup_complete=True)
        self.proc.poll.return_value = 0
        with patch("practice.control.subprocess.Popen", return_value=Mock()):
            second = self.controller.command("start", "evil-twin")
        self.assertTrue(second["ok"])
        self.assertNotEqual(first["session"], second["session"])

    def test_crashed_worker_is_not_reported_as_running_or_silently_reallocated(self):
        self.start()
        self.manifest(status="running", cleanup_complete=False)
        self.proc.poll.return_value = 1
        self.assertEqual(self.controller.state("evil-twin")["status"], "failed")
        self.assertFalse(self.controller.command("start", "evil-twin")["ok"])
        another = Controller(".", self.temp.name)
        self.assertFalse(another.command("start", "karma")["ok"])

    def test_read_only_mode_rejects_session_start(self):
        with patch.object(bridge, "REPORT_ONLY", True):
            self.assertFalse(bridge.run_command("session start", scenario="evil-twin")["ok"])
            self.assertFalse(bridge.practice_command("start", "evil-twin")["ok"])

    def test_session_command_injection_is_rejected(self):
        self.assertFalse(bridge.run_command("session start; arbitrary", scenario="evil-twin")["ok"])

if __name__ == "__main__": unittest.main()
