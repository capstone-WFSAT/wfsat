"""Hardware-free unit tests for practice.console terminal launch and live log viewer."""
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from practice import console
from practice.session import Session


class TestSessionConsoleLauncher(unittest.TestCase):
    def test_build_terminal_argv_prefers_standalone_xterm_over_qterminal(self):
        which = lambda name: f"/usr/bin/{name}" if name in ("qterminal", "xterm") else None
        term, argv = console.build_terminal_argv(
            "/tmp/et_logs/practice/session_1",
            scenario="evil-twin",
            worker_pid=1234,
            which=which,
            python_exe="/usr/bin/python3",
            as_root=False,
        )
        self.assertEqual(term, "xterm")
        self.assertEqual(argv[0], "xterm")
        self.assertIn("-T", argv)
        self.assertTrue(any(arg.endswith("console.py") for arg in argv))
        self.assertIn("--scenario", argv)
        self.assertIn("evil-twin", argv)
        self.assertIn("--worker-pid", argv)
        self.assertIn("1234", argv)

    def test_build_terminal_argv_xfce4_uses_disable_server_and_window(self):
        which = lambda name: f"/usr/bin/{name}" if name in ("xfce4-terminal", "qterminal", "xterm") else None
        term, argv = console.build_terminal_argv(
            "/tmp/et_logs/practice/session_2",
            scenario="wps",
            which=which,
            python_exe="python3",
            as_root=False,
        )
        self.assertEqual(term, "xfce4-terminal")
        self.assertIn("--disable-server", argv)
        self.assertIn("--window", argv)
        self.assertIn("-x", argv)

    def test_build_terminal_argv_drops_privilege_for_sudo_user(self):
        which = lambda name: f"/usr/bin/{name}" if name in ("sudo", "qterminal", "xterm") else None
        term, argv = console.build_terminal_argv(
            "/tmp/et_logs/practice/session_3",
            scenario="karma",
            which=which,
            python_exe="python3",
            as_root=True,
            sudo_user="kali",
        )
        self.assertEqual(term, "xterm")
        self.assertEqual(argv[:3], ["sudo", "-u", "kali"])
        self.assertTrue(any(arg.startswith("--preserve-env=") for arg in argv))
        self.assertIn("xterm", argv)

    def test_build_terminal_argv_pure_root_prefers_xterm(self):
        which = lambda name: f"/usr/bin/{name}" if name in ("qterminal", "xterm") else None
        term, argv = console.build_terminal_argv(
            "/tmp/et_logs/practice/session_4",
            scenario="arp-spoofing",
            which=which,
            python_exe="python3",
            as_root=True,
            sudo_user="",
        )
        self.assertEqual(term, "xterm")
        self.assertEqual(argv[0], "xterm")
        self.assertIn("-T", argv)
        self.assertIn("-e", argv)

    def test_open_session_terminal_respects_disable_env(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with mock.patch.dict(os.environ, {"WFSAT_SESSION_CONSOLE": "0"}):
                term, proc, note = console.open_session_terminal(tmpdir, scenario="evil-twin")
        self.assertIsNone(term)
        self.assertIsNone(proc)
        self.assertIn("비활성화", note)

    def test_open_session_terminal_skips_cleanly_without_display(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with mock.patch.object(console, "resolve_gui_env", return_value=({}, False)):
                with mock.patch.dict(os.environ, {"WFSAT_SESSION_CONSOLE": "1"}):
                    term, proc, note = console.open_session_terminal(tmpdir, scenario="evil-twin")
        self.assertIsNone(term)
        self.assertIsNone(proc)
        self.assertIn("DISPLAY", note)


class TestSessionConsoleFollowAndLogging(unittest.TestCase):
    def test_follow_session_drains_worker_log_and_prints_summary(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sdir = Path(tmpdir) / "session_test_1"
            sdir.mkdir()
            (sdir / "worker.log").write_text(
                "[12:00:01] [INFO] 세션 초기화 시작\n[12:00:02] [OK] 장치 배정 완료\n",
                encoding="utf-8",
            )
            (sdir / "session.json").write_text(
                json.dumps({
                    "id": "session_test_1",
                    "scenario": "evil-twin",
                    "status": "finished",
                    "attack_status": "stopped",
                    "virtual": True,
                    "cleanup_complete": True,
                    "files": ["radio.pcapng", "normal.pcapng"],
                    "capture": {"radio": {"status": "stopped", "count": 42}},
                    "evidence": {"baseline": {"time": 1000}},
                    "errors": [],
                }),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = console.follow_session(sdir, scenario="evil-twin", wait_on_exit=False)
            out = buf.getvalue()
            self.assertEqual(rc, 0)
            self.assertIn("세션 초기화 시작", out)
            self.assertIn("장치 배정 완료", out)
            self.assertIn("status=finished", out)
            self.assertIn("radio.pcapng", out)

    def test_session_flush_console_logs_deduplicates_events_and_warnings(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            session = Session("evil-twin", Path(tmpdir))
            session.warnings.append("테스트 경고 1")
            session.evidence.events.append({"time": 1000, "ref": "radio:1", "text": "AP 광고 관측"})
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                session._flush_console_logs()
                session._flush_console_logs()
            out = buf.getvalue()
            self.assertEqual(out.count("테스트 경고 1"), 1)
            self.assertEqual(out.count("AP 광고 관측"), 1)


if __name__ == "__main__":
    unittest.main()
