"""Hardware-free unit tests for KARMA client defenses (Open auto-join disable & MAC randomization)."""
from pathlib import Path
import unittest
from unittest import mock

import bridge
from practice.karma_lab import (
    DEFAULT_PNL_SSIDS,
    KarmaVirtualLab,
    generate_random_laa_mac,
    is_laa_mac,
)
from practice.packets import FIELDS, KarmaEvidence, decode
from practice.session import Session

HWSIM_PERM_MAC = "02:00:00:00:02:00"  # Default mac80211_hwsim MAC (already has LAA bit set!)
RANDOM_LAA_MAC_1 = "0a:4f:19:aa:bb:11"
RANDOM_LAA_MAC_2 = "0e:7c:23:cc:dd:22"
KARMA_BSSID = "02:de:ad:be:ef:99"


def _pkt(frame_no, ts_sec, *, source="radio", filename="radio.pcapng", **extra):
    vals = {
        "frame.number": str(frame_no),
        "frame.time_epoch": f"{ts_sec:.6f}",
        **{k: str(v) for k, v in extra.items()},
    }
    return decode(FIELDS, "\t".join(vals.get(field, "") for field in FIELDS), source, filename)


def _directed_probe(frame_no, ts_sec, client_mac, ssid):
    return _pkt(
        frame_no,
        ts_sec,
        **{
            "wlan.fc.type": 0,
            "wlan.fc.subtype": 4,
            "wlan.bssid": "ff:ff:ff:ff:ff:ff",
            "wlan.ta": client_mac,
            "wlan.sa": client_mac,
            "wlan.da": "ff:ff:ff:ff:ff:ff",
            "wlan.ssid": ssid.encode("utf-8").hex(),
        },
    )


def _wildcard_probe(frame_no, ts_sec, client_mac):
    return _pkt(
        frame_no,
        ts_sec,
        **{
            "wlan.fc.type": 0,
            "wlan.fc.subtype": 4,
            "wlan.bssid": "ff:ff:ff:ff:ff:ff",
            "wlan.ta": client_mac,
            "wlan.sa": client_mac,
            "wlan.da": "ff:ff:ff:ff:ff:ff",
            "wlan.ssid": "",
        },
    )


def _probe_resp(frame_no, ts_sec, bssid, client_mac, ssid):
    return _pkt(
        frame_no,
        ts_sec,
        **{
            "wlan.fc.type": 0,
            "wlan.fc.subtype": 5,
            "wlan.bssid": bssid,
            "wlan.ta": bssid,
            "wlan.sa": bssid,
            "wlan.ra": client_mac,
            "wlan.da": client_mac,
            "wlan.ssid": ssid.encode("utf-8").hex(),
            "wlan.ds.current_channel": 6,
        },
    )


class TestKarmaVirtualLabDefenseConfig(unittest.TestCase):
    def test_generate_random_laa_mac_properties(self):
        for _ in range(20):
            mac = generate_random_laa_mac(exclude=(HWSIM_PERM_MAC,))
            self.assertTrue(is_laa_mac(mac))
            self.assertNotEqual(mac, HWSIM_PERM_MAC)
            self.assertFalse(mac.startswith("02:00:00:"))

    def test_build_victim_wpa_conf_default_vs_hardened(self):
        lab_default = KarmaVirtualLab(channel=6, pnl_ssids=DEFAULT_PNL_SSIDS)
        conf_default = lab_default.build_victim_wpa_conf("/tmp/wpa_ctrl")
        self.assertIn("scan_ssid=1", conf_default)
        self.assertNotIn("disabled=1", conf_default)
        self.assertNotIn("preassoc_mac_addr=1", conf_default)
        self.assertNotIn("mac_addr=1", conf_default)
        for ssid in DEFAULT_PNL_SSIDS:
            self.assertIn(f'ssid="{ssid}"', conf_default)

        lab_no_auto = KarmaVirtualLab(channel=6, pnl_ssids=DEFAULT_PNL_SSIDS, auto_join_disabled=True)
        conf_no_auto = lab_no_auto.build_victim_wpa_conf("/tmp/wpa_ctrl")
        self.assertIn("disabled=1", conf_no_auto)
        self.assertNotIn("scan_ssid=1", conf_no_auto)
        self.assertNotIn("preassoc_mac_addr=1", conf_no_auto)

        lab_both = KarmaVirtualLab(
            channel=6,
            pnl_ssids=DEFAULT_PNL_SSIDS,
            auto_join_disabled=True,
            mac_randomization=True,
        )
        conf_both = lab_both.build_victim_wpa_conf("/tmp/wpa_ctrl")
        self.assertIn("mac_addr=1", conf_both)
        self.assertIn("preassoc_mac_addr=1", conf_both)
        self.assertIn("rand_addr_lifetime=60", conf_both)
        self.assertIn("disabled=1", conf_both)
        self.assertNotIn("scan_ssid=1", conf_both)


class TestKarmaPacketVerifiedDefense(unittest.TestCase):
    def test_autojoin_disable_verified_by_wildcard_probes_and_invalidated_by_leak_or_lure(self):
        ev = KarmaEvidence(
            started=1_000_000,
            devices={"victim": {"iface": "wlan2", "mac": HWSIM_PERM_MAC, "permanent_mac": HWSIM_PERM_MAC}},
            require_directed_probe=True,
        )
        # Normal PNL baseline
        ev.ingest(_directed_probe(1, 1001.0, HWSIM_PERM_MAC, "Cafe_Free_WiFi"))
        self.assertIsNotNone(ev.baseline)

        # Attack starts & KARMA responds to 3 SSIDs
        ev.begin_attack(1_002_000)
        for idx, ssid in enumerate(DEFAULT_PNL_SSIDS):
            t = 1002.1 + idx * 0.2
            ev.ingest(_directed_probe(10 + idx * 2, t, HWSIM_PERM_MAC, ssid))
            ev.ingest(_probe_resp(11 + idx * 2, t + 0.004, KARMA_BSSID, HWSIM_PERM_MAC, ssid))

        # Apply Open auto-join disable defense at t=1004.0s
        ev.set_defense(auto_join_disabled=True, timestamp=1_004_000)
        snap_pending = ev.snapshot()
        self.assertTrue(snap_pending["defense"]["auto_join_disabled"])
        self.assertFalse(snap_pending["defense"]["auto_join_verified"])

        # Post-defense Wildcard Probe Request verifies Open auto-join disable
        ev.ingest(_wildcard_probe(30, 1005.0, HWSIM_PERM_MAC))
        snap_ok = ev.snapshot()
        self.assertTrue(snap_ok["defense"]["auto_join_verified"])
        self.assertEqual(snap_ok["defense"]["auto_join_verified_ref"], "radio:30")
        self.assertEqual(snap_ok["defense"]["post_defense_wildcard_probes"], 1)
        self.assertEqual(snap_ok["defense"]["post_defense_pnl_probes"], 0)
        self.assertEqual(snap_ok["defense"]["post_defense_lured"], 0)
        self.assertTrue(any("방어 검증 · Open 자동 연결 해제 확인" in e["text"] for e in snap_ok["events"]))

        # If a PNL Directed Probe leaks after defense, verification drops honestly
        ev.ingest(_directed_probe(31, 1006.0, HWSIM_PERM_MAC, "Library_Guest"))
        snap_leak = ev.snapshot()
        self.assertFalse(snap_leak["defense"]["auto_join_verified"])
        self.assertEqual(snap_leak["defense"]["post_defense_pnl_probes"], 1)

        # Re-enable cleanly and confirm post-defense Association/DHCP also invalidates verification
        ev.set_defense(auto_join_disabled=False, timestamp=1_007_000)
        ev.set_defense(auto_join_disabled=True, timestamp=1_008_000)
        ev.ingest(_wildcard_probe(40, 1008.5, HWSIM_PERM_MAC))
        self.assertTrue(ev.snapshot()["defense"]["auto_join_verified"])
        ev.ingest(_pkt(
            41, 1009.0,
            **{
                "wlan.fc.type": 0,
                "wlan.fc.subtype": 1,
                "wlan.bssid": KARMA_BSSID,
                "wlan.ta": KARMA_BSSID,
                "wlan.ra": HWSIM_PERM_MAC,
                "wlan.fixed.status_code": 0,
            },
        ))
        snap_lured = ev.snapshot()
        self.assertFalse(snap_lured["defense"]["auto_join_verified"])
        self.assertEqual(snap_lured["defense"]["post_defense_lured"], 1)

    def test_mac_randomization_rejects_permanent_hwsim_laa_and_verifies_fresh_laa(self):
        ev = KarmaEvidence(
            started=1_000_000,
            devices={"victim": {"iface": "wlan2", "mac": HWSIM_PERM_MAC, "permanent_mac": HWSIM_PERM_MAC}},
            require_directed_probe=True,
        )
        ev.ingest(_directed_probe(1, 1001.0, HWSIM_PERM_MAC, "Cafe_Free_WiFi"))
        ev.set_defense(mac_randomization=True, current_victim_mac=RANDOM_LAA_MAC_1, timestamp=1_002_000)

        # Sending from permanent hwsim MAC (even though it has 0x02 LAA bit!) must NOT verify
        ev.ingest(_directed_probe(2, 1002.5, HWSIM_PERM_MAC, "Cafe_Free_WiFi"))
        snap_fail = ev.snapshot()
        self.assertFalse(snap_fail["defense"]["mac_rand_verified"])
        self.assertEqual(snap_fail["defense"]["post_defense_permanent_mac_probes"], 1)

        # Toggle off & back on cleanly, then observe distinct randomized LAA MACs
        ev.set_defense(mac_randomization=False, current_victim_mac=HWSIM_PERM_MAC, timestamp=1_003_000)
        ev.set_defense(mac_randomization=True, current_victim_mac=RANDOM_LAA_MAC_1, timestamp=1_004_000)
        ev.ingest(_wildcard_probe(10, 1004.5, RANDOM_LAA_MAC_1))
        ev.ingest(_directed_probe(11, 1005.0, RANDOM_LAA_MAC_2, "Cafe_Free_WiFi"))

        snap_ok = ev.snapshot()
        self.assertTrue(snap_ok["defense"]["mac_rand_verified"])
        self.assertEqual(snap_ok["defense"]["mac_rand_verified_ref"], "radio:10")
        self.assertEqual(snap_ok["defense"]["post_defense_permanent_mac_probes"], 0)
        self.assertEqual(snap_ok["defense"]["post_defense_laa_macs"], [RANDOM_LAA_MAC_1, RANDOM_LAA_MAC_2])
        self.assertTrue(any("방어 검증 · MAC 랜덤화 확인" in e["text"] for e in snap_ok["events"]))

    def test_baseline_auto_captures_on_wildcard_when_autojoin_disabled_from_start(self):
        ev = KarmaEvidence(started=1_000_000, require_directed_probe=True)
        ev.set_defense(auto_join_disabled=True, timestamp=1_000_500)
        ev.ingest(_wildcard_probe(1, 1001.0, RANDOM_LAA_MAC_1))
        snap = ev.snapshot()
        self.assertIsNotNone(snap["baseline"])
        self.assertTrue(snap["defense"]["auto_join_verified"])


class TestKarmaDefenseRoutingAndProjection(unittest.TestCase):
    def test_bridge_session_defense_command_routing(self):
        for action in ("defend-autojoin", "defend-macrand"):
            with mock.patch.object(bridge, "practice_command", return_value={"ok": True, "queued": action}) as mocked:
                res = bridge.run_command(f"session {action}", scenario="karma")
            self.assertTrue(res["ok"])
            mocked.assert_called_once_with(action, "karma")

    def test_session_rejects_karma_defense_on_other_scenarios(self):
        session = Session("evil-twin", Path("/tmp/wfsat_test_unused"))
        session.pool = mock.MagicMock()
        for action in ("defend-autojoin", "defend-macrand"):
            with self.assertRaises(RuntimeError):
                session.action(action)

    def test_session_karma_defense_toggles_virtual_lab_and_evidence(self):
        session = Session("karma", Path("/tmp/wfsat_test_unused"))
        session.pool = mock.MagicMock()
        fake_lab = mock.MagicMock()
        fake_lab.permanent_victim_mac = HWSIM_PERM_MAC
        fake_lab.victim_mac = HWSIM_PERM_MAC
        fake_lab.reconfigure_victim.return_value = (True, "ok")
        fake_lab.device_info.return_value = {
            "victim": {
                "iface": "wlan2",
                "mac": RANDOM_LAA_MAC_1,
                "permanent_mac": HWSIM_PERM_MAC,
                "auto_join_disabled": True,
                "mac_randomization": True,
            }
        }
        session.karma_lab = fake_lab

        session.action("defend-autojoin")
        fake_lab.reconfigure_victim.assert_called_with(auto_join_disabled=True)
        self.assertTrue(session.evidence.defense["auto_join_disabled"])

        fake_lab.victim_mac = RANDOM_LAA_MAC_1
        session.action("defend-macrand")
        fake_lab.reconfigure_victim.assert_called_with(mac_randomization=True)
        self.assertTrue(session.evidence.defense["mac_randomization"])
        self.assertEqual(session.evidence.defense["current_victim_mac"], RANDOM_LAA_MAC_1)

        # Toggle OFF
        session.action("defend-autojoin")
        fake_lab.reconfigure_victim.assert_called_with(auto_join_disabled=False)
        self.assertFalse(session.evidence.defense["auto_join_disabled"])

    def test_karma_practice_live_data_includes_defense_projection(self):
        ev = KarmaEvidence(
            started=1_000_000,
            devices={"victim": {"iface": "wlan2", "mac": HWSIM_PERM_MAC, "permanent_mac": HWSIM_PERM_MAC}},
        )
        ev.ingest(_directed_probe(1, 1001.0, HWSIM_PERM_MAC, "Cafe_Free_WiFi"))
        ev.begin_attack(1_002_000)
        for idx, ssid in enumerate(DEFAULT_PNL_SSIDS):
            ev.ingest(_directed_probe(10 + idx * 2, 1002.1 + idx * 0.2, HWSIM_PERM_MAC, ssid))
            ev.ingest(_probe_resp(11 + idx * 2, 1002.104 + idx * 0.2, KARMA_BSSID, HWSIM_PERM_MAC, ssid))
        ev.set_defense(auto_join_disabled=True, mac_randomization=True, current_victim_mac=RANDOM_LAA_MAC_1, timestamp=1_004_000)
        ev.ingest(_wildcard_probe(30, 1005.0, RANDOM_LAA_MAC_1))

        session_dict = {
            "id": "session_karma_def",
            "scenario": "karma",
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
        summary, events, detections = bridge.karma_practice_live_data(session_dict)
        self.assertIn("자동연결 해제(검증됨)", summary["dos_method"])
        self.assertIn("MAC 랜덤화(검증됨)", summary["dos_method"])
        self.assertTrue(detections["karma_timeline"]["defense"]["auto_join_verified"])
        self.assertTrue(detections["karma_timeline"]["defense"]["mac_rand_verified"])
        self.assertTrue(detections["karma_timeline"]["metrics"]["auto_join_verified"])
        self.assertTrue(detections["karma_timeline"]["metrics"]["mac_rand_verified"])
        self.assertGreater(len(events), 0)


if __name__ == "__main__":
    unittest.main()
