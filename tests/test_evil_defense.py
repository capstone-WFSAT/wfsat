"""Hardware-free unit tests for Evil Twin defense (PMF 802.11w, WPA3-SAE, Open-roam block)."""
from pathlib import Path
import unittest
from unittest import mock

import bridge
from practice.evil_lab import EvilVirtualLab
from practice.packets import Evidence, FIELDS, decode
from practice.session import Session

REAL = "02:00:00:00:00:01"
VICTIM = "02:00:00:00:00:02"
FAKE = "02:00:00:00:00:03"
SSID_HEX = "746573745f6c6162"  # test_lab


def _pkt(n, source="radio", **values):
    raw = {
        "frame.number": str(n),
        "frame.time_epoch": str(1000 + n / 10),
        "frame.len": "128",
        "wlan.bssid": REAL,
        "wlan.sa": REAL,
        "wlan.da": VICTIM,
        "wlan.ta": REAL,
        "wlan.ra": VICTIM,
        "wlan.fc.type": "0",
        "wlan.fc.subtype": "8",
        "wlan.ssid": SSID_HEX,
        "wlan.seq": str(n),
        "wlan.fc.retry": "0",
        "wlan.rsn.version": "1",
        "wlan.rsn.akms.type": "2",
        "wlan.rsn.pcs.type": "4",
        "wlan.rsn.capabilities.mfpc": "0",
        "wlan.rsn.capabilities.mfpr": "0",
        "wlan.ds.current_channel": "6",
    }
    raw.update(values)
    return decode(FIELDS, "\t".join(raw.get(field, "") for field in FIELDS), source, source + ".pcapng")


def _connected_evidence():
    e = Evidence(REAL, 1_000_000)
    e.ingest(_pkt(1))
    e.ingest(_pkt(2, **{"wlan.fc.subtype": "11", "wlan.sa": VICTIM, "wlan.da": REAL, "wlan.ta": VICTIM, "wlan.ra": REAL}))
    e.ingest(_pkt(3, **{"wlan.fc.subtype": "1", "wlan.fixed.status_code": "0"}))
    for i in range(1, 5):
        e.ingest(_pkt(i + 3, **{"wlan.fc.type": "2", "wlan.fc.subtype": "0", "wlan_rsna_eapol.keydes.msgnr": str(i)}))
    e.ingest(_pkt(8, **{"wlan.fc.type": "2", "wlan.fc.subtype": "0"}))
    return e


class TestEvilDefenseEvidence(unittest.TestCase):
    def test_pmf_upgrade_and_unprotected_deauth_resistance(self):
        e = _connected_evidence()
        snap0 = e.snapshot()
        self.assertIsNotNone(snap0["baseline"])
        self.assertFalse(snap0["defense"]["observed_pmf_required"])
        self.assertFalse(snap0["defense"]["deauth_resisted"])

        # Enable PMF Required + Open roam block -> Beacon updates to MFPC=1, MFPR=1, AKM=6
        e.set_defense(pmf_mode=2, pmf_required=True, allow_open_roam=False, open_roam_blocked=True)
        e.ingest(_pkt(10, **{
            "wlan.rsn.akms.type": "6",
            "wlan.rsn.capabilities.mfpc": "1",
            "wlan.rsn.capabilities.mfpr": "1",
        }))

        # Fake OPEN AP appears + unprotected Deauth hits normal_ap
        e.begin_attack(1_001_100)
        e.ingest(_pkt(11, **{
            "wlan.bssid": FAKE, "wlan.sa": FAKE, "wlan.ta": FAKE,
            "wlan.da": "ff:ff:ff:ff:ff:ff", "wlan.ra": "ff:ff:ff:ff:ff:ff",
            "wlan.rsn.version": "", "wlan.rsn.akms.type": "", "wlan.rsn.pcs.type": "",
            "wlan.rsn.capabilities.mfpc": "", "wlan.rsn.capabilities.mfpr": "",
        }))
        e.ingest(_pkt(12, **{
            "wlan.fc.subtype": "12",
            "wlan.fc.protected": "0",
            "wlan.fixed.reason_code": "7",
            "wlan.da": "ff:ff:ff:ff:ff:ff",
            "wlan.ra": "ff:ff:ff:ff:ff:ff",
        }))
        # Victim ignores unprotected Deauth and keeps sending Data on REAL AP
        e.ingest(_pkt(13, **{
            "wlan.fc.type": "2", "wlan.fc.subtype": "0",
            "wlan.sa": VICTIM, "wlan.ta": VICTIM, "wlan.da": REAL, "wlan.ra": REAL,
        }))

        snap = e.snapshot()
        self.assertTrue(snap["defense"]["observed_pmf_capable"])
        self.assertTrue(snap["defense"]["observed_pmf_required"])
        self.assertFalse(snap["defense"]["observed_wpa3_sae"])
        self.assertEqual(snap["defense"]["observed_akm_label"], "PSK-SHA256")
        self.assertEqual(snap["defense"]["unprotected_deauth_count"], 1)
        self.assertTrue(snap["defense"]["deauth_resisted"])
        self.assertEqual(snap["defense"]["deauth_resisted_ref"], "radio:13")
        self.assertTrue(snap["defense"]["open_roam_resisted"])
        self.assertTrue(any("PMF(802.11w) Required" in ev["text"] for ev in snap["events"]))
        self.assertTrue(any("PMF(802.11w) 방어 효과 관측" in ev["text"] for ev in snap["events"]))

    def test_wpa3_sae_beacon_observation(self):
        e = _connected_evidence()
        e.set_defense(pmf_mode=2, pmf_required=True, wpa3_enabled=True, wpa3_mode="1")
        e.ingest(_pkt(20, **{
            "wlan.rsn.akms.type": "8",
            "wlan.rsn.capabilities.mfpc": "1",
            "wlan.rsn.capabilities.mfpr": "1",
        }))
        snap = e.snapshot()
        self.assertTrue(snap["defense"]["observed_wpa3_sae"])
        self.assertTrue(snap["defense"]["observed_pmf_required"])
        self.assertEqual(snap["defense"]["observed_akm_label"], "WPA3-SAE")
        self.assertTrue(any("WPA3-SAE" in ev["text"] for ev in snap["events"]))

    def test_begin_attack_preserves_initial_attack_timestamp(self):
        e = _connected_evidence()
        e.begin_attack(1_005_000)
        e.begin_attack(1_009_000)
        self.assertEqual(e.attack_at, 1_005_000)

    def test_baseline_recovers_from_eapol_or_data_even_if_assoc_response_dropped(self):
        e = Evidence(REAL, 1_000_000)
        e.ingest(_pkt(1))
        for i in range(1, 5):
            e.ingest(_pkt(i + 1, **{"wlan.fc.type": "2", "wlan.fc.subtype": "0", "wlan_rsna_eapol.keydes.msgnr": str(i)}))
        self.assertEqual(e.victim, VICTIM)
        self.assertIsNotNone(e.baseline)


class TestEvilVirtualLabConfig(unittest.TestCase):
    def test_wpa_supplicant_conf_variants(self):
        lab_default = EvilVirtualLab(allow_open_roam=True, pmf_mode=0, wpa3_mode="0")
        conf_default = lab_default.build_victim_wpa_conf("/tmp/ctrl")
        self.assertIn("key_mgmt=WPA-PSK", conf_default)
        self.assertNotIn("ieee80211w=", conf_default)
        self.assertIn("key_mgmt=NONE", conf_default)

        lab_pmf = EvilVirtualLab(allow_open_roam=False, pmf_mode=2, wpa3_mode="0")
        conf_pmf = lab_pmf.build_victim_wpa_conf("/tmp/ctrl")
        self.assertIn("key_mgmt=WPA-PSK-SHA256", conf_pmf)
        self.assertIn("ieee80211w=2", conf_pmf)
        self.assertNotIn("key_mgmt=NONE", conf_pmf)

        lab_wpa3 = EvilVirtualLab(allow_open_roam=False, pmf_mode=0, wpa3_mode="1")
        conf_wpa3 = lab_wpa3.build_victim_wpa_conf("/tmp/ctrl")
        self.assertIn("key_mgmt=SAE", conf_wpa3)
        self.assertIn("ieee80211w=2", conf_wpa3)
        self.assertNotIn("key_mgmt=NONE", conf_wpa3)
        self.assertTrue(lab_wpa3.defense_state()["pmf_required"])
        self.assertTrue(lab_wpa3.defense_state()["wpa3_enabled"])
        self.assertTrue(lab_wpa3.defense_state()["open_roam_blocked"])


class TestEvilDefenseRouting(unittest.TestCase):
    def test_bridge_session_defense_command_routing(self):
        for action in ("defend-pmf", "defend-wpa3", "block-open"):
            with mock.patch.object(bridge, "practice_command", return_value={"ok": True, "queued": action}) as mocked:
                res = bridge.run_command(f"session {action}", scenario="evil-twin")
            self.assertTrue(res["ok"])
            mocked.assert_called_once_with(action, "evil-twin")

    def test_session_rejects_evil_defense_on_other_scenarios(self):
        session = Session("wps", Path("/tmp/wfsat_test_unused"))
        session.pool = mock.MagicMock()
        for action in ("defend-pmf", "defend-wpa3", "block-open"):
            with self.assertRaises(RuntimeError):
                session.action(action)

    def test_lab_victim_ap_script_supports_pmf_and_wpa3(self):
        script = (Path(__file__).resolve().parents[1] / "evil_twin" / "lab_victim_ap.sh").read_text(encoding="utf-8")
        self.assertIn("LAB_PMF=", script)
        self.assertIn("LAB_WPA3=", script)
        self.assertIn("ieee80211w=2", script)
        self.assertIn("wpa_key_mgmt=WPA-PSK-SHA256", script)
        self.assertIn("wpa_key_mgmt=SAE", script)


if __name__ == "__main__":
    unittest.main()
