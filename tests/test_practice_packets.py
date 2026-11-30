import unittest
from practice.packets import Evidence, FIELDS, decode

REAL = "02:00:00:00:00:01"
PHONE = "02:00:00:00:00:02"
FAKE = "02:00:00:00:00:03"


def packet(n, source="radio", **values):
    raw = {"frame.number": str(n), "frame.time_epoch": str(1000 + n / 100),
           "frame.len": "128", "wlan.bssid": REAL, "wlan.sa": REAL, "wlan.da": PHONE,
           "wlan.ta": REAL, "wlan.ra": PHONE, "wlan.fc.type": "0", "wlan.fc.subtype": "8",
           "wlan.ssid": "746573745f6c6162", "wlan.seq": str(n), "wlan.fc.retry": "0",
           "wlan.rsn.version": "1", "wlan.ds.current_channel": "6"}
    raw.update(values)
    return decode(FIELDS, "\t".join(raw.get(field, "") for field in FIELDS), source, source + ".pcapng")


def connected():
    e = Evidence(REAL, 1000000)
    e.ingest(packet(1))
    e.ingest(packet(2, **{"wlan.fc.subtype": "11", "wlan.sa": PHONE, "wlan.da": REAL, "wlan.ta": PHONE, "wlan.ra": REAL}))
    e.ingest(packet(3, **{"wlan.fc.subtype": "1", "wlan.fixed.status_code": "0"}))
    for n in range(1, 5):
        e.ingest(packet(n + 3, **{"wlan.fc.type": "2", "wlan.fc.subtype": "0", "wlan_rsna_eapol.keydes.msgnr": str(n)}))
    return e


class PacketEvidenceTests(unittest.TestCase):
    def test_deauth_flood_preserves_connection_timeline_and_event_evidence(self):
        e = connected()
        for n in range(10, 510):
            e.ingest(packet(n, **{"wlan.fc.subtype": "12", "wlan.da": "ff:ff:ff:ff:ff:ff"}))
        state = e.snapshot()
        self.assertEqual(state["counts"]["Deauthentication"], 500)
        self.assertEqual(len(state["frames"]), 400)
        self.assertFalse(any(f["id"] == "radio:3" for f in state["frames"]))
        self.assertEqual(state["association_frames"][0]["id"], "radio:3")
        self.assertEqual(sum(ev["disconnect"] for ev in state["events"]), 10)
        self.assertTrue(any("정상 무선 연결 기준" in ev["text"] for ev in state["events"]))
        refs = {f["id"] for f in state["reference_frames"]}
        self.assertTrue(all(ev["ref"] in refs for ev in state["events"]))
        self.assertLessEqual(len(refs), 100)

    def test_connection_timeline_is_bounded_and_reports_omissions(self):
        e = Evidence(REAL)
        for n in range(1, 121):
            e.ingest(packet(n, **{"wlan.fc.subtype": "0"}))
        state = e.snapshot()
        self.assertEqual(len(state["association_frames"]), 100)
        self.assertEqual(state["association_omitted"], 20)

    def test_full_connection_automatically_creates_attributed_baseline(self):
        e = connected()
        state = e.snapshot()
        self.assertEqual(state["baseline"]["victim"], PHONE)
        self.assertEqual(state["client"]["aps"][REAL]["messages"], [1, 2, 3, 4])
        self.assertEqual(state["frames"][0]["file"], "radio.pcapng")
        self.assertEqual(state["frames"][0]["frame"], 1)
        self.assertIn("frames", state["baseline"])
        self.assertFalse(state["client"]["external"])

    def test_first_eapol_message_does_not_count_as_post_handshake_data(self):
        e = Evidence(REAL)
        e.ingest(packet(1))
        e.ingest(packet(2, **{"wlan.fc.subtype": "1", "wlan.fixed.status_code": "0"}))
        e.ingest(packet(3, **{"wlan.fc.type": "2", "wlan.fc.subtype": "0", "wlan_rsna_eapol.keydes.msgnr": "1"}))
        self.assertIsNone(e.baseline)
        self.assertEqual(e.clients[PHONE]["aps"][REAL]["data"], 0)

    def test_association_acceptance_and_null_data_alone_are_not_baseline(self):
        e = Evidence(REAL)
        e.ingest(packet(1))
        e.ingest(packet(2, **{"wlan.fc.subtype": "1", "wlan.fixed.status_code": "0"}))
        e.ingest(packet(3, **{"wlan.fc.type": "2", "wlan.fc.subtype": "4"}))
        self.assertIsNone(e.baseline)
        self.assertEqual(e.clients[PHONE]["aps"][REAL]["null"], 1)

    def test_failed_attempt_does_not_select_victim(self):
        e = Evidence(REAL)
        e.ingest(packet(1, **{"wlan.fc.subtype": "1", "wlan.fixed.status_code": "17"}))
        self.assertIsNone(e.victim)
        self.assertIsNone(e.baseline)

    def test_old_frames_and_replayed_rows_do_not_pollute_session(self):
        e = Evidence(REAL, 1000050)
        e.ingest(packet(1))
        self.assertEqual(e.counts["total"], 0)
        e.ingest(packet(6))
        e.ingest(packet(6))
        self.assertEqual(e.counts["total"], 1)

    def test_retry_is_preserved_and_not_classified_as_attack(self):
        e = Evidence(REAL)
        e.ingest(packet(1, **{"wlan.fc.retry": "1"}))
        e.ingest(packet(2, **{"wlan.seq": "1", "wlan.fc.retry": "1"}))
        self.assertEqual(e.counts["retry"], 2)
        self.assertEqual(e.counts["total"], 2)
        self.assertIsNone(e.attack_at)

    def test_station_is_identified_by_radio_transmitter_not_forwarded_source(self):
        e = connected()
        e.ingest(packet(10, **{"wlan.fc.type": "2", "wlan.fc.subtype": "0", "wlan.sa": "02:aa:aa:aa:aa:aa"}))
        self.assertEqual(e.clients[PHONE]["aps"][REAL]["data_at"], 1000100)
        self.assertNotIn("02:aa:aa:aa:aa:aa", e.clients)

    def test_ssid_raw_bytes_are_retained(self):
        e = Evidence(REAL)
        e.ingest(packet(1, **{"wlan.ssid": "746573745fe2808b6c6162"}))
        self.assertEqual(e.aps[REAL]["ssid_raw"], "746573745fe2808b6c6162")
        self.assertIn("\u200b", e.aps[REAL]["ssid"])

    def test_baseline_freezes_before_attack(self):
        e = connected()
        e.snapshot()
        total = e.baseline["counts"]["total"]
        e.begin_attack(1000080)
        e.ingest(packet(10, **{"wlan.fc.subtype": "12", "wlan.fixed.reason_code": "7"}))
        state = e.snapshot()
        self.assertEqual(state["baseline"]["counts"]["total"], total)
        self.assertEqual(state["post_counts"]["Deauthentication"], 1)
        self.assertEqual(state["client"]["aps"][REAL]["disconnect_at"], 1000100)

    def test_attack_without_packet_baseline_is_rejected(self):
        with self.assertRaises(RuntimeError):
            Evidence(REAL).begin_attack(1000100)

    def test_dhcp_and_external_reply_require_correlated_packets(self):
        e = connected()
        e.ingest(packet(10, "normal", **{"dhcp.option.dhcp": "5", "dhcp.hw.mac_addr": PHONE,
            "dhcp.ip.your": "192.168.50.50", "dhcp.option.router": "192.168.50.1"}))
        self.assertEqual(e.clients[PHONE]["leases"]["normal"]["ip"], "192.168.50.50")
        e.ingest(packet(11, "normal", **{"ip.src": "8.8.8.8", "ip.dst": "192.168.50.50", "dns.id": "0x01", "dns.flags.response": "1"}))
        self.assertFalse(e.clients[PHONE]["external"])
        e.ingest(packet(12, "normal", **{"ip.src": "192.168.50.50", "ip.dst": "8.8.8.8", "dns.id": "0x02", "dns.flags.response": "0"}))
        e.ingest(packet(13, "normal", **{"ip.src": "8.8.8.8", "ip.dst": "192.168.50.50", "dns.id": "0x02", "dns.flags.response": "1"}))
        self.assertEqual(e.clients[PHONE]["external"]["normal"]["ref"], "normal:13")

    def test_same_number_from_different_sources_is_distinct(self):
        e = Evidence(REAL)
        e.ingest(packet(1, "normal"))
        e.ingest(packet(1, "radio"))
        self.assertEqual(e.counts["total"], 2)
        self.assertNotEqual(e.frames[0]["id"], e.frames[1]["id"])

    def test_broadcast_disconnect_is_recorded_without_claiming_client_received_it(self):
        e = connected()
        e.ingest(packet(20, **{"wlan.fc.subtype": "12", "wlan.ra": "ff:ff:ff:ff:ff:ff", "wlan.da": "ff:ff:ff:ff:ff:ff"}))
        self.assertTrue(any("DA=ff:ff" in event["text"] for event in e.events))
        self.assertNotIn("disconnect_at", e.clients[PHONE]["aps"][REAL])

if __name__ == "__main__":
    unittest.main()
