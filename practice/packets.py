"""TShark field decoding and bounded, source-attributed packet evidence.

No process/hostapd status or user-entered values establish a packet baseline.
"""
from collections import Counter, deque
from copy import deepcopy
import hashlib
import ipaddress
import re
import time


FIELDS = (
    "frame.number", "frame.time_epoch", "frame.len", "frame.protocols",
    "wlan.fc.type", "wlan.fc.subtype", "wlan.bssid", "wlan.ta", "wlan.ra",
    "wlan.sa", "wlan.da", "wlan.ssid", "wlan.seq", "wlan.frag", "wlan.fc.retry",
    "wlan.fc.protected", "wlan.fixed.status_code", "wlan.fixed.reason_code",
    "wlan.fixed.auth_seq", "wlan.fixed.beacon", "wlan.fixed.timestamp",
    "wlan.fixed.capabilities", "wlan.rsn.version", "wlan.rsn.akms.type",
    "wlan.rsn.pcs.type", "wlan.rsn.capabilities.mfpc", "wlan.rsn.capabilities.mfpr",
    "wlan.ds.current_channel", "radiotap.channel.freq", "radiotap.dbm_antsignal",
    "wlan_rsna_eapol.keydes.msgnr", "eth.src", "eth.dst", "ip.src", "ip.dst",
    "dhcp.option.dhcp", "dhcp.hw.mac_addr", "dhcp.ip.your", "dhcp.option.router",
    "tcp.srcport", "tcp.dstport", "tcp.flags.syn", "tcp.flags.ack",
    "udp.srcport", "udp.dstport", "dns.id", "dns.flags.response", "dns.flags.rcode",
    "arp.opcode", "arp.src.proto_ipv4", "arp.src.hw_mac", "arp.dst.proto_ipv4",
    "arp.dst.hw_mac", "ip.ttl", "icmp.type", "icmp.seq", "wps.message_type",
    "eap.code", "eap.type", "wps.wifi_protected_setup_state",
    "wps.ap_setup_locked", "wps.configuration_error", "wps.response_type",
)
REQUIRED = {"frame.number", "frame.time_epoch", "wlan.fc.type", "wlan.fc.subtype",
            "wlan.bssid", "wlan.ssid", "wlan.seq", "wlan.fc.retry"}
WPS_MSG_NAMES = {
    0x04: "M1",
    0x05: "M2",
    0x06: "M2D",
    0x07: "M3",
    0x08: "M4",
    0x09: "M5",
    0x0A: "M6",
    0x0B: "M7",
    0x0C: "M8",
    0x0D: "WSC_ACK",
    0x0E: "WSC_NACK",
    0x0F: "WSC_DONE",
}
WPS_STAGE_ORDER = {
    "M1": 1, "M2": 2, "M2D": 2, "M3": 3, "M4": 4,
    "M5": 5, "M6": 6, "M7": 7, "M8": 8, "WSC_DONE": 9,
}
ARP_FIELDS = (
    "frame.number", "frame.time_epoch", "frame.len", "frame.protocols",
    "eth.src", "eth.dst",
    "arp.opcode", "arp.src.proto_ipv4", "arp.src.hw_mac", "arp.dst.proto_ipv4", "arp.dst.hw_mac",
    "ip.src", "ip.dst", "ip.ttl", "icmp.type", "icmp.seq",
)
ARP_REQUIRED = {"frame.number", "frame.time_epoch", "eth.src", "eth.dst",
                "arp.opcode", "arp.src.proto_ipv4", "arp.src.hw_mac", "arp.dst.proto_ipv4",
                "ip.src", "ip.dst", "ip.ttl"}
NAMES = {0: "Association Request", 1: "Association Response", 2: "Reassociation Request",
         3: "Reassociation Response", 4: "Probe Request", 5: "Probe Response",
         8: "Beacon", 10: "Disassociation", 11: "Authentication", 12: "Deauthentication"}


def number(value, default=None):
    try:
        return int(value, 16) if value.lower().startswith("0x") else int(value)
    except (AttributeError, ValueError, TypeError):
        return default


def decode_ssid(ssid_raw):
    """Decode TShark wlan.ssid (hex or plain text) into a clean SSID string."""
    if not ssid_raw:
        return ""
    if ssid_raw == "<MISSING>":
        return ""
    try:
        ssid = bytes.fromhex(ssid_raw.replace(":", "")).decode("utf-8", "replace")
    except ValueError:
        ssid = ssid_raw
    return ssid.rstrip("\x00").strip()


def public_ip(value):
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def _flag_bool(value):
    if value is None or value == "":
        return None
    return str(value).strip().lower() in ("1", "true", "0x01", "yes")


def _akm_codes(akm_raw):
    codes = set()
    if not akm_raw:
        return codes
    for token in str(akm_raw).replace(";", ",").split(","):
        tok = token.strip()
        if not tok:
            continue
        if ":" in tok or "-" in tok:
            tok = tok.replace("-", ":").split(":")[-1]
        val = number(tok)
        if val is not None:
            codes.add(val)
    return codes


def _akm_label(akm_raw):
    codes = _akm_codes(akm_raw)
    if not codes:
        return "—"
    names = {
        1: "802.1X",
        2: "WPA2-PSK",
        5: "802.1X-SHA256",
        6: "PSK-SHA256",
        8: "WPA3-SAE",
        18: "OWE",
    }
    return " / ".join(names.get(c, f"AKM-{c}") for c in sorted(codes))


def decode(fields, line, source, filename):
    parts = line.rstrip("\r\n").split("\t")
    raw = dict(zip(fields, parts))
    try:
        timestamp = float(raw.get("frame.time_epoch", "")) * 1000
    except ValueError:
        return None
    frame = number(raw.get("frame.number"))
    if frame is None or timestamp <= 0:
        return None
    raw = {key: value[:1024] for key, value in raw.items() if value}
    kind, subtype = number(raw.get("wlan.fc.type")), number(raw.get("wlan.fc.subtype"))
    arp_op = number(raw.get("arp.opcode"))
    icmp_type = number(raw.get("icmp.type"))
    if kind is not None:
        label = NAMES.get(subtype, "Management") if kind == 0 else (
            "Null Data" if kind == 2 and subtype in (4, 12) else "Data" if kind == 2 else
            "Control" if kind == 1 else raw.get("frame.protocols", "Packet"))
    elif arp_op == 1:
        label = "ARP Request"
    elif arp_op == 2:
        label = "ARP Reply"
    elif icmp_type == 8:
        label = "ICMP Echo Request"
    elif icmp_type == 0:
        label = "ICMP Echo Reply"
    else:
        label = raw.get("frame.protocols", "Packet")
    eapol = number(raw.get("wlan_rsna_eapol.keydes.msgnr"))
    if eapol:
        label = f"EAPOL {eapol}/4"
    eap_code = number(raw.get("eap.code"))
    eap_type = number(raw.get("eap.type"))
    wps_msg = number(raw.get("wps.message_type"))
    wps_msg_name = WPS_MSG_NAMES.get(wps_msg) if wps_msg is not None else None
    wps_state = number(raw.get("wps.wifi_protected_setup_state"))
    wps_locked_raw = raw.get("wps.ap_setup_locked", "")
    wps_locked = wps_locked_raw.lower() in ("1", "true", "0x01") if wps_locked_raw else None
    wps_config_error = number(raw.get("wps.configuration_error") if raw.get("wps.configuration_error") is not None else raw.get("wps.config_error"))
    if wps_msg_name:
        label = f"WPS {wps_msg_name}"
    elif eap_code is not None and not eapol:
        if eap_code == 4:
            label = "EAP Failure"
        elif eap_code == 3:
            label = "EAP Success"
        elif eap_type == 254:
            label = "EAP-WSC"
        elif eap_type == 1:
            label = "EAP-Identity"
    return {"id": f"{source}:{frame}", "source": source, "file": filename,
            "frame": frame, "time": timestamp, "label": label, "type": kind,
            "subtype": subtype, "bssid": raw.get("wlan.bssid", "").lower(),
            "ssid": decode_ssid(raw.get("wlan.ssid", "")),
            "src": raw.get("wlan.sa", raw.get("eth.src", "")).lower(),
            "dst": raw.get("wlan.da", raw.get("eth.dst", "")).lower(),
            "tx": raw.get("wlan.ta", "").lower(), "rx": raw.get("wlan.ra", "").lower(),
            "seq": number(raw.get("wlan.seq")), "retry": _flag_bool(raw.get("wlan.fc.retry")) is True,
            "protected": _flag_bool(raw.get("wlan.fc.protected")) is True, "eapol": eapol,
            "status": number(raw.get("wlan.fixed.status_code")),
            "reason": number(raw.get("wlan.fixed.reason_code")),
            "arp_op": arp_op,
            "arp_src_ip": raw.get("arp.src.proto_ipv4", ""),
            "arp_src_mac": raw.get("arp.src.hw_mac", "").lower(),
            "arp_dst_ip": raw.get("arp.dst.proto_ipv4", ""),
            "arp_dst_mac": raw.get("arp.dst.hw_mac", "").lower(),
            "ip_src": raw.get("ip.src", ""),
            "ip_dst": raw.get("ip.dst", ""),
            "ttl": number(raw.get("ip.ttl")),
            "icmp_type": icmp_type,
            "icmp_seq": number(raw.get("icmp.seq")),
            "eap_code": eap_code,
            "eap_type": eap_type,
            "wps_msg": wps_msg,
            "wps_msg_name": wps_msg_name,
            "wps_state": wps_state,
            "wps_locked": wps_locked,
            "wps_config_error": wps_config_error,
            "fields": raw}


class Evidence:
    def __init__(self, normal_bssid="", started=0):
        self.normal = normal_bssid.lower()
        self.started = started
        self.attack_at = None
        self.baseline = None
        self.victim = None
        self.first_seen = None
        self.frames = deque(maxlen=400)
        self.association_frames = deque(maxlen=100)
        self.association_count = 0
        self.events = deque(maxlen=100)
        self.event_frames = {}
        self.aps = {}
        self.clients = {}
        self.counts = Counter()
        self.post_counts = Counter()
        self.sources = {}
        self.flows = {}  # bounded short-term flow correlation, never payloads
        self.defense = {
            "pmf_mode": 0,
            "pmf_required": False,
            "wpa3_enabled": False,
            "wpa3_mode": "0",
            "allow_open_roam": True,
            "open_roam_blocked": False,
        }
        self._last_normal_pmf_req = None
        self._last_normal_wpa3 = False
        self.defense_changed_at = 0
        self.unprotected_deauth_count = 0
        self.protected_deauth_count = 0
        self.post_defense_unprotected_deauth_count = 0
        self.post_defense_normal_data_count = 0
        self.last_unprotected_deauth_at = 0
        self.last_unprotected_deauth_ref = None
        self.last_post_defense_deauth_at = 0
        self.last_post_defense_deauth_ref = None
        self.deauth_resisted = False
        self.deauth_resisted_ref = None
        self._announced_deauth_resisted = False
        self._announced_open_roam_resisted = False
        self._seen = deque(maxlen=2000)
        self._seen_set = set()

    def set_defense(self, timestamp=None, **kwargs):
        prev_pmf = bool(self.defense.get("pmf_required"))
        prev_wpa3 = bool(self.defense.get("wpa3_enabled"))
        prev_open = bool(self.defense.get("open_roam_blocked"))
        for key in ("pmf_mode", "pmf_required", "wpa3_enabled", "wpa3_mode", "allow_open_roam", "open_roam_blocked"):
            if key in kwargs:
                self.defense[key] = kwargs[key]
        new_pmf = bool(self.defense.get("pmf_required"))
        new_wpa3 = bool(self.defense.get("wpa3_enabled"))
        new_open = bool(self.defense.get("open_roam_blocked"))
        if (prev_pmf != new_pmf) or (prev_wpa3 != new_wpa3) or (prev_open != new_open):
            self.defense_changed_at = int(timestamp) if timestamp else int(time.time() * 1000)
        if (prev_pmf != new_pmf) or (prev_wpa3 != new_wpa3):
            self.post_defense_unprotected_deauth_count = 0
            self.post_defense_normal_data_count = 0
            self.last_post_defense_deauth_at = 0
            self.last_post_defense_deauth_ref = None
            self.deauth_resisted = False
            self.deauth_resisted_ref = None
            self._announced_deauth_resisted = False
        if prev_open != new_open:
            self._announced_open_roam_resisted = False

    def event(self, frame, text):
        if not any(e["ref"] == frame["id"] and e["text"] == text for e in self.events):
            disconnect = frame["type"] == 0 and frame["subtype"] in (10, 12)
            if disconnect:
                previous = [ev for ev in self.events if ev.get("disconnect")]
                if len(previous) >= 10:
                    self.events.remove(previous[0])
            self.events.append({"time": frame["time"], "text": text, "ref": frame["id"],
                                "source": frame["source"], "file": frame["file"], "frame": frame["frame"],
                                "disconnect": disconnect})
            self.event_frames[frame["id"]] = frame
            refs = {ev["ref"] for ev in self.events}
            self.event_frames = {ref: p for ref, p in self.event_frames.items() if ref in refs}

    def ingest(self, packet):
        if not packet or packet["time"] < self.started or packet["id"] in self._seen_set:
            return
        if len(self._seen) == self._seen.maxlen:
            self._seen_set.discard(self._seen[0])
        self._seen.append(packet["id"])
        self._seen_set.add(packet["id"])
        self.counts[packet["label"]] += 1
        self.counts["total"] += 1
        if packet["retry"]:
            self.counts["retry"] += 1
        if self.attack_at and packet["time"] >= self.attack_at:
            self.post_counts[packet["label"]] += 1
            self.post_counts["total"] += 1
            self.post_counts["retry"] += int(packet["retry"])
        source = self.sources.setdefault(packet["source"], {"count": 0, "last": 0, "file": packet["file"]})
        source["count"] += 1
        source["last"] = max(source["last"], packet["time"])
        self.frames.append(packet)
        raw, bssid = packet["fields"], packet["bssid"]
        if packet["type"] == 0 and packet["subtype"] in (5, 8) and bssid:
            ssid_raw = raw.get("wlan.ssid", "")
            try:
                ssid = bytes.fromhex(ssid_raw.replace(":", "")).decode("utf-8", "replace")
            except ValueError:
                ssid = ssid_raw
            new = bssid not in self.aps
            if new and len(self.aps) >= 512:
                return  # inventory bounded; raw evidence remains in PCAP/JSONL
            old = self.aps.get(bssid, {})
            freq = number(raw.get("radiotap.channel.freq"))
            akm_raw = raw.get("wlan.rsn.akms.type")
            akm_codes = _akm_codes(akm_raw)
            wpa3_sae = 8 in akm_codes
            akm_lbl = _akm_label(akm_raw)
            pmf_c_raw = raw.get("wlan.rsn.capabilities.mfpc")
            pmf_r_raw = raw.get("wlan.rsn.capabilities.mfpr")
            pmf_r_bool = _flag_bool(pmf_r_raw)
            self.aps[bssid] = {"bssid": bssid, "ssid": ssid, "ssid_raw": ssid_raw,
                "channel": number(raw.get("wlan.ds.current_channel")), "frequency": freq,
                "rssi": number(raw.get("radiotap.dbm_antsignal")),
                "security": "RSN" if raw.get("wlan.rsn.version") else "Privacy" if
                    (number(raw.get("wlan.fixed.capabilities"), 0) & 0x10) else "OPEN",
                "akm": akm_raw, "akm_label": akm_lbl, "wpa3_sae": wpa3_sae,
                "cipher": raw.get("wlan.rsn.pcs.type"),
                "pmf_capable": pmf_c_raw,
                "pmf_required": pmf_r_raw,
                "beacon_interval": raw.get("wlan.fixed.beacon"), "tsf": raw.get("wlan.fixed.timestamp"),
                "first": old.get("first", packet["time"]), "last": packet["time"],
                "count": old.get("count", 0) + 1, "ref": packet["id"]}
            if new:
                self.event(packet, f"AP 광고 관측 · {ssid} · {bssid}")
            if bssid == self.normal:
                if pmf_r_bool is True and self._last_normal_pmf_req is not True:
                    if self._last_normal_pmf_req is False or self.defense.get("pmf_required"):
                        self.event(packet, f"정상 AP 방어 관측 · PMF(802.11w) Required (MFPR=1 · {akm_lbl})")
                elif pmf_r_bool is False and self._last_normal_pmf_req is True:
                    self.event(packet, f"정상 AP PMF(802.11w) Required 해제 관측 (MFPR=0 · {akm_lbl})")
                if wpa3_sae and not self._last_normal_wpa3:
                    self.event(packet, "정상 AP WPA3-SAE (AKM=8 · PMF 필수) 광고 관측")
                if pmf_r_bool is not None:
                    self._last_normal_pmf_req = pmf_r_bool
                self._last_normal_wpa3 = wpa3_sae
        if packet["source"] == "radio" and bssid:
            self._wireless(packet)
        elif packet["source"] in ("normal", "fake"):
            self._network(packet)
        self._baseline(packet)

    def _client(self, mac):
        if mac not in self.clients and len(self.clients) >= 256:
            return None
        return self.clients.setdefault(mac, {"mac": mac, "aps": {}, "leases": {}, "external": {}})

    def _wireless(self, p):
        bssid = p["bssid"]
        if p["type"] == 0 and p["subtype"] in (0, 1, 2, 3):
            self.association_frames.append(p)
            self.association_count += 1
        if p["type"] == 0 and p["subtype"] in (10, 12):
            if bssid == self.normal:
                if p["protected"]:
                    self.protected_deauth_count += 1
                else:
                    self.unprotected_deauth_count += 1
                    self.last_unprotected_deauth_at = p["time"]
                    self.last_unprotected_deauth_ref = p["id"]
                    normal_ap = self.aps.get(self.normal) or {}
                    if self.defense.get("pmf_required") or _flag_bool(normal_ap.get("pmf_required")) is True:
                        self.post_defense_unprotected_deauth_count += 1
                        self.last_post_defense_deauth_at = p["time"]
                        self.last_post_defense_deauth_ref = p["id"]
            self.event(p, f"{p['label']} · DA={p['dst']} · reason={p['reason']} · 보호={p['protected']}")
        tx, rx = p.get("tx") or p["src"], p.get("rx") or p["dst"]
        mac = tx if tx != bssid else rx
        try:
            if len(mac) != 17 or int(mac[:2], 16) & 1:
                return
        except ValueError:
            return
        c = self._client(mac)
        if c is None:
            return
        c.setdefault("first", p["time"])
        link = c["aps"].setdefault(bssid, {"messages": [], "data": 0, "null": 0})
        link["last"] = p["time"]
        link["ref"] = p["id"]
        if p["type"] == 0 and p["subtype"] in (0, 2, 11):
            self.event(p, f"{mac} · {p['label']} · {bssid}")
        if p["type"] == 0 and p["subtype"] in (1, 3):
            link["association_status"] = p["status"]
            if p["status"] == 0 and not self.victim and bssid == self.normal and not self.attack_at:
                self.victim, self.first_seen = mac, c["first"]
            self.event(p, f"연결 응답 · {mac} · 상태 {p['status']} · {bssid}")
        if p["eapol"]:
            link["messages"] = sorted(set(link["messages"]) | {p["eapol"]})
            if not self.victim and bssid == self.normal and not self.attack_at and link["messages"] == [1, 2, 3, 4]:
                self.victim, self.first_seen = mac, c["first"]
            self.event(p, f"{mac} · {p['label']} · {bssid}")
        if p["type"] == 2:
            if p["subtype"] in (4, 12):
                link["null"] += 1
            elif not p["eapol"]:
                link["data"] += 1
                link["data_at"] = p["time"]
                link["data_ref"] = p["id"]
                if not self.victim and bssid == self.normal and not self.attack_at and link["data"] >= 2:
                    self.victim, self.first_seen = mac, c["first"]
                if (
                    bssid == self.normal
                    and mac == self.victim
                    and self.last_post_defense_deauth_at > 0
                    and p["time"] > self.last_post_defense_deauth_at
                ):
                    normal_ap = self.aps.get(self.normal) or {}
                    if _flag_bool(normal_ap.get("pmf_required")) is True:
                        moved_elsewhere = any(
                            other_b != self.normal and (other_l.get("data_at") or 0) > self.last_post_defense_deauth_at
                            for other_b, other_l in c["aps"].items()
                        )
                        if not moved_elsewhere:
                            self.post_defense_normal_data_count += 1
                            self.deauth_resisted = True
                            self.deauth_resisted_ref = p["id"]
                            if not self._announced_deauth_resisted:
                                self._announced_deauth_resisted = True
                                self.event(p, "PMF(802.11w) 방어 효과 관측 · 비보호 Deauth 수신 후에도 정상 AP 데이터 통신 유지")
        if p["type"] == 0 and p["subtype"] in (10, 12):
            link["disconnect_at"] = p["time"]
            self.event(p, f"{p['label']} · 대상 {mac} · reason={p['reason']} · 보호={p['protected']}")

    def _network(self, p):
        f = p["fields"]
        dhcp_mac = f.get("dhcp.hw.mac_addr", "").lower()
        if number(f.get("dhcp.option.dhcp")) == 5 and dhcp_mac:
            c = self._client(dhcp_mac)
            if c is not None:
                c["leases"][p["source"]] = {"ip": f.get("dhcp.ip.your"),
                    "gateway": f.get("dhcp.option.router"), "time": p["time"], "ref": p["id"]}
                self.event(p, f"DHCP ACK · {dhcp_mac} → {f.get('dhcp.ip.your')}")
        if not self.victim:
            return
        c = self.clients[self.victim]
        if self.victim in (p["src"], p["dst"]):
            c.setdefault("paths", {})[p["source"]] = {"time": p["time"], "ref": p["id"]}
        lease = c["leases"].get(p["source"], {})
        local = lease.get("ip")
        src, dst = f.get("ip.src", ""), f.get("ip.dst", "")
        if not local or not src or not dst:
            return
        if src == local and public_ip(dst):
            kind = "dns" if f.get("dns.id") and f.get("dns.flags.response") == "0" else "tcp" if f.get("tcp.srcport") else "other"
            key = (p["source"], dst, kind, f.get("tcp.srcport", f.get("dns.id")), f.get("tcp.dstport"))
            self.flows[key] = p["time"]
            if len(self.flows) > 2000:
                self.flows.pop(next(iter(self.flows)))
        elif dst == local and public_ip(src):
            kind = "dns" if f.get("dns.id") and f.get("dns.flags.response") == "1" else "tcp" if f.get("tcp.dstport") else "other"
            key = (p["source"], src, kind, f.get("tcp.dstport", f.get("dns.id")), f.get("tcp.srcport"))
            sent = self.flows.get(key)
            if sent and 0 <= p["time"] - sent <= 30000 and kind in ("tcp", "dns"):
                c["external"][p["source"]] = {"kind": kind, "peer": src, "time": p["time"], "ref": p["id"]}
                if not c.get("external_event"):
                    self.event(p, "실습 기기의 외부 IP 응답 교환 관측 · 인터넷 전체 성공 판정과 별도")
                    c["external_event"] = True

    def _baseline(self, p):
        if self.baseline or self.attack_at or not self.victim or self.normal not in self.aps:
            return
        link = self.clients[self.victim]["aps"].get(self.normal, {})
        has_handshake = link.get("messages") == [1, 2, 3, 4]
        has_data = (link.get("data") or 0) > 0
        has_assoc = link.get("association_status") == 0
        if not ((has_assoc and (has_handshake or has_data)) or has_handshake or (link.get("data") or 0) >= 2):
            return
        self.baseline = {"time": p["time"], "victim": self.victim,
                         "ap": deepcopy(self.aps[self.normal]), "client": deepcopy(self.clients[self.victim]),
                         "open_roam_blocked": bool(self.defense.get("open_roam_blocked")),
                         "counts": dict(self.counts), "ref": p["id"],
                         "frames": [deepcopy(f) for f in self.frames if f["bssid"] == self.normal and
                                    (self.victim in (f["src"], f["dst"]) or f["label"] == "Beacon")][-24:]}
        self.event(p, "정상 무선 연결 기준 자동 확보 · AP 광고 + 연결 수락 + 키 교환/데이터")

    def begin_attack(self, timestamp):
        if not self.baseline:
            raise RuntimeError("정상 AP 광고와 피해자의 연결 수락·키 교환 또는 데이터 패킷을 먼저 확보하세요.")
        if not self.attack_at:
            self.attack_at = timestamp

    def snapshot(self):
        client = self.clients.get(self.victim)
        # Before attack, enrich the baseline only from observed packets (e.g. DHCP).
        if self.baseline and not self.attack_at:
            self.baseline["client"] = deepcopy(client)
            self.baseline["counts"] = dict(self.counts)
        normal_ap = self.aps.get(self.normal) or {}
        obs_pmf_c = _flag_bool(normal_ap.get("pmf_capable"))
        obs_pmf_r = _flag_bool(normal_ap.get("pmf_required"))
        obs_wpa3 = bool(normal_ap.get("wpa3_sae"))
        obs_akm_label = normal_ap.get("akm_label") or "—"
        norm_ssid = (normal_ap.get("ssid") or "").replace("\u200b", "").replace("\u200c", "").replace("\u200d", "").replace("\u2060", "").replace("\ufeff", "")
        has_other_ap = any(
            ap.get("bssid") != self.normal
            and (ap.get("ssid") or "").replace("\u200b", "").replace("\u200c", "").replace("\u200d", "").replace("\u2060", "").replace("\ufeff", "") == norm_ssid
            for ap in self.aps.values()
        ) if normal_ap else False
        moved_to_other_since_defense = bool(
            client and any(
                b != self.normal and (l.get("data_at") or 0) > self.defense_changed_at
                for b, l in (client.get("aps") or {}).items()
            )
        )
        links = sorted(
            (client.get("aps") or {}).items(),
            key=lambda kv: kv[1].get("data_at") or 0,
            reverse=True,
        ) if client else []
        active_data = next(
            ((b, l) for b, l in links if (l.get("data_at") or 0) > (l.get("disconnect_at") or 0)),
            None,
        )
        victim_current_bssid = active_data[0] if active_data else ""
        victim_on_normal_ap = bool(victim_current_bssid and victim_current_bssid == self.normal)
        victim_on_fake_ap = bool(victim_current_bssid and victim_current_bssid != self.normal)
        open_roam_resisted = bool(
            self.defense.get("open_roam_blocked")
            and has_other_ap
            and (self.unprotected_deauth_count > 0 or self.attack_at)
            and not moved_to_other_since_defense
        )
        if open_roam_resisted and not self._announced_open_roam_resisted and self.frames:
            self._announced_open_roam_resisted = True
            self.event(self.frames[-1], "Open 로밍 차단 방어 확인 · 가짜 OPEN AP 존재에도 단말 이동 없음")
        deauth_resisted_active = bool(self.deauth_resisted and (obs_pmf_r is True or self.defense.get("pmf_required")))
        defense_snap = {
            **deepcopy(self.defense),
            "defense_changed_at": self.defense_changed_at,
            "observed_pmf_capable": obs_pmf_c,
            "observed_pmf_required": obs_pmf_r,
            "observed_wpa3_sae": obs_wpa3,
            "observed_akm_label": obs_akm_label,
            "unprotected_deauth_count": self.unprotected_deauth_count,
            "protected_deauth_count": self.protected_deauth_count,
            "post_defense_unprotected_deauth_count": self.post_defense_unprotected_deauth_count,
            "post_defense_normal_data_count": self.post_defense_normal_data_count,
            "last_unprotected_deauth_ref": self.last_unprotected_deauth_ref,
            "last_post_defense_deauth_ref": self.last_post_defense_deauth_ref,
            "deauth_resisted": deauth_resisted_active,
            "deauth_resisted_ref": self.deauth_resisted_ref if deauth_resisted_active else None,
            "open_roam_resisted": open_roam_resisted,
            "victim_current_bssid": victim_current_bssid,
            "victim_on_normal_ap": victim_on_normal_ap,
            "victim_on_fake_ap": victim_on_fake_ap,
        }
        return {"normal_bssid": self.normal, "victim": self.victim, "first_seen": self.first_seen,
                "baseline": deepcopy(self.baseline), "attack_at": self.attack_at,
                "client": deepcopy(client), "aps": list(deepcopy(self.aps).values()),
                "defense": defense_snap,
                "counts": dict(self.counts), "post_counts": dict(self.post_counts),
                "sources": deepcopy(self.sources), "frames": list(self.frames), "events": list(self.events),
                "association_frames": list(self.association_frames),
                "reference_frames": list(self.event_frames.values()),
                "association_omitted": max(0, self.association_count - len(self.association_frames)),
                "visible_frame_limit": self.frames.maxlen,
                "limits": ["패킷 부재는 공격 없음이나 연결 실패의 증거가 아닙니다.",
                           "RSN 광고·연결 수락·실제 데이터·외부 응답 관측을 구분합니다.",
                           "시퀀스/Retry/중복 BSSID 하나만으로 Evil Twin을 확정하지 않습니다."]}


class ArpEvidence:
    """Bounded, packet-and-neighbor attributed evidence for isolated ARP labs and standalone LAN monitors."""

    def __init__(self, started=0, devices=None, *, mode="netns"):
        self.started = started
        self.mode = mode
        self.attack_at = None
        self.baseline = None
        self.devices = deepcopy(devices) if devices else {}
        self.neighbors = {"client": [], "gateway": []}
        self.frames = deque(maxlen=400)
        self.events = deque(maxlen=100)
        self.event_frames = {}
        self.counts = Counter()
        self.sources = {}
        self.ip_macs = {}
        self.spoofed_arp_count = 0
        self.unsolicited_arp_count = 0
        self.mac_mismatch_count = 0
        self.attacker_icmp_count = 0
        self.latest_client_reply_ttl = None
        self.latest_client_reply_ref = None
        self.latest_client_reply_at = 0
        self.latest_gateway_req_ttl = None
        self.latest_gateway_req_ref = None
        self.last_spoofed_ref = None
        self.last_attacker_icmp_ref = None
        self.last_attacker_icmp_at = 0
        self._recent_arp_requests = deque(maxlen=200)
        self._mac_ips = {}
        self._icmp_flow_max_ttl = {}
        self.lan_ttl_dropped = False
        self.defense = {
            "static_arp_enabled": False,
            "static_arp_at": 0,
            "client_static_observed": False,
            "gateway_static_observed": False,
            "static_arp_verified": False,
            "static_arp_verified_ref": None,
            "post_static_spoofed_arp": 0,
            "dai_enabled": False,
            "dai_at": 0,
            "dai_backend": "",
            "dai_dropped_packets": 0,
            "dai_verified": False,
            "dai_verified_ref": None,
            "post_dai_attacker_spoofed_arp": 0,
            "post_dai_client_spoofed_arp": 0,
            "bindings": [],
        }
        self._seen = deque(maxlen=2000)
        self._seen_set = set()
        self._state_flags = {
            "client_poisoned": False,
            "gateway_poisoned": False,
            "ttl_dropped": False,
            "mitm_seen": False,
            "spoof_seen": False,
            "static_verified": False,
            "dai_verified": False,
            "static_was_permanent": False,
            "dai_observed_event": False,
        }

    def _expected_macs(self):
        expected = {}
        for role in ("client", "gateway", "attacker", "target"):
            info = self.devices.get(role) or {}
            ip, mac = info.get("ip"), (info.get("mac") or "").lower()
            if ip and mac:
                expected[ip] = mac
        return expected

    def _neighbor_entry(self, role, target_ip):
        for entry in self.neighbors.get(role, []):
            if entry.get("ip") == target_ip:
                return entry
        return None

    def _neighbor_mac(self, role, target_ip):
        entry = self._neighbor_entry(role, target_ip)
        if entry and entry.get("mac"):
            return entry["mac"].lower()
        return None

    def _neighbor_state(self, role, target_ip):
        entry = self._neighbor_entry(role, target_ip)
        if entry and entry.get("state"):
            return str(entry["state"]).upper()
        return ""

    def _add_event(self, timestamp, text, ref=None, frame=None):
        if ref and any(e.get("ref") == ref and e.get("text") == text for e in self.events):
            return
        self.events.append({
            "time": timestamp,
            "text": text,
            "ref": ref,
            "source": frame["source"] if frame else "netns",
            "file": frame["file"] if frame else "ip neigh",
            "frame": frame["frame"] if frame else None,
        })
        if ref and frame is not None:
            self.event_frames[ref] = frame
            refs = {ev.get("ref") for ev in self.events if ev.get("ref")}
            self.event_frames = {k: v for k, v in self.event_frames.items() if k in refs}

    def _poison_and_ttl_status(self):
        gw_ip = (self.devices.get("gateway") or {}).get("ip", "192.0.2.1")
        gw_mac = ((self.devices.get("gateway") or {}).get("mac") or "").lower()
        cl_ip = (self.devices.get("client") or {}).get("ip", "192.0.2.2")
        cl_mac = ((self.devices.get("client") or {}).get("mac") or "").lower()
        cur_cl_gw = self._neighbor_mac("client", gw_ip)
        cur_gw_cl = self._neighbor_mac("gateway", cl_ip)
        client_poisoned = bool(cur_cl_gw and gw_mac and cur_cl_gw != gw_mac)
        gateway_poisoned = bool(cur_gw_cl and cl_mac and cur_gw_cl != cl_mac)
        ttl_dropped = bool(
            (
                self.baseline
                and self.latest_client_reply_ttl is not None
                and self.baseline.get("client_reply_ttl") is not None
                and self.latest_client_reply_ttl < self.baseline["client_reply_ttl"]
            )
            or self.lan_ttl_dropped
        )
        return client_poisoned, gateway_poisoned, ttl_dropped

    def _check_defense_verification(self, timestamp=0, ref=None, frame=None):
        client_poisoned, gateway_poisoned, ttl_dropped = self._poison_and_ttl_status()
        clean_path = (not client_poisoned) and (not gateway_poisoned) and (not ttl_dropped)
        d = self.defense

        # 1) Static ARP verification: both client & gateway entries are PERMANENT with legitimate MACs,
        #    spoofed ARP replies occurred after defense activation, and tables + TTL remain unpoisoned.
        if (
            d["static_arp_enabled"]
            and d["client_static_observed"]
            and d["gateway_static_observed"]
            and clean_path
            and d["post_static_spoofed_arp"] > 0
        ):
            d["static_arp_verified"] = True
            if not d["static_arp_verified_ref"]:
                d["static_arp_verified_ref"] = ref or self.last_spoofed_ref or self.latest_client_reply_ref
            if not self._state_flags["static_verified"]:
                self._state_flags["static_verified"] = True
                self._add_event(
                    timestamp,
                    f"방어 검증 · 정적 ARP(PERMANENT) 적용으로 위조 ARP {d['post_static_spoofed_arp']}건 무시 및 정상 경로 유지 확인",
                    ref=ref or self.last_spoofed_ref,
                    frame=frame,
                )
        elif not d["static_arp_enabled"] or not clean_path or not (d["client_static_observed"] and d["gateway_static_observed"]):
            d["static_arp_verified"] = False

        # 2) Bridge DAI verification: DAI active, kernel drop counter > 0 (or attacker sent spoofed ARP
        #    while 0 spoofed ARP reached client/gateway), and tables + TTL remain unpoisoned.
        dai_blocked = d["dai_dropped_packets"] > 0 or (
            d["post_dai_attacker_spoofed_arp"] > 0 and d["post_dai_client_spoofed_arp"] == 0
        )
        if d["dai_enabled"] and clean_path and dai_blocked and d["post_dai_client_spoofed_arp"] == 0:
            d["dai_verified"] = True
            if not d["dai_verified_ref"]:
                d["dai_verified_ref"] = ref or self.last_spoofed_ref or self.latest_client_reply_ref
            if not self._state_flags["dai_verified"]:
                self._state_flags["dai_verified"] = True
                drop_cnt = d["dai_dropped_packets"] or d["post_dai_attacker_spoofed_arp"]
                backend_tag = f" ({d['dai_backend']})" if d["dai_backend"] else ""
                self._add_event(
                    timestamp,
                    f"방어 검증 · 브리지 DAI{backend_tag} 필터가 위조 ARP {drop_cnt}건 차단 및 정상 매핑·TTL 유지 확인",
                    ref=ref or self.last_spoofed_ref,
                    frame=frame,
                )
        elif not d["dai_enabled"] or not clean_path or d["post_dai_client_spoofed_arp"] > 0:
            d["dai_verified"] = False

    def set_defense(
        self,
        *,
        static_arp_enabled=None,
        dai_enabled=None,
        dai_backend=None,
        dai_dropped_packets=None,
        bindings=None,
        timestamp=0,
    ):
        d = self.defense
        if static_arp_enabled is not None:
            new_val = bool(static_arp_enabled)
            changed = new_val != d["static_arp_enabled"]
            d["static_arp_enabled"] = new_val
            if changed:
                d["static_arp_at"] = timestamp if new_val else 0
                d["post_static_spoofed_arp"] = 0
                d["static_arp_verified"] = False
                d["static_arp_verified_ref"] = None
                self._state_flags["static_verified"] = False
                self._state_flags["static_was_permanent"] = False
                self._add_event(
                    timestamp,
                    "방어 적용 · 단말·게이트웨이 정적 ARP(PERMANENT) 고정"
                    if new_val
                    else "방어 해제 · 정적 ARP 해제 (동적 ARP 복원)",
                )
        if dai_enabled is not None:
            new_val = bool(dai_enabled)
            changed = new_val != d["dai_enabled"]
            d["dai_enabled"] = new_val
            if changed:
                d["dai_at"] = timestamp if new_val else 0
                d["post_dai_attacker_spoofed_arp"] = 0
                d["post_dai_client_spoofed_arp"] = 0
                d["dai_verified"] = False
                d["dai_verified_ref"] = None
                self._state_flags["dai_verified"] = False
                self._state_flags["dai_observed_event"] = new_val
                if not new_val:
                    d["dai_dropped_packets"] = 0
                backend_note = f" ({dai_backend})" if dai_backend else ""
                self._add_event(
                    timestamp,
                    f"방어 적용 · 브리지 DAI(Dynamic ARP Inspection){backend_note} 필터 활성"
                    if new_val
                    else "방어 해제 · 브리지 DAI 필터 제거",
                )
        if dai_backend is not None:
            d["dai_backend"] = str(dai_backend)
        if dai_dropped_packets is not None:
            d["dai_dropped_packets"] = max(0, int(dai_dropped_packets))
        if bindings is not None:
            d["bindings"] = deepcopy(list(bindings))
        self._check_defense_verification(timestamp=timestamp)

    def update_dai_stats(self, stats, timestamp=0):
        if not isinstance(stats, dict):
            return
        enabled = bool(stats.get("enabled"))
        backend = stats.get("backend") or ""
        dropped = int(stats.get("dropped") or 0)
        bindings = stats.get("bindings")
        if enabled != self.defense["dai_enabled"]:
            self.set_defense(
                dai_enabled=enabled,
                dai_backend=backend,
                dai_dropped_packets=dropped,
                bindings=bindings,
                timestamp=timestamp,
            )
            return
        if backend:
            self.defense["dai_backend"] = backend
        self.defense["dai_dropped_packets"] = max(0, dropped)
        if bindings is not None:
            self.defense["bindings"] = deepcopy(list(bindings))
        self._check_defense_verification(timestamp=timestamp)

    def update_neighbors(self, neighbors, timestamp=0):
        self.neighbors = deepcopy(neighbors or {"client": [], "gateway": []})
        gw_info = self.devices.get("gateway") or {}
        gw_ip = gw_info.get("ip", "192.0.2.1")
        gw_mac = (gw_info.get("mac") or "").lower()
        cl_info = self.devices.get("client") or {}
        cl_ip = cl_info.get("ip", "192.0.2.2")
        cl_mac = (cl_info.get("mac") or "").lower()
        atk_mac = ((self.devices.get("attacker") or {}).get("mac") or "").lower()

        cur_cl_gw = self._neighbor_mac("client", gw_ip)
        cur_cl_gw_state = self._neighbor_state("client", gw_ip)
        cur_gw_cl = self._neighbor_mac("gateway", cl_ip)
        cur_gw_cl_state = self._neighbor_state("gateway", cl_ip)

        # Standalone LAN mode: learn initial gateway MAC from host ARP table if not yet known
        if self.mode == "lan" and cur_cl_gw and not gw_mac and gw_ip:
            gw_info = dict(gw_info)
            gw_info["mac"] = cur_cl_gw
            self.devices["gateway"] = gw_info
            gw_mac = cur_cl_gw

        cl_poisoned = bool(cur_cl_gw and gw_mac and cur_cl_gw != gw_mac)
        gw_poisoned = bool(cur_gw_cl and cl_mac and cur_gw_cl != cl_mac)

        self.defense["client_static_observed"] = bool(
            cur_cl_gw and gw_mac and cur_cl_gw == gw_mac and cur_cl_gw_state == "PERMANENT"
        )
        self.defense["gateway_static_observed"] = bool(
            cur_gw_cl and cl_mac and cur_gw_cl == cl_mac and cur_gw_cl_state == "PERMANENT"
        )
        # Cross-process CLI sync: detect static ARP toggled externally via --defend-static
        both_perm = self.defense["client_static_observed"] and self.defense["gateway_static_observed"]
        if both_perm:
            if not self.defense["static_arp_enabled"]:
                self.set_defense(static_arp_enabled=True, timestamp=timestamp)
            self._state_flags["static_was_permanent"] = True
        elif (
            self.defense["static_arp_enabled"]
            and self._state_flags["static_was_permanent"]
            and cur_cl_gw_state
            and cur_cl_gw_state != "PERMANENT"
            and cur_gw_cl_state
            and cur_gw_cl_state != "PERMANENT"
        ):
            self.set_defense(static_arp_enabled=False, timestamp=timestamp)

        if cl_poisoned and not self._state_flags["client_poisoned"]:
            who = "공격자 MAC" if cur_cl_gw == atk_mac else "다른 MAC"
            self._add_event(timestamp, f"단말 ARP 테이블 오염 · {gw_ip} → {cur_cl_gw} ({who})")
        elif not cl_poisoned and self._state_flags["client_poisoned"] and cur_cl_gw == gw_mac:
            self._add_event(timestamp, f"단말 ARP 테이블 복구 · {gw_ip} → {cur_cl_gw} (원래 게이트웨이 MAC)")

        if gw_poisoned and not self._state_flags["gateway_poisoned"]:
            who = "공격자 MAC" if cur_gw_cl == atk_mac else "다른 MAC"
            self._add_event(timestamp, f"게이트웨이 ARP 테이블 오염 · {cl_ip} → {cur_gw_cl} ({who})")
        elif not gw_poisoned and self._state_flags["gateway_poisoned"] and cur_gw_cl == cl_mac:
            self._add_event(timestamp, f"게이트웨이 ARP 테이블 복구 · {cl_ip} → {cur_gw_cl} (원래 단말 MAC)")

        self._state_flags["client_poisoned"] = cl_poisoned
        self._state_flags["gateway_poisoned"] = gw_poisoned
        self._maybe_baseline(timestamp)
        self._check_defense_verification(timestamp=timestamp)

    def _maybe_baseline(self, timestamp, frame=None):
        if self.baseline or self.attack_at:
            return
        gw_ip = (self.devices.get("gateway") or {}).get("ip", "192.0.2.1")
        gw_mac = ((self.devices.get("gateway") or {}).get("mac") or "").lower()
        cl_ip = (self.devices.get("client") or {}).get("ip", "192.0.2.2")
        cl_mac = ((self.devices.get("client") or {}).get("mac") or "").lower()
        cur_cl_gw = self._neighbor_mac("client", gw_ip)
        cur_gw_cl = self._neighbor_mac("gateway", cl_ip)
        if self.mode == "lan":
            if not (gw_mac and cur_cl_gw == gw_mac):
                return
            self.baseline = {
                "time": timestamp or self.started,
                "ref": self.latest_client_reply_ref,
                "client_gw_mac": cur_cl_gw,
                "gateway_client_mac": cur_gw_cl or cl_mac,
                "client_reply_ttl": self.latest_client_reply_ttl,
                "gateway_req_ttl": self.latest_gateway_req_ttl,
                "attacker_icmp": 0,
                "spoofed_arp": self.spoofed_arp_count,
            }
            self._add_event(
                self.baseline["time"],
                f"일반 LAN 정상 ARP 기준 확보 · 게이트웨이 {gw_ip} → {gw_mac}",
                ref=self.latest_client_reply_ref,
                frame=frame,
            )
            return
        if not (gw_mac and cl_mac and cur_cl_gw == gw_mac and cur_gw_cl == cl_mac):
            return
        if self.latest_client_reply_ttl is None:
            return
        self.baseline = {
            "time": timestamp or self.latest_client_reply_at,
            "ref": self.latest_client_reply_ref,
            "client_gw_mac": cur_cl_gw,
            "gateway_client_mac": cur_gw_cl,
            "client_reply_ttl": self.latest_client_reply_ttl,
            "gateway_req_ttl": self.latest_gateway_req_ttl,
            "attacker_icmp": self.attacker_icmp_count,
            "spoofed_arp": self.spoofed_arp_count,
        }
        self._add_event(
            self.baseline["time"],
            f"정상 ARP·통신 기준 자동 확보 · 게이트웨이 {gw_mac} · ICMP TTL {self.latest_client_reply_ttl}",
            ref=self.latest_client_reply_ref,
            frame=frame,
        )

    def ingest(self, packet):
        if not packet or packet["time"] < self.started or packet["id"] in self._seen_set:
            return
        if len(self._seen) == self._seen.maxlen:
            self._seen_set.discard(self._seen[0])
        self._seen.append(packet["id"])
        self._seen_set.add(packet["id"])
        self.counts[packet["label"]] += 1
        self.counts["total"] += 1
        source = self.sources.setdefault(packet["source"], {"count": 0, "last": 0, "file": packet["file"]})
        source["count"] += 1
        source["last"] = max(source["last"], packet["time"])
        self.frames.append(packet)

        expected = self._expected_macs()
        cl_ip = (self.devices.get("client") or {}).get("ip", "192.0.2.2")
        srv_ip = (self.devices.get("server") or {}).get("ip", "198.51.100.2")

        if packet.get("arp_op") == 1 and packet.get("arp_dst_ip"):
            self._recent_arp_requests.append({
                "time": packet["time"],
                "psrc": packet.get("arp_src_ip", ""),
                "pdst": packet.get("arp_dst_ip", ""),
            })
        elif packet.get("arp_op") == 2 and packet.get("arp_src_ip") and packet.get("arp_src_mac"):
            ip = packet["arp_src_ip"]
            mac = packet["arp_src_mac"]
            dst_ip = packet.get("arp_dst_ip", "")
            matched_req = any(
                0 <= packet["time"] - r["time"] <= 5000
                and r["pdst"] == ip
                and (not r["psrc"] or r["psrc"] == "0.0.0.0" or r["psrc"] == dst_ip)
                for r in reversed(self._recent_arp_requests)
            )
            unsolicited = not matched_req
            if unsolicited:
                self.unsolicited_arp_count += 1
            eth_src = packet.get("src", "")
            if eth_src and mac and eth_src != mac:
                self.mac_mismatch_count += 1

            mapping = self.ip_macs.setdefault(ip, {})
            entry = mapping.get(mac, {"mac": mac, "first": packet["time"], "count": 0, "unsolicited": 0})
            entry["last"] = packet["time"]
            entry["count"] += 1
            if unsolicited:
                entry["unsolicited"] = entry.get("unsolicited", 0) + 1
            entry["ref"] = packet["id"]
            mapping[mac] = entry

            self._mac_ips.setdefault(mac, set()).add(ip)

            is_known_spoof = ip in expected and mac != expected[ip]
            is_conflict_spoof = (not is_known_spoof) and len(mapping) >= 2 and (
                mac != min(mapping.values(), key=lambda item: item["first"])["mac"]
            )
            if is_known_spoof or is_conflict_spoof:
                self.spoofed_arp_count += 1
                self.last_spoofed_ref = packet["id"]
                if self.defense["static_arp_enabled"] and packet["time"] >= self.defense["static_arp_at"]:
                    self.defense["post_static_spoofed_arp"] += 1
                if self.defense["dai_enabled"] and packet["time"] >= self.defense["dai_at"]:
                    if packet["source"] == "attacker":
                        self.defense["post_dai_attacker_spoofed_arp"] += 1
                    elif packet["source"] in ("client", "gateway"):
                        self.defense["post_dai_client_spoofed_arp"] += 1
                if not self._state_flags["spoof_seen"]:
                    self._state_flags["spoof_seen"] = True
                    base_mac = expected.get(ip) or min(mapping.values(), key=lambda item: item["first"])["mac"]
                    self._add_event(
                        packet["time"],
                        f"위조 ARP Reply 관측 · {ip} → {mac} (기준 {base_mac})",
                        ref=packet["id"],
                        frame=packet,
                    )
                self._check_defense_verification(timestamp=packet["time"], ref=packet["id"], frame=packet)

        if packet.get("icmp_type") in (0, 8):
            if packet["source"] == "client" and packet["icmp_type"] == 0 and packet.get("ip_src") == srv_ip and packet.get("ip_dst") == cl_ip:
                ttl = packet.get("ttl")
                if ttl is not None:
                    self.latest_client_reply_ttl = ttl
                    self.latest_client_reply_ref = packet["id"]
                    self.latest_client_reply_at = packet["time"]
                    self._maybe_baseline(packet["time"], frame=packet)
                    if self.baseline and self.baseline.get("client_reply_ttl") is not None:
                        base_ttl = self.baseline["client_reply_ttl"]
                        if ttl < base_ttl and not self._state_flags["ttl_dropped"]:
                            self._state_flags["ttl_dropped"] = True
                            self._add_event(
                                packet["time"],
                                f"MITM 홉 증가 관측 · 단말 수신 ICMP TTL {base_ttl} → {ttl}",
                                ref=packet["id"],
                                frame=packet,
                            )
                        elif ttl == base_ttl and self._state_flags["ttl_dropped"]:
                            self._state_flags["ttl_dropped"] = False
                            self._add_event(
                                packet["time"],
                                f"직접 경로 복귀 관측 · 단말 수신 ICMP TTL {ttl} 복원",
                                ref=packet["id"],
                                frame=packet,
                            )
                    self._check_defense_verification(timestamp=packet["time"], ref=packet["id"], frame=packet)
            elif packet["source"] == "gateway" and packet["icmp_type"] == 8 and packet.get("ip_src") == cl_ip and packet.get("ip_dst") == srv_ip:
                ttl = packet.get("ttl")
                if ttl is not None:
                    self.latest_gateway_req_ttl = ttl
                    self.latest_gateway_req_ref = packet["id"]
            elif packet["source"] == "attacker" and {packet.get("ip_src"), packet.get("ip_dst")} == {cl_ip, srv_ip}:
                self.attacker_icmp_count += 1
                self.last_attacker_icmp_ref = packet["id"]
                self.last_attacker_icmp_at = packet["time"]
                if not self._state_flags["mitm_seen"]:
                    self._state_flags["mitm_seen"] = True
                    self._add_event(
                        packet["time"],
                        f"공격자(atk0)에서 단말↔서버 ICMP 가로채기 최초 관측 · TTL {packet.get('ttl')}",
                        ref=packet["id"],
                        frame=packet,
                    )
            elif self.mode == "lan":
                ttl = packet.get("ttl")
                fkey = (packet.get("ip_src", ""), packet.get("ip_dst", ""), packet["icmp_type"])
                if ttl is not None and fkey[0] and fkey[1]:
                    prev_max = self._icmp_flow_max_ttl.get(fkey)
                    if prev_max is None or ttl > prev_max:
                        self._icmp_flow_max_ttl[fkey] = ttl
                        if packet["icmp_type"] == 0:
                            self.latest_client_reply_ttl = ttl
                            self.latest_client_reply_ref = packet["id"]
                            self.latest_client_reply_at = packet["time"]
                    elif 1 <= (prev_max - ttl) <= 4:
                        self.lan_ttl_dropped = True
                        self.latest_client_reply_ttl = ttl
                        self.latest_client_reply_ref = packet["id"]
                        self.latest_client_reply_at = packet["time"]
                        if not self._state_flags["ttl_dropped"]:
                            self._state_flags["ttl_dropped"] = True
                            self._add_event(
                                packet["time"],
                                f"MITM 홉 증가 관측 · {fkey[0]} → {fkey[1]} ICMP TTL {prev_max} → {ttl}",
                                ref=packet["id"],
                                frame=packet,
                            )

    def begin_attack(self, timestamp):
        if not self.baseline:
            raise RuntimeError("먼저 정상 ARP 테이블과 ICMP 통신 기준(TTL)이 확보되어야 합니다.")
        if not self.attack_at:
            self.attack_at = timestamp

    def snapshot(self):
        gw_ip = (self.devices.get("gateway") or {}).get("ip", "192.0.2.1")
        cl_ip = (self.devices.get("client") or {}).get("ip", "192.0.2.2")
        cur_cl_gw = self._neighbor_mac("client", gw_ip)
        cur_cl_gw_state = self._neighbor_state("client", gw_ip)
        cur_gw_cl = self._neighbor_mac("gateway", cl_ip)
        cur_gw_cl_state = self._neighbor_state("gateway", cl_ip)
        client_poisoned, gateway_poisoned, ttl_dropped = self._poison_and_ttl_status()
        conflict_ips = sorted(ip for ip, entries in self.ip_macs.items() if len(entries) >= 2)
        multi_ip_macs = [
            {"mac": mac, "ips": sorted(ips)}
            for mac, ips in sorted(self._mac_ips.items())
            if len(ips) >= 2
        ]
        return {
            "kind": "arp",
            "mode": self.mode,
            "devices": deepcopy(self.devices),
            "neighbors": deepcopy(self.neighbors),
            "baseline": deepcopy(self.baseline),
            "attack_at": self.attack_at,
            "counts": dict(self.counts),
            "sources": deepcopy(self.sources),
            "frames": list(self.frames),
            "events": list(self.events),
            "reference_frames": list(self.event_frames.values()),
            "ip_macs": {ip: list(entries.values()) for ip, entries in self.ip_macs.items()},
            "conflict_ips": conflict_ips,
            "multi_ip_macs": multi_ip_macs,
            "spoofed_arp_count": self.spoofed_arp_count,
            "unsolicited_arp_count": self.unsolicited_arp_count,
            "mac_mismatch_count": self.mac_mismatch_count,
            "attacker_icmp_count": self.attacker_icmp_count,
            "latest_client_reply_ttl": self.latest_client_reply_ttl,
            "latest_client_reply_ref": self.latest_client_reply_ref,
            "latest_client_reply_at": self.latest_client_reply_at,
            "latest_gateway_req_ttl": self.latest_gateway_req_ttl,
            "latest_gateway_req_ref": self.latest_gateway_req_ref,
            "last_spoofed_ref": self.last_spoofed_ref,
            "last_attacker_icmp_ref": self.last_attacker_icmp_ref,
            "last_attacker_icmp_at": self.last_attacker_icmp_at,
            "client_gw_mac": cur_cl_gw,
            "client_gw_state": cur_cl_gw_state,
            "gateway_client_mac": cur_gw_cl,
            "gateway_client_state": cur_gw_cl_state,
            "client_poisoned": client_poisoned,
            "gateway_poisoned": gateway_poisoned,
            "ttl_dropped": ttl_dropped,
            "defense": deepcopy(self.defense),
            "visible_frame_limit": self.frames.maxlen,
        }


KARMA_PROBE_TEST_PREFIX = "WFSAT_ProbeTest_"
KARMA_SUSPECT_MIN_SSIDS = 2
KARMA_ATTACK_MIN_SSIDS = 3
KARMA_PAIR_WINDOW_MS = 2000


class KarmaEvidence:
    """Bounded, packet-attributed evidence for KARMA (Probe Response spoofing) labs."""

    def __init__(self, started=0, devices=None, *, require_directed_probe=True):
        self.started = started
        self.attack_at = None
        self.baseline = None
        self.devices = deepcopy(devices) if devices else {}
        self.require_directed_probe = require_directed_probe
        self.frames = deque(maxlen=400)
        self.association_frames = deque(maxlen=100)
        self.association_count = 0
        self.events = deque(maxlen=100)
        self.event_frames = {}
        self.counts = Counter()
        self.post_counts = Counter()
        self.sources = {}
        self.aps = {}
        self.beacon_ssids = {}       # bssid -> set[ssid]
        self.beacon_first = {}       # (bssid, ssid) -> timestamp_ms
        self.directed_probes = {}    # client_mac -> {mac, ssids, count, first, last, ref}
        self.responders = {}         # bssid -> responder telemetry dict
        self.probe_pairs = deque(maxlen=120)
        self.controlled_probes = {}  # test_ssid -> {ssid, sent_at, req_ref, responses: [{bssid, time, latency_ms, ref}]}
        self.clients = {}            # client_mac -> assoc/dhcp/data link info
        self._recent_probes = deque(maxlen=200)
        self._seen = deque(maxlen=2000)
        self._seen_set = set()
        self._announced_suspect = set()
        self._announced_karma = set()
        self._announced_controlled = set()
        self._announced_lured = set()
        self._announced_dhcp = set()

        # Client-side KARMA defense policy & packet-verified telemetry
        victim_dev = (self.devices.get("victim") or {}) if isinstance(self.devices, dict) else {}
        perm_mac = (victim_dev.get("permanent_mac") or victim_dev.get("mac") or "").lower()
        curr_mac = (victim_dev.get("mac") or perm_mac or "").lower()
        self.defense = {
            "auto_join_disabled": False,
            "mac_randomization": False,
            "auto_join_enabled_at": None,
            "mac_rand_enabled_at": None,
            "permanent_victim_mac": perm_mac,
            "current_victim_mac": curr_mac,
        }
        self._baseline_client_mac = ""
        self.wildcard_probe_count = 0
        self.post_defense_wildcard_probes = 0
        self.post_defense_pnl_probes = 0
        self.post_defense_lured = 0
        self.auto_join_verified = False
        self.auto_join_verified_ref = None
        self._announced_auto_join_verified = False
        self.post_defense_probe_macs = []
        self.post_defense_laa_macs = []
        self.post_defense_permanent_mac_probes = 0
        self.mac_rand_verified = False
        self.mac_rand_verified_ref = None
        self._announced_mac_rand_verified = False

    @staticmethod
    def _is_unicast(mac):
        try:
            return len(mac) == 17 and not (int(mac[:2], 16) & 1)
        except ValueError:
            return False

    @staticmethod
    def _is_laa_mac(mac):
        try:
            first = int(mac[:2], 16)
            return len(mac) == 17 and bool(first & 0x02) and not bool(first & 0x01)
        except ValueError:
            return False

    def set_defense(self, *, auto_join_disabled=None, mac_randomization=None,
                    permanent_victim_mac=None, current_victim_mac=None, timestamp=None):
        """Update KARMA client defense settings and reset post-defense packet verification windows."""
        prev_auto = bool(self.defense["auto_join_disabled"])
        prev_rand = bool(self.defense["mac_randomization"])

        if permanent_victim_mac:
            self.defense["permanent_victim_mac"] = permanent_victim_mac.lower()
        if current_victim_mac:
            self.defense["current_victim_mac"] = current_victim_mac.lower()
        if auto_join_disabled is not None:
            self.defense["auto_join_disabled"] = bool(auto_join_disabled)
        if mac_randomization is not None:
            self.defense["mac_randomization"] = bool(mac_randomization)

        ts = int(
            timestamp
            if timestamp is not None
            else (max((s.get("last", 0) for s in self.sources.values()), default=0) or self.started)
        )

        if self.defense["auto_join_disabled"] and not prev_auto:
            self.defense["auto_join_enabled_at"] = ts
            self.post_defense_wildcard_probes = 0
            self.post_defense_pnl_probes = 0
            self.post_defense_lured = 0
            self.auto_join_verified = False
            self.auto_join_verified_ref = None
            self._announced_auto_join_verified = False
            self._add_event(
                ts,
                "방어 적용 · Open Wi-Fi 자동 연결 해제 (PNL Directed Probe 중단 · Wildcard 탐색 전환)",
            )
        elif not self.defense["auto_join_disabled"] and prev_auto:
            self.defense["auto_join_enabled_at"] = None
            self.auto_join_verified = False
            self.auto_join_verified_ref = None
            self._announced_auto_join_verified = False
            self._add_event(
                ts,
                "방어 해제 · Open Wi-Fi 자동 연결 허용 (PNL Directed Probe 재개)",
            )

        if self.defense["mac_randomization"] and not prev_rand:
            self.defense["mac_rand_enabled_at"] = ts
            self.post_defense_probe_macs = []
            self.post_defense_laa_macs = []
            self.post_defense_permanent_mac_probes = 0
            self.mac_rand_verified = False
            self.mac_rand_verified_ref = None
            self._announced_mac_rand_verified = False
            self._add_event(
                ts,
                "방어 적용 · 단말 MAC 랜덤화 활성 (preassoc_mac_addr=1 · 임시 LAA MAC 탐색)",
            )
        elif not self.defense["mac_randomization"] and prev_rand:
            self.defense["mac_rand_enabled_at"] = None
            self.mac_rand_verified = False
            self.mac_rand_verified_ref = None
            self._announced_mac_rand_verified = False
            self._add_event(
                ts,
                "방어 해제 · 단말 MAC 랜덤화 해제 (고정 MAC 복원)",
            )

    def _effective_permanent_mac(self):
        dev_mac = ""
        if isinstance(self.devices, dict):
            v = self.devices.get("victim") or {}
            dev_mac = (v.get("permanent_mac") or v.get("mac") or "").lower()
        return (self.defense.get("permanent_victim_mac") or dev_mac or self._baseline_client_mac or "").lower()

    def _check_mac_randomization(self, p, client):
        if not self.defense["mac_randomization"]:
            return
        since = self.defense.get("mac_rand_enabled_at")
        if since is None or p["time"] < since:
            return
        if client not in self.post_defense_probe_macs and len(self.post_defense_probe_macs) < 32:
            self.post_defense_probe_macs.append(client)
        perm = self._effective_permanent_mac()
        if perm and client == perm:
            self.post_defense_permanent_mac_probes += 1
            self.mac_rand_verified = False
            return
        if self._is_laa_mac(client):
            if client not in self.post_defense_laa_macs and len(self.post_defense_laa_macs) < 32:
                self.post_defense_laa_macs.append(client)
            if self.post_defense_permanent_mac_probes == 0:
                self.mac_rand_verified = True
                if self.mac_rand_verified_ref is None:
                    self.mac_rand_verified_ref = p["id"]
                if not self._announced_mac_rand_verified:
                    self._announced_mac_rand_verified = True
                    perm_note = f" · 고정 MAC({perm}) 미노출" if perm else ""
                    self._add_event(
                        p["time"],
                        f"방어 검증 · MAC 랜덤화 확인 (임시 LAA MAC {client} 관측{perm_note})",
                        ref=p["id"],
                        frame=p,
                    )

    def _add_event(self, timestamp, text, ref=None, frame=None):
        if ref and any(e.get("ref") == ref and e.get("text") == text for e in self.events):
            return
        self.events.append({
            "time": timestamp,
            "text": text,
            "ref": ref,
            "source": frame["source"] if frame else "karma",
            "file": frame["file"] if frame else "radio.pcapng",
            "frame": frame["frame"] if frame else None,
        })
        if ref and frame is not None:
            self.event_frames[ref] = frame
            refs = {ev.get("ref") for ev in self.events if ev.get("ref")}
            self.event_frames = {k: v for k, v in self.event_frames.items() if k in refs}

    def _all_exposed_ssids(self):
        seen = []
        for info in self.directed_probes.values():
            for ssid in info["ssids"]:
                if not ssid.startswith(KARMA_PROBE_TEST_PREFIX) and ssid not in seen:
                    seen.append(ssid)
        return seen

    def _max_ssids_per_bssid(self):
        return max((len(r["responded_ssids"]) for r in self.responders.values()), default=0)

    def _suspect_responders(self):
        return [
            r for r in self.responders.values()
            if len(r["responded_ssids"]) >= KARMA_ATTACK_MIN_SSIDS
            or (len(r["responded_ssids"]) >= KARMA_SUSPECT_MIN_SSIDS and len(r["unadvertised_ssids"]) >= 1)
            or len(r["controlled_hits"]) >= 1
        ]

    def _maybe_baseline(self, packet, *, from_directed_probe=False):
        if self.baseline or self.attack_at:
            return
        if self.require_directed_probe and not from_directed_probe:
            return
        if not from_directed_probe:
            radio = self.sources.get("radio", {})
            if radio.get("count", 0) < 3 and (packet["time"] - self.started) < 4000:
                return
        exposed = self._all_exposed_ssids()
        self.baseline = {
            "time": packet["time"],
            "ref": packet["id"],
            "directed_probe_count": self.counts["Probe Request"],
            "probe_response_count": self.counts["Probe Response"],
            "exposed_ssids": list(exposed),
            "max_ssids_per_bssid": self._max_ssids_per_bssid(),
            "suspect_bssid_count": len(self._suspect_responders()),
            "lured_client_count": len(self._lured_clients()),
            "counts": dict(self.counts),
        }
        reason = (
            f"정상 PNL 탐색 기준 자동 확보 · Directed Probe ({', '.join(exposed[:3])}) · 응답 KARMA AP 없음"
            if exposed
            else (
                "정상 수동 탐색 기준 자동 확보 · Open 자동 연결 해제(PNL 미노출) · 응답 KARMA AP 없음"
                if self.defense["auto_join_disabled"]
                else "정상 무선 캡처 기준 자동 확보 · Directed Probe 관측 대기"
            )
        )
        self._add_event(packet["time"], reason, ref=packet["id"], frame=packet)

    def _client(self, mac):
        if mac not in self.clients and len(self.clients) >= 256:
            return None
        return self.clients.setdefault(mac, {
            "mac": mac,
            "associated_bssid": None,
            "associated_ssid": None,
            "assoc_status": None,
            "assoc_ref": None,
            "assoc_at": None,
            "dhcp_ip": None,
            "dhcp_gateway": None,
            "dhcp_ref": None,
            "dhcp_at": None,
            "data_count": 0,
            "data_bssid": None,
            "last": 0,
        })

    def _lured_clients(self):
        suspect_bssids = {r["bssid"] for r in self._suspect_responders()}
        out = []
        for c in self.clients.values():
            bssid = c.get("associated_bssid") or c.get("data_bssid")
            if c.get("dhcp_ip") or (bssid and (bssid in suspect_bssids or (self.attack_at and (c.get("assoc_at") or 0) >= self.attack_at))):
                out.append(c)
        return out

    def _record_beacon(self, p, ssid):
        bssid = p["bssid"]
        if not bssid:
            return
        raw = p["fields"]
        if ssid:
            self.beacon_ssids.setdefault(bssid, set()).add(ssid)
            key = (bssid, ssid)
            if key not in self.beacon_first:
                self.beacon_first[key] = p["time"]
            if bssid in self.responders:
                self.responders[bssid]["beacon_ssids"] = sorted(self.beacon_ssids[bssid])
        if bssid not in self.aps and len(self.aps) >= 256:
            return
        old = self.aps.get(bssid, {})
        self.aps[bssid] = {
            "bssid": bssid,
            "ssid": ssid or old.get("ssid", ""),
            "channel": number(raw.get("wlan.ds.current_channel")) or old.get("channel"),
            "rssi": number(raw.get("radiotap.dbm_antsignal")) or old.get("rssi"),
            "security": "RSN" if raw.get("wlan.rsn.version") else "Privacy" if (number(raw.get("wlan.fixed.capabilities"), 0) & 0x10) else "OPEN",
            "first": old.get("first", p["time"]),
            "last": p["time"],
            "count": old.get("count", 0) + 1,
            "ref": p["id"],
        }

    def _record_probe_req(self, p, ssid):
        client = p.get("tx") or p.get("src") or ""
        if not self._is_unicast(client):
            return
        if not ssid:
            # Wildcard Probe Request (no PNL SSID disclosed)
            self.wildcard_probe_count += 1
            self._check_mac_randomization(p, client)
            if self.defense["auto_join_disabled"]:
                since = self.defense.get("auto_join_enabled_at")
                if since is not None and p["time"] >= since:
                    self.post_defense_wildcard_probes += 1
                    if self.post_defense_pnl_probes == 0 and self.post_defense_lured == 0:
                        self.auto_join_verified = True
                        if self.auto_join_verified_ref is None:
                            self.auto_join_verified_ref = p["id"]
                        if not self._announced_auto_join_verified:
                            self._announced_auto_join_verified = True
                            self._add_event(
                                p["time"],
                                f"방어 검증 · Open 자동 연결 해제 확인 ({client} · Wildcard 탐색 전환 · PNL 미노출)",
                                ref=p["id"],
                                frame=p,
                            )
                self._maybe_baseline(p, from_directed_probe=True)
            return

        is_test = ssid.startswith(KARMA_PROBE_TEST_PREFIX)
        if not is_test:
            if not self._baseline_client_mac and not self.defense["mac_randomization"]:
                self._baseline_client_mac = client
            self._check_mac_randomization(p, client)
            if self.defense["auto_join_disabled"]:
                since = self.defense.get("auto_join_enabled_at")
                if since is not None and p["time"] >= since:
                    self.post_defense_pnl_probes += 1
                    self.auto_join_verified = False
            if client not in self.directed_probes and len(self.directed_probes) < 256:
                self.directed_probes[client] = {
                    "mac": client, "ssids": [], "count": 0,
                    "first": p["time"], "last": p["time"], "ref": p["id"],
                }
            info = self.directed_probes.get(client)
            if info is not None:
                info["count"] += 1
                info["last"] = p["time"]
                info["ref"] = p["id"]
                if ssid not in info["ssids"] and len(info["ssids"]) < 32:
                    info["ssids"].append(ssid)
                    self._add_event(p["time"], f"PNL Directed Probe 관측 · {client} → '{ssid}'", ref=p["id"], frame=p)
        else:
            if ssid not in self.controlled_probes and len(self.controlled_probes) < 32:
                self.controlled_probes[ssid] = {
                    "ssid": ssid, "client": client, "sent_at": p["time"],
                    "req_ref": p["id"], "responses": [],
                }
                self._add_event(p["time"], f"통제 Probe 송출 · 가짜 SSID '{ssid}'", ref=p["id"], frame=p)

        pair = {
            "req_id": p["id"],
            "req_frame": p["frame"],
            "req_time": p["time"],
            "client": client,
            "ssid": ssid,
            "is_controlled": is_test,
            "resp_id": None,
            "resp_frame": None,
            "resp_time": None,
            "bssid": None,
            "latency_ms": None,
            "unadvertised": False,
            "suspect_bssid": False,
        }
        self.probe_pairs.append(pair)
        self._recent_probes.append(pair)
        self._maybe_baseline(p, from_directed_probe=not is_test)

    def _record_probe_resp(self, p, ssid):
        bssid = p["bssid"]
        if not bssid or not ssid:
            return
        raw = p["fields"]
        dst = p.get("rx") or p.get("dst") or ""
        is_test = ssid.startswith(KARMA_PROBE_TEST_PREFIX)

        # Match against the latest Directed Probe Request for this SSID.
        matched = None
        for candidate in reversed(self._recent_probes):
            dt = p["time"] - candidate["req_time"]
            if dt < 0 or dt > KARMA_PAIR_WINDOW_MS:
                continue
            if candidate["ssid"] != ssid:
                continue
            if candidate["client"] == dst or not self._is_unicast(dst):
                matched = candidate
                break
        if matched is None:
            for candidate in reversed(self._recent_probes):
                dt = p["time"] - candidate["req_time"]
                if 0 <= dt <= KARMA_PAIR_WINDOW_MS and candidate["ssid"] == ssid:
                    matched = candidate
                    break

        first_beacon = self.beacon_first.get((bssid, ssid))
        # A KARMA responder often starts beaconing a probed SSID *after* receiving the probe (-C).
        # If no beacon for this SSID existed before the probe (or before this response), mark unadvertised.
        ref_time = matched["req_time"] if matched is not None else p["time"]
        unadvertised = first_beacon is None or first_beacon > ref_time

        if bssid not in self.responders and len(self.responders) >= 256:
            return
        resp = self.responders.get(bssid)
        if resp is None:
            resp = {
                "bssid": bssid,
                "channel": number(raw.get("wlan.ds.current_channel")),
                "rssi": number(raw.get("radiotap.dbm_antsignal")),
                "security": "RSN" if raw.get("wlan.rsn.version") else "Privacy" if (number(raw.get("wlan.fixed.capabilities"), 0) & 0x10) else "OPEN",
                "beacon_ssids": sorted(self.beacon_ssids.get(bssid, set())),
                "responded_ssids": [],
                "unadvertised_ssids": [],
                "controlled_hits": [],
                "probe_resp_count": 0,
                "matched_count": 0,
                "latency_sum_ms": 0.0,
                "avg_latency_ms": None,
                "first": p["time"],
                "last": p["time"],
                "ref": p["id"],
            }
            self.responders[bssid] = resp
        resp["probe_resp_count"] += 1
        resp["last"] = p["time"]
        resp["ref"] = p["id"]
        ch = number(raw.get("wlan.ds.current_channel"))
        if ch is not None:
            resp["channel"] = ch
        rssi = number(raw.get("radiotap.dbm_antsignal"))
        if rssi is not None and (resp["rssi"] is None or rssi > resp["rssi"]):
            resp["rssi"] = rssi
        if ssid not in resp["responded_ssids"] and len(resp["responded_ssids"]) < 64:
            resp["responded_ssids"].append(ssid)
        if unadvertised and ssid not in resp["unadvertised_ssids"] and len(resp["unadvertised_ssids"]) < 64:
            resp["unadvertised_ssids"].append(ssid)
        if is_test and ssid not in resp["controlled_hits"]:
            resp["controlled_hits"].append(ssid)

        latency_ms = None
        if matched is not None:
            latency_ms = round(max(0.0, p["time"] - matched["req_time"]), 1)
            resp["matched_count"] += 1
            resp["latency_sum_ms"] += latency_ms
            resp["avg_latency_ms"] = round(resp["latency_sum_ms"] / resp["matched_count"], 1)

        is_suspect = (
            len(resp["responded_ssids"]) >= KARMA_ATTACK_MIN_SSIDS
            or (len(resp["responded_ssids"]) >= KARMA_SUSPECT_MIN_SSIDS and len(resp["unadvertised_ssids"]) >= 1)
            or len(resp["controlled_hits"]) >= 1
        )
        if matched is not None and matched["resp_id"] is None:
            matched["resp_id"] = p["id"]
            matched["resp_frame"] = p["frame"]
            matched["resp_time"] = p["time"]
            matched["bssid"] = bssid
            matched["latency_ms"] = latency_ms
            matched["unadvertised"] = unadvertised
            matched["suspect_bssid"] = is_suspect
        else:
            self.probe_pairs.append({
                "req_id": matched["req_id"] if matched else None,
                "req_frame": matched["req_frame"] if matched else None,
                "req_time": matched["req_time"] if matched else p["time"],
                "client": dst if self._is_unicast(dst) else (matched["client"] if matched else "—"),
                "ssid": ssid,
                "is_controlled": is_test,
                "resp_id": p["id"],
                "resp_frame": p["frame"],
                "resp_time": p["time"],
                "bssid": bssid,
                "latency_ms": latency_ms,
                "unadvertised": unadvertised,
                "suspect_bssid": is_suspect,
            })

        if is_test:
            entry = self.controlled_probes.setdefault(ssid, {
                "ssid": ssid, "client": dst, "sent_at": matched["req_time"] if matched else p["time"],
                "req_ref": matched["req_id"] if matched else None, "responses": [],
            })
            if not any(r["bssid"] == bssid for r in entry["responses"]):
                entry["responses"].append({"bssid": bssid, "time": p["time"], "latency_ms": latency_ms, "ref": p["id"]})
            ann_key = (bssid, ssid)
            if ann_key not in self._announced_controlled:
                self._announced_controlled.add(ann_key)
                lat_txt = f" ({latency_ms}ms)" if latency_ms is not None else ""
                self._add_event(
                    p["time"],
                    f"통제 Probe 거짓 응답 검증 · '{ssid}' ← {bssid}{lat_txt}",
                    ref=p["id"],
                    frame=p,
                )

        if len(resp["responded_ssids"]) >= KARMA_ATTACK_MIN_SSIDS and bssid not in self._announced_karma:
            self._announced_karma.add(bssid)
            self._add_event(
                p["time"],
                f"KARMA 다중 SSID 응답 탐지(S5) · {bssid} → {len(resp['responded_ssids'])}개 SSID ({', '.join(resp['responded_ssids'][:3])})",
                ref=p["id"],
                frame=p,
            )
        elif len(resp["responded_ssids"]) >= KARMA_SUSPECT_MIN_SSIDS and unadvertised and bssid not in self._announced_suspect:
            self._announced_suspect.add(bssid)
            self._add_event(
                p["time"],
                f"미광고 다중 SSID 응답 의심 · {bssid} → {', '.join(resp['responded_ssids'][:2])}",
                ref=p["id"],
                frame=p,
            )

        # Backfill suspect flag on earlier pairs from the same BSSID.
        if is_suspect:
            for pair in self.probe_pairs:
                if pair["bssid"] == bssid:
                    pair["suspect_bssid"] = True

        # Keep aps inventory updated for detection table parity.
        if bssid not in self.aps and len(self.aps) < 256:
            self.aps[bssid] = {
                "bssid": bssid, "ssid": ssid, "channel": resp["channel"],
                "rssi": resp["rssi"], "security": resp["security"],
                "first": p["time"], "last": p["time"], "count": 1, "ref": p["id"],
            }
        elif bssid in self.aps:
            self.aps[bssid]["last"] = p["time"]
            self.aps[bssid]["count"] += 1

    def _record_assoc_and_data(self, p):
        bssid = p["bssid"]
        if not bssid:
            return
        if p["type"] == 0 and p["subtype"] in (0, 1, 2, 3):
            self.association_frames.append(p)
            self.association_count += 1
        tx, rx = p.get("tx") or p["src"], p.get("rx") or p["dst"]
        mac = tx if tx != bssid else rx
        if not self._is_unicast(mac):
            return
        c = self._client(mac)
        if c is None:
            return
        c["last"] = p["time"]
        if p["type"] == 0 and p["subtype"] in (0, 2):
            if p.get("ssid"):
                c["associated_ssid"] = p["ssid"]
        elif p["type"] == 0 and p["subtype"] in (1, 3):
            c["assoc_status"] = p["status"]
            if p["status"] == 0:
                c["associated_bssid"] = bssid
                c["assoc_ref"] = p["id"]
                c["assoc_at"] = p["time"]
                if self.defense["auto_join_disabled"]:
                    since = self.defense.get("auto_join_enabled_at")
                    if since is not None and p["time"] >= since:
                        self.post_defense_lured += 1
                        self.auto_join_verified = False
                key = (mac, bssid)
                if key not in self._announced_lured:
                    self._announced_lured.add(key)
                    ssid_part = f" ('{c['associated_ssid']}')" if c.get("associated_ssid") else ""
                    self._add_event(
                        p["time"],
                        f"클라이언트 연결 수락 · {mac} → {bssid}{ssid_part}",
                        ref=p["id"],
                        frame=p,
                    )
        elif p["type"] == 2 and p["subtype"] not in (4, 12):
            c["data_count"] += 1
            c["data_bssid"] = bssid

    def _record_dhcp(self, p):
        f = p["fields"]
        dhcp_mac = f.get("dhcp.hw.mac_addr", "").lower()
        if number(f.get("dhcp.option.dhcp")) == 5 and self._is_unicast(dhcp_mac):
            c = self._client(dhcp_mac)
            if c is None:
                return
            ip_addr = f.get("dhcp.ip.your")
            gw = f.get("dhcp.option.router")
            c["dhcp_ip"] = ip_addr
            c["dhcp_gateway"] = gw
            c["dhcp_ref"] = p["id"]
            c["dhcp_at"] = p["time"]
            c["last"] = p["time"]
            if self.defense["auto_join_disabled"]:
                since = self.defense.get("auto_join_enabled_at")
                if since is not None and p["time"] >= since:
                    self.post_defense_lured += 1
                    self.auto_join_verified = False
            key = (dhcp_mac, ip_addr)
            if key not in self._announced_dhcp:
                self._announced_dhcp.add(key)
                self._add_event(
                    p["time"],
                    f"KARMA AP(at0) DHCP ACK 할당 · {dhcp_mac} → {ip_addr} (GW {gw or '—'})",
                    ref=p["id"],
                    frame=p,
                )

    def ingest(self, packet):
        if not packet or packet["time"] < self.started or packet["id"] in self._seen_set:
            return
        if len(self._seen) == self._seen.maxlen:
            self._seen_set.discard(self._seen[0])
        self._seen.append(packet["id"])
        self._seen_set.add(packet["id"])

        self.counts[packet["label"]] += 1
        self.counts["total"] += 1
        if self.attack_at and packet["time"] >= self.attack_at:
            self.post_counts[packet["label"]] += 1
            self.post_counts["total"] += 1

        source = self.sources.setdefault(packet["source"], {"count": 0, "last": 0, "file": packet["file"]})
        source["count"] += 1
        source["last"] = max(source["last"], packet["time"])
        self.frames.append(packet)

        ssid = packet.get("ssid") or decode_ssid(packet.get("fields", {}).get("wlan.ssid", ""))
        if packet["source"] == "radio":
            if packet["type"] == 0 and packet["subtype"] == 8:
                self._record_beacon(packet, ssid)
            elif packet["type"] == 0 and packet["subtype"] == 4:
                self._record_probe_req(packet, ssid)
            elif packet["type"] == 0 and packet["subtype"] == 5:
                self._record_probe_resp(packet, ssid)
            elif packet["type"] in (0, 2):
                self._record_assoc_and_data(packet)
            self._maybe_baseline(packet, from_directed_probe=False)
        elif packet["source"] == "karma_ap":
            self._record_dhcp(packet)

    def begin_attack(self, timestamp):
        if not self.baseline:
            if self.sources.get("radio", {}).get("count", 0) > 0:
                self.baseline = {
                    "time": timestamp,
                    "ref": self.frames[-1]["id"] if self.frames else None,
                    "directed_probe_count": self.counts["Probe Request"],
                    "probe_response_count": self.counts["Probe Response"],
                    "exposed_ssids": self._all_exposed_ssids(),
                    "max_ssids_per_bssid": self._max_ssids_per_bssid(),
                    "suspect_bssid_count": len(self._suspect_responders()),
                    "lured_client_count": len(self._lured_clients()),
                    "counts": dict(self.counts),
                }
            else:
                raise RuntimeError("먼저 무선 캡처와 정상 기준이 확보되어야 합니다.")
        if not self.attack_at:
            self.attack_at = timestamp

    def snapshot(self):
        exposed = self._all_exposed_ssids()
        suspects = self._suspect_responders()
        lured = self._lured_clients()
        if self.baseline and not self.attack_at:
            self.baseline["directed_probe_count"] = self.counts["Probe Request"]
            self.baseline["probe_response_count"] = self.counts["Probe Response"]
            self.baseline["exposed_ssids"] = list(exposed)
            self.baseline["max_ssids_per_bssid"] = self._max_ssids_per_bssid()
            self.baseline["suspect_bssid_count"] = len(suspects)
            self.baseline["counts"] = dict(self.counts)

        responders_out = []
        for r in sorted(self.responders.values(), key=lambda x: (-len(x["responded_ssids"]), -x["probe_resp_count"])):
            is_attack = len(r["responded_ssids"]) >= KARMA_ATTACK_MIN_SSIDS or len(r["controlled_hits"]) >= 1
            is_suspect = is_attack or (len(r["responded_ssids"]) >= KARMA_SUSPECT_MIN_SSIDS and len(r["unadvertised_ssids"]) >= 1)
            responders_out.append({
                "bssid": r["bssid"],
                "channel": r["channel"],
                "rssi": r["rssi"],
                "security": r["security"],
                "beacon_ssids": list(r["beacon_ssids"]),
                "responded_ssids": list(r["responded_ssids"]),
                "unadvertised_ssids": list(r["unadvertised_ssids"]),
                "controlled_hits": list(r["controlled_hits"]),
                "probe_resp_count": r["probe_resp_count"],
                "avg_latency_ms": r["avg_latency_ms"],
                "first": r["first"],
                "last": r["last"],
                "ref": r["ref"],
                "verdict": "attack" if is_attack else ("suspect" if is_suspect else "normal"),
            })

        controlled_list = list(self.controlled_probes.values())
        controlled_responded = sum(1 for item in controlled_list if item["responses"])
        unadvertised_total = sum(len(r["unadvertised_ssids"]) for r in self.responders.values())
        perm_mac = self._effective_permanent_mac()
        defense_snap = {
            "auto_join_disabled": bool(self.defense["auto_join_disabled"]),
            "mac_randomization": bool(self.defense["mac_randomization"]),
            "auto_join_enabled_at": self.defense["auto_join_enabled_at"],
            "mac_rand_enabled_at": self.defense["mac_rand_enabled_at"],
            "permanent_victim_mac": perm_mac,
            "current_victim_mac": (self.defense.get("current_victim_mac") or perm_mac),
            "wildcard_probe_count": self.wildcard_probe_count,
            "post_defense_wildcard_probes": self.post_defense_wildcard_probes,
            "post_defense_pnl_probes": self.post_defense_pnl_probes,
            "post_defense_lured": self.post_defense_lured,
            "auto_join_verified": bool(self.defense["auto_join_disabled"] and self.auto_join_verified),
            "auto_join_verified_ref": self.auto_join_verified_ref if self.defense["auto_join_disabled"] else None,
            "post_defense_probe_macs": list(self.post_defense_probe_macs),
            "post_defense_laa_macs": list(self.post_defense_laa_macs),
            "post_defense_permanent_mac_probes": self.post_defense_permanent_mac_probes,
            "mac_rand_verified": bool(self.defense["mac_randomization"] and self.mac_rand_verified),
            "mac_rand_verified_ref": self.mac_rand_verified_ref if self.defense["mac_randomization"] else None,
        }

        return {
            "kind": "karma",
            "devices": deepcopy(self.devices),
            "baseline": deepcopy(self.baseline),
            "attack_at": self.attack_at,
            "defense": defense_snap,
            "exposed_ssids": exposed,
            "directed_probes": list(deepcopy(self.directed_probes).values()),
            "responders": responders_out,
            "probe_pairs": list(self.probe_pairs),
            "controlled_probes": deepcopy(controlled_list),
            "controlled_sent": len(controlled_list),
            "controlled_responded": controlled_responded,
            "clients": list(deepcopy(self.clients).values()),
            "lured_clients": deepcopy(lured),
            "aps": list(deepcopy(self.aps).values()),
            "counts": dict(self.counts),
            "post_counts": dict(self.post_counts),
            "sources": deepcopy(self.sources),
            "frames": list(self.frames),
            "events": list(self.events),
            "association_frames": list(self.association_frames),
            "association_omitted": max(0, self.association_count - len(self.association_frames)),
            "reference_frames": list(self.event_frames.values()),
            "max_ssids_per_bssid": self._max_ssids_per_bssid(),
            "suspect_bssid_count": len(suspects),
            "unadvertised_resp_count": unadvertised_total,
            "visible_frame_limit": self.frames.maxlen,
            "limits": [
                "단일 BSSID의 다중 SSID 응답은 가상 AP(Multi-SSID)와 구분하기 위해 사전 Beacon 미광고 여부 및 통제 Probe 응답을 함께 확인합니다.",
                "실제 클라이언트 유인 여부는 Probe Response가 아닌 Association 수락 및 at0 DHCP ACK에서 별도로 확인합니다.",
            ],
        }


WPS_SUSPECT_MIN_ATTEMPTS = 2
WPS_ATTACK_MIN_ATTEMPTS = 4
WPS_ATTACK_MIN_NACKS = 3


class WpsEvidence:
    """Bounded, packet-attributed evidence for WPS PIN / Pixie Dust labs."""

    def __init__(self, started=0, devices=None, *, target_bssid="", require_wps_ap=True):
        self.started = started
        self.attack_at = None
        self.baseline = None
        self.target_bssid = (target_bssid or "").lower()
        self.devices = deepcopy(devices) if devices else {}
        self.require_wps_ap = require_wps_ap
        self.frames = deque(maxlen=400)
        self.association_frames = deque(maxlen=100)
        self.association_count = 0
        self.events = deque(maxlen=100)
        self.event_frames = {}
        self.counts = Counter()
        self.post_counts = Counter()
        self.sources = {}
        self.aps = {}           # bssid -> AP + WPS IE telemetry
        self.actors = {}        # (peer_mac, bssid) -> WPS PIN attempt telemetry
        self.exchanges = deque(maxlen=160)
        self.credentials = []   # tool-reported PIN/PSK records (clearly labeled separate from packets)
        self._seen = deque(maxlen=2000)
        self._seen_set = set()
        self._announced_wps_ap = set()
        self._announced_locked = set()
        self._announced_suspect = set()
        self._announced_attack = set()
        self._announced_half = set()
        self._announced_cracked = set()

    @staticmethod
    def _is_unicast(mac):
        try:
            return len(mac) == 17 and not (int(mac[:2], 16) & 1)
        except ValueError:
            return False

    def _add_event(self, timestamp, text, ref=None, frame=None):
        if ref and any(e.get("ref") == ref and e.get("text") == text for e in self.events):
            return
        self.events.append({
            "time": timestamp,
            "text": text,
            "ref": ref,
            "source": frame["source"] if frame else "wps",
            "file": frame["file"] if frame else "radio.pcapng",
            "frame": frame["frame"] if frame else None,
        })
        if ref and frame is not None:
            self.event_frames[ref] = frame
            refs = {ev.get("ref") for ev in self.events if ev.get("ref")}
            self.event_frames = {k: v for k, v in self.event_frames.items() if k in refs}

    def record_credential(self, cred_type, value, bssid="", timestamp=0):
        """Record a PIN or WPA PSK reported by the reaver process (kept distinct from packet evidence)."""
        bssid_norm = (bssid or self.target_bssid or "").lower()
        if any(c["type"] == cred_type and c["value"] == value and c["bssid"] == bssid_norm for c in self.credentials):
            return
        entry = {
            "type": cred_type,
            "value": value,
            "bssid": bssid_norm,
            "time": timestamp or self.started,
            "source": "reaver",
        }
        self.credentials.append(entry)
        self._add_event(entry["time"], f"자격증명 획득 ({cred_type}) · {value} · {bssid_norm or '대상 AP'}")

    def _wps_aps(self):
        return [ap for ap in self.aps.values() if ap.get("wps_enabled")]

    def _target_ap(self):
        if self.target_bssid and self.target_bssid in self.aps:
            return self.aps[self.target_bssid]
        wps_list = self._wps_aps()
        return wps_list[0] if wps_list else None

    @staticmethod
    def _actor_verdict(actor):
        if (
            actor["nack_count"] >= WPS_ATTACK_MIN_NACKS
            or actor["attempts"] >= WPS_ATTACK_MIN_ATTEMPTS
            or actor["first_half_cracked"]
            or actor["pin_cracked"]
            or (actor["lockout_seen"] and actor["attempts"] >= 2)
        ):
            return "attack"
        if (
            actor["attempts"] >= WPS_SUSPECT_MIN_ATTEMPTS
            or actor["nack_count"] >= 2
            or actor["m4_count"] >= 2
            or actor["eap_fail_count"] >= 2
        ):
            return "suspect"
        return "normal"

    def _maybe_baseline(self, packet, *, from_wps_ap=False):
        if self.baseline or self.attack_at:
            return
        target = self._target_ap()
        if self.require_wps_ap:
            if not from_wps_ap or target is None:
                return
            if self.target_bssid and self.target_bssid in self.aps and target["bssid"] != self.target_bssid:
                return
        elif target is None:
            radio = self.sources.get("radio", {})
            if radio.get("count", 0) < 3 and (packet["time"] - self.started) < 4000:
                return
        wps_aps = self._wps_aps()
        self.baseline = {
            "time": packet["time"],
            "ref": packet["id"],
            "wps_ap_count": len(wps_aps),
            "target_bssid": target["bssid"] if target else (self.target_bssid or None),
            "target_ssid": target.get("ssid", "") if target else "",
            "target_locked": bool(target.get("wps_locked")) if target else False,
            "total_attempts": sum(a["attempts"] for a in self.actors.values()),
            "total_nacks": sum(a["nack_count"] for a in self.actors.values()),
            "counts": dict(self.counts),
        }
        if target:
            lock_txt = "잠금(Locked)" if target.get("wps_locked") else "잠금 해제(Unlocked)"
            self._add_event(
                packet["time"],
                f"정상 WPS 기준 자동 확보 · {target.get('ssid') or '<hidden>'} ({target['bssid']}) · {lock_txt} · 시도 0회",
                ref=packet["id"],
                frame=packet,
            )
        else:
            self._add_event(packet["time"], "정상 무선 캡처 기준 자동 확보 · WPS AP 관측 대기", ref=packet["id"], frame=packet)

    def _record_beacon_or_probe(self, p, ssid):
        bssid = p["bssid"]
        if not bssid:
            return
        raw = p["fields"]
        if bssid not in self.aps and len(self.aps) >= 256:
            return
        old = self.aps.get(bssid, {})
        wps_state = p.get("wps_state")
        wps_locked = p.get("wps_locked")
        has_wps = bool(
            old.get("wps_enabled")
            or wps_state is not None
            or wps_locked is not None
            or raw.get("wps.response_type")
            or (self.target_bssid and bssid == self.target_bssid and p["subtype"] == 8 and "wps" in (raw.get("frame.protocols") or "").lower())
        )
        was_locked = bool(old.get("wps_locked"))
        now_locked = bool(wps_locked) if wps_locked is not None else was_locked
        state_label = (
            "Configured" if wps_state == 2 else
            "Not Configured" if wps_state == 1 else
            old.get("wps_state") or ("Enabled" if has_wps else "Off")
        )
        self.aps[bssid] = {
            "bssid": bssid,
            "ssid": ssid or old.get("ssid", ""),
            "channel": number(raw.get("wlan.ds.current_channel")) or old.get("channel"),
            "rssi": number(raw.get("radiotap.dbm_antsignal")) or old.get("rssi"),
            "security": "RSN" if raw.get("wlan.rsn.version") else "Privacy" if (number(raw.get("wlan.fixed.capabilities"), 0) & 0x10) else old.get("security", "OPEN"),
            "wps_enabled": has_wps,
            "wps_state": state_label,
            "wps_locked": now_locked,
            "first": old.get("first", p["time"]),
            "last": p["time"],
            "count": old.get("count", 0) + 1,
            "ref": p["id"],
        }
        if has_wps and bssid not in self._announced_wps_ap:
            self._announced_wps_ap.add(bssid)
            if not self.target_bssid:
                self.target_bssid = bssid
            self._add_event(
                p["time"],
                f"WPS 활성 AP 관측 · {self.aps[bssid]['ssid'] or '<hidden>'} ({bssid}) · {state_label} · {'잠금' if now_locked else '미잠금'}",
                ref=p["id"],
                frame=p,
            )
        if has_wps and now_locked and not was_locked and bssid not in self._announced_locked:
            self._announced_locked.add(bssid)
            for actor in self.actors.values():
                if actor["bssid"] == bssid:
                    actor["lockout_seen"] = True
            self._add_event(
                p["time"],
                f"AP WPS 잠금(Lockout) 전환 관측 · {self.aps[bssid]['ssid'] or bssid} (AP Setup Locked = 1)",
                ref=p["id"],
                frame=p,
            )
            self.exchanges.append({
                "id": p["id"],
                "frame": p["frame"],
                "time": p["time"],
                "bssid": bssid,
                "ssid": self.aps[bssid].get("ssid", ""),
                "peer": "AP Beacon",
                "direction": "AP → Broadcast",
                "msg_name": "WPS_LOCKED",
                "stage": 0,
                "is_nack": False,
                "is_success": False,
                "locked": True,
                "config_error": None,
            })
        elif has_wps and not now_locked and was_locked:
            self._announced_locked.discard(bssid)
        self._maybe_baseline(p, from_wps_ap=has_wps)

    def _record_wps_eap(self, p):
        bssid = p["bssid"]
        if not bssid:
            return
        tx = p.get("tx") or p.get("src") or ""
        rx = p.get("rx") or p.get("dst") or ""
        peer = tx if tx and tx != bssid else rx
        if not self._is_unicast(peer):
            return
        msg_name = p.get("wps_msg_name")
        eap_code = p.get("eap_code")
        eap_type = p.get("eap_type")
        cfg_err = p.get("wps_config_error")
        is_wps_frame = bool(msg_name or eap_type == 254 or eap_code == 4)
        if not is_wps_frame:
            return

        # Ensure AP is recorded as WPS-active if EAP-WSC is observed directly.
        if bssid not in self.aps and len(self.aps) < 256:
            self.aps[bssid] = {
                "bssid": bssid, "ssid": p.get("ssid", ""), "channel": None, "rssi": None,
                "security": "RSN", "wps_enabled": True, "wps_state": "Configured",
                "wps_locked": False, "first": p["time"], "last": p["time"], "count": 1, "ref": p["id"],
            }
        elif bssid in self.aps:
            self.aps[bssid]["wps_enabled"] = True
            self.aps[bssid]["last"] = p["time"]

        key = (peer, bssid)
        if key not in self.actors and len(self.actors) >= 128:
            return
        actor = self.actors.get(key)
        if actor is None:
            actor = {
                "peer": peer,
                "bssid": bssid,
                "ssid": self.aps.get(bssid, {}).get("ssid", ""),
                "m1_count": 0, "m2_count": 0, "m3_count": 0, "m4_count": 0,
                "m5_count": 0, "m6_count": 0, "m7_count": 0, "m8_count": 0,
                "nack_count": 0, "done_count": 0, "eap_fail_count": 0, "eap_wsc_count": 0,
                "attempts": 0,
                "max_stage": "",
                "max_stage_num": 0,
                "stages_seen": [],
                "first_half_cracked": False,
                "pin_cracked": False,
                "lockout_seen": bool(self.aps.get(bssid, {}).get("wps_locked")),
                "first": p["time"],
                "last": p["time"],
                "ref": p["id"],
            }
            self.actors[key] = actor

        actor["last"] = p["time"]
        actor["ref"] = p["id"]
        if not actor["ssid"] and bssid in self.aps:
            actor["ssid"] = self.aps[bssid].get("ssid", "")
        actor["eap_wsc_count"] += 1

        display_msg = msg_name or ("EAP Failure" if eap_code == 4 else "WSC_Start" if eap_type == 254 else p["label"])
        stage_num = WPS_STAGE_ORDER.get(msg_name, 0)
        if stage_num > actor["max_stage_num"]:
            actor["max_stage_num"] = stage_num
            actor["max_stage"] = msg_name
        if msg_name and msg_name not in actor["stages_seen"]:
            actor["stages_seen"].append(msg_name)

        counter_map = {
            "M1": "m1_count", "M2": "m2_count", "M2D": "m2_count",
            "M3": "m3_count", "M4": "m4_count", "M5": "m5_count",
            "M6": "m6_count", "M7": "m7_count", "M8": "m8_count",
            "WSC_NACK": "nack_count", "WSC_DONE": "done_count",
        }
        if msg_name in counter_map:
            actor[counter_map[msg_name]] += 1
        elif eap_code == 4:
            actor["eap_fail_count"] += 1

        actor["attempts"] = max(
            actor["m1_count"],
            actor["m4_count"],
            actor["nack_count"],
            actor["eap_fail_count"],
            actor["attempts"],
        )

        locked_hit = bool(cfg_err == 15 or p.get("wps_locked"))
        if locked_hit:
            actor["lockout_seen"] = True
            if bssid in self.aps:
                self.aps[bssid]["wps_locked"] = True

        if msg_name in ("M5", "M6"):
            actor["first_half_cracked"] = True
            if key not in self._announced_half:
                self._announced_half.add(key)
                self._add_event(
                    p["time"],
                    f"WPS 앞 4자리 PIN 통과({msg_name}) · {peer} ↔ {bssid} — 뒤 3자리 탐색 구간 진입",
                    ref=p["id"],
                    frame=p,
                )

        if msg_name in ("M7", "M8", "WSC_DONE"):
            actor["first_half_cracked"] = True
            actor["pin_cracked"] = True
            if key not in self._announced_cracked:
                self._announced_cracked.add(key)
                self._add_event(
                    p["time"],
                    f"WPS 유효 PIN 확인 및 자격증명 전달({msg_name}) · {peer} ↔ {bssid}",
                    ref=p["id"],
                    frame=p,
                )

        verdict = self._actor_verdict(actor)
        if verdict == "attack" and key not in self._announced_attack:
            self._announced_attack.add(key)
            self._add_event(
                p["time"],
                f"WPS PIN 무차별 대입 탐지(S6) · {peer} → {bssid} (시도 {actor['attempts']}회 · WSC_NACK {actor['nack_count']}회)",
                ref=p["id"],
                frame=p,
            )
        elif verdict == "suspect" and key not in self._announced_suspect:
            self._announced_suspect.add(key)
            self._add_event(
                p["time"],
                f"WPS 반복 인증 시도 의심 · {peer} → {bssid} (시도 {actor['attempts']}회 · NACK {actor['nack_count']}회)",
                ref=p["id"],
                frame=p,
            )

        from_ap = (tx == bssid)
        self.exchanges.append({
            "id": p["id"],
            "frame": p["frame"],
            "time": p["time"],
            "bssid": bssid,
            "ssid": actor["ssid"],
            "peer": peer,
            "direction": "AP → 공격자" if from_ap else "공격자 → AP",
            "msg_name": display_msg,
            "stage": stage_num,
            "is_nack": bool(msg_name == "WSC_NACK" or eap_code == 4),
            "is_success": bool(msg_name in ("M5", "M6", "M7", "M8", "WSC_DONE")),
            "locked": locked_hit,
            "config_error": cfg_err,
        })

    def ingest(self, packet):
        if not packet or packet["time"] < self.started or packet["id"] in self._seen_set:
            return
        if len(self._seen) == self._seen.maxlen:
            self._seen_set.discard(self._seen[0])
        self._seen.append(packet["id"])
        self._seen_set.add(packet["id"])

        self.counts[packet["label"]] += 1
        self.counts["total"] += 1
        if self.attack_at and packet["time"] >= self.attack_at:
            self.post_counts[packet["label"]] += 1
            self.post_counts["total"] += 1

        source = self.sources.setdefault(packet["source"], {"count": 0, "last": 0, "file": packet["file"]})
        source["count"] += 1
        source["last"] = max(source["last"], packet["time"])
        self.frames.append(packet)

        ssid = packet.get("ssid") or decode_ssid(packet.get("fields", {}).get("wlan.ssid", ""))
        if packet["source"] == "radio":
            if packet["type"] == 0 and packet["subtype"] in (5, 8):
                self._record_beacon_or_probe(packet, ssid)
            elif packet["type"] == 0 and packet["subtype"] in (0, 1, 2, 3):
                self.association_frames.append(packet)
                self.association_count += 1
            elif packet["type"] == 2 or packet.get("wps_msg_name") or packet.get("eap_code") is not None:
                self._record_wps_eap(packet)
            self._maybe_baseline(packet, from_wps_ap=False)

    def begin_attack(self, timestamp):
        if not self.baseline:
            if self.sources.get("radio", {}).get("count", 0) > 0:
                target = self._target_ap()
                self.baseline = {
                    "time": timestamp,
                    "ref": self.frames[-1]["id"] if self.frames else None,
                    "wps_ap_count": len(self._wps_aps()),
                    "target_bssid": target["bssid"] if target else (self.target_bssid or None),
                    "target_ssid": target.get("ssid", "") if target else "",
                    "target_locked": bool(target.get("wps_locked")) if target else False,
                    "total_attempts": sum(a["attempts"] for a in self.actors.values()),
                    "total_nacks": sum(a["nack_count"] for a in self.actors.values()),
                    "counts": dict(self.counts),
                }
            else:
                raise RuntimeError("먼저 무선 캡처와 WPS AP 정상 기준이 확보되어야 합니다.")
        if not self.attack_at:
            self.attack_at = timestamp

    def snapshot(self):
        wps_aps = sorted(self._wps_aps(), key=lambda ap: (ap["bssid"] != self.target_bssid, -ap["count"]))
        target = self._target_ap()
        if self.baseline and not self.attack_at:
            self.baseline["wps_ap_count"] = len(wps_aps)
            if target:
                self.baseline["target_bssid"] = target["bssid"]
                self.baseline["target_ssid"] = target.get("ssid", "")
                self.baseline["target_locked"] = bool(target.get("wps_locked"))
            self.baseline["counts"] = dict(self.counts)

        actors_out = []
        for a in sorted(self.actors.values(), key=lambda x: (-x["attempts"], -x["nack_count"], -x["max_stage_num"])):
            dur_s = max(1.0, (a["last"] - a["first"]) / 1000.0)
            rate_min = round((a["attempts"] / dur_s) * 60.0, 1) if a["attempts"] else 0.0
            actors_out.append({
                "peer": a["peer"],
                "bssid": a["bssid"],
                "ssid": a["ssid"],
                "m1_count": a["m1_count"],
                "m2_count": a["m2_count"],
                "m3_count": a["m3_count"],
                "m4_count": a["m4_count"],
                "m5_count": a["m5_count"],
                "m6_count": a["m6_count"],
                "m7_count": a["m7_count"],
                "m8_count": a["m8_count"],
                "nack_count": a["nack_count"],
                "done_count": a["done_count"],
                "eap_fail_count": a["eap_fail_count"],
                "eap_wsc_count": a["eap_wsc_count"],
                "attempts": a["attempts"],
                "rate_per_min": rate_min,
                "max_stage": a["max_stage"] or "—",
                "max_stage_num": a["max_stage_num"],
                "stages_seen": list(a["stages_seen"]),
                "first_half_cracked": a["first_half_cracked"],
                "pin_cracked": a["pin_cracked"],
                "lockout_seen": a["lockout_seen"],
                "first": a["first"],
                "last": a["last"],
                "ref": a["ref"],
                "verdict": self._actor_verdict(a),
            })

        total_attempts = sum(a["attempts"] for a in actors_out)
        total_nacks = sum(a["nack_count"] + a["eap_fail_count"] for a in actors_out)
        suspect_count = sum(1 for a in actors_out if a["verdict"] != "normal")
        max_stage_actor = max(actors_out, key=lambda a: a["max_stage_num"], default=None)
        lockout_detected = any(ap.get("wps_locked") for ap in wps_aps) or any(a["lockout_seen"] for a in actors_out)
        first_half_cracked = any(a["first_half_cracked"] for a in actors_out)
        pin_cracked = any(a["pin_cracked"] for a in actors_out) or bool(self.credentials)

        return {
            "kind": "wps",
            "devices": deepcopy(self.devices),
            "target_bssid": target["bssid"] if target else (self.target_bssid or None),
            "target_ssid": target.get("ssid", "") if target else "",
            "target_locked": bool(target.get("wps_locked")) if target else lockout_detected,
            "baseline": deepcopy(self.baseline),
            "attack_at": self.attack_at,
            "wps_aps": deepcopy(wps_aps),
            "aps": list(deepcopy(self.aps).values()),
            "actors": actors_out,
            "exchanges": list(self.exchanges),
            "credentials": deepcopy(self.credentials),
            "counts": dict(self.counts),
            "post_counts": dict(self.post_counts),
            "sources": deepcopy(self.sources),
            "frames": list(self.frames),
            "events": list(self.events),
            "association_frames": list(self.association_frames),
            "association_omitted": max(0, self.association_count - len(self.association_frames)),
            "reference_frames": list(self.event_frames.values()),
            "total_attempts": total_attempts,
            "total_nacks": total_nacks,
            "max_stage": max_stage_actor["max_stage"] if max_stage_actor and max_stage_actor["max_stage_num"] > 0 else "미관측",
            "lockout_detected": lockout_detected,
            "first_half_cracked": first_half_cracked,
            "pin_cracked": pin_cracked,
            "suspect_count": suspect_count,
            "visible_frame_limit": self.frames.maxlen,
            "limits": [
                "EAP-WSC M1~M4 및 WSC_NACK 반복은 PIN 무차별 대입의 강한 근거이며, 단일 실패는 정상 사용자의 PIN 오입력일 수 있습니다.",
                "Pixie Dust 오프라인 계산 자체는 로컬 연산이므로 패킷에서는 M1~M3(E-S1/E-S2 수집) 교환과 이어지는 유효 PIN 등록(M5~M8)으로 관측됩니다.",
            ],
        }


BEACON_FLOOD_MIN = 8
BEACON_NEW_BSSID_PER_SEC_MIN = 10
BEACON_BURST_PPS_MIN = 30
BEACON_IE_SIMILARITY_MIN = 0.70
BEACON_WINDOW_SECONDS = 120
BEACON_FRAMES_PER_SECOND = 24
BEACON_DEFAULT_RATELIMIT_PPS = 30
_SSID_TRAILING_NUM = re.compile(r"^(.*?)[\s_\-]*\d+$")


def _beacon_ssid_base(name):
    if not name:
        return None
    match = _SSID_TRAILING_NUM.match(name)
    if not match:
        return None
    base = match.group(1).strip()
    return base or None


def _mac_oui(mac):
    parts = (mac or "").lower().split(":")
    return ":".join(parts[:3]) if len(parts) >= 3 else ""


def _mac_is_laa(mac):
    parts = (mac or "").lower().split(":")
    if not parts or not parts[0]:
        return False
    try:
        return bool(int(parts[0], 16) & 0x02)
    except ValueError:
        return False


def _beacon_ie_fingerprint(raw):
    """Compute a stable Beacon IE fingerprint from TShark management fields."""
    parts = (
        raw.get("wlan.fixed.capabilities", ""),
        raw.get("wlan.rsn.version", ""),
        raw.get("wlan.rsn.akms.type", ""),
        raw.get("wlan.rsn.pcs.type", ""),
        raw.get("wlan.rsn.capabilities.mfpc", ""),
        raw.get("wlan.rsn.capabilities.mfpr", ""),
        raw.get("wlan.fixed.beacon", ""),
    )
    digest = hashlib.sha1("|".join(parts).encode("utf-8", "replace")).hexdigest()
    return digest[:12]


class BeaconEvidence:
    """Real-time streaming Beacon Flood detection (S4/S4-burst), OUI/allowlist monitoring,
    WIDS/WIPS rate-limit defense, RRM clean-channel verification, and normal usage impact."""

    def __init__(self, started=0, devices=None, normal_bssid="", attack_channel=6,
                 clean_channel=11, require_normal_ap=False):
        self.started = started
        self.devices = deepcopy(devices) if devices else {}
        self.normal_bssid = (normal_bssid or "").lower()
        self.require_normal_ap = bool(require_normal_ap)
        self.attack_channel = int(attack_channel)
        self.clean_channel = int(clean_channel)
        self.attack_at = None
        self.baseline = None
        self.frames = deque(maxlen=400)
        self.events = deque(maxlen=100)
        self.event_frames = {}
        self.counts = Counter()
        self.post_counts = Counter()
        self.sources = {}
        self.aps = {}
        self._seen = deque(maxlen=2000)
        self._seen_set = set()

        # Real-time 1-second streaming Beacon timeline & S4 detectors
        self.timeline_start_ms = None
        self.outside_window = 0
        self.bins = []
        self._bin_new_bssids = {}
        self._seen_beacon_bssids = set()
        self._numeric_groups = {}
        self._announced_numeric = set()
        self._announced_burst = False
        self._burst_seconds = set()
        self._burst_bssids = set()
        self._announced_oui_alert = False
        self._announced_clean_channel = False

        # Authorized AP allowlist & unauthorized OUI/LAA tracking
        self.authorized_bssids = set()
        self.authorized_ouis = set()
        if self.normal_bssid:
            self.authorized_bssids.add(self.normal_bssid)
            oui = _mac_oui(self.normal_bssid)
            if oui:
                self.authorized_ouis.add(oui)
        self.unauthorized_bssids = set()
        self._oui_bssids = {}
        self.laa_bssids = set()

        # Active defense policies & packet-verified enforcement metrics
        self.defense = {
            "allowlist_enabled": False,
            "client_bssid_pinned": False,
            "ratelimit_enabled": False,
            "ratelimit_pps": BEACON_DEFAULT_RATELIMIT_PPS,
            "channel_hop_enabled": False,
            "attack_channel": self.attack_channel,
            "clean_channel": self.clean_channel,
            "normal_channel": self.attack_channel,
        }
        self.suppressed_beacons = 0
        self.allowed_beacons = 0
        self.quarantined_bssids = set()
        self.wips_alerts = deque(maxlen=40)
        self.wips_mitigated = False
        self.wips_mitigated_at = None
        self.wips_mitigated_ref = None
        self.wips_mitigated_reason = ""
        self.wips_trigger_pending = False
        self.wips_trigger_ref = None
        self.wips_trigger_reason = ""
        self.observed_normal_channel = None
        self.channel_hop_verified = False
        self.channel_hop_ref = None

        # Normal usage impact measurements (beacon jitter + virtual victim RTT/scan clutter)
        self._normal_beacon_times = deque(maxlen=60)
        self.normal_data_count = 0
        self.normal_icmp_count = 0
        self.impact = {
            "measured": False,
            "client_connected": False,
            "client_bssid": "",
            "client_channel": None,
            "ping_rtt_ms": None,
            "baseline_rtt_ms": None,
            "ping_loss_pct": None,
            "scan_total_bss": 0,
            "scan_fake_bss": 0,
            "scan_authorized_bss": 0,
            "normal_ap_interval_ms": None,
            "normal_ap_jitter_ms": None,
            "normal_data_frames": 0,
            "status": "측정 대기",
        }

    def _add_event(self, timestamp, text, ref=None, frame=None):
        if any(e["ref"] == ref and e["text"] == text for e in self.events):
            return
        entry = {
            "time": timestamp,
            "text": text,
            "ref": ref,
            "source": frame["source"] if frame else "beacon-wids",
            "file": frame["file"] if frame else "",
            "frame": frame["frame"] if frame else None,
        }
        self.events.append(entry)
        if ref and frame:
            self.event_frames[ref] = frame
            refs = {ev["ref"] for ev in self.events if ev.get("ref")}
            self.event_frames = {r: p for r, p in self.event_frames.items() if r in refs}

    def _add_wips_alert(self, timestamp, kind, severity, text, ref=None):
        self.wips_alerts.append({
            "time": timestamp,
            "kind": kind,
            "severity": severity,
            "text": text,
            "ref": ref or "",
        })

    def set_defense(self, **kwargs):
        prev_allow = self.defense["allowlist_enabled"]
        prev_rate = self.defense["ratelimit_enabled"]
        prev_hop = self.defense["channel_hop_enabled"]
        for key in (
            "allowlist_enabled", "client_bssid_pinned", "ratelimit_enabled",
            "ratelimit_pps", "channel_hop_enabled", "normal_channel",
            "clean_channel", "attack_channel",
        ):
            if key in kwargs:
                self.defense[key] = kwargs[key]

        ts = int(max((s.get("last", 0) for s in self.sources.values()), default=0) or self.started)
        if self.defense["allowlist_enabled"] and not prev_allow:
            if not self.authorized_bssids:
                if self.normal_bssid:
                    self.authorized_bssids.add(self.normal_bssid)
                elif self.baseline:
                    for b in self.baseline.get("authorized_bssids") or []:
                        self.authorized_bssids.add(b)
            for b in list(self.authorized_bssids):
                oui = _mac_oui(b)
                if oui:
                    self.authorized_ouis.add(oui)
            # Retroactively quarantine already-seen unauthorized BSSIDs in WIDS inventory
            for bssid, ap in self.aps.items():
                if bssid not in self.authorized_bssids:
                    self.quarantined_bssids.add(bssid)
                    ap["quarantined"] = True
            self._add_event(
                ts,
                f"방어 적용 · 인가 BSSID/OUI 허용 목록 활성 (인가 AP {len(self.authorized_bssids)}개 · 비인가 {len(self.quarantined_bssids)}개 격리)",
            )
        elif not self.defense["allowlist_enabled"] and prev_allow:
            if not self.defense["ratelimit_enabled"]:
                for ap in self.aps.values():
                    ap["quarantined"] = False
            self._add_event(ts, "방어 해제 · 인가 BSSID/OUI 허용 목록 필터 비활성")

        if self.defense["ratelimit_enabled"] and not prev_rate:
            self.wips_mitigated = False
            self.wips_mitigated_at = None
            self.wips_mitigated_ref = None
            self.wips_mitigated_reason = ""
            # If flood is already detected, mark WIPS containment pending immediately
            if self._announced_numeric or self._announced_burst:
                self.wips_trigger_pending = True
                if not self.wips_trigger_reason:
                    self.wips_trigger_reason = "실시간 S4 패턴 탐지 상태 · Beacon Rate-Limit 임계 초과"
            self._add_event(
                ts,
                f"방어 적용 · WIDS/WIPS Beacon Rate-Limit 활성 (임계 {self.defense['ratelimit_pps']} PPS · 초과 시 자동 억제)",
            )
        elif not self.defense["ratelimit_enabled"] and prev_rate:
            self.wips_trigger_pending = False
            self._add_event(ts, "방어 해제 · WIDS/WIPS Beacon Rate-Limit 비활성")

        if self.defense["channel_hop_enabled"] and not prev_hop:
            self.channel_hop_verified = False
            self._announced_clean_channel = False
            self._add_event(
                ts,
                f"방어 적용 · RRM 회피 채널 전환 요청 (CH {self.defense['attack_channel']} → CH {self.defense['clean_channel']})",
            )
        elif not self.defense["channel_hop_enabled"] and prev_hop:
            self.channel_hop_verified = False
            self._announced_clean_channel = False
            self._add_event(
                ts,
                f"방어 해제 · 정상 AP 기본 채널 복귀 (CH {self.defense['attack_channel']})",
            )

    def wips_should_contain(self):
        """Return (should_contain, ref, reason) when WIPS auto-mitigation should execute."""
        if (
            self.defense["ratelimit_enabled"]
            and self.wips_trigger_pending
            and not self.wips_mitigated
        ):
            return True, self.wips_trigger_ref, self.wips_trigger_reason
        return False, None, ""

    def record_wips_mitigation(self, timestamp, reason="", ref=None):
        """Record actual WIPS containment action taken after packet-verified threshold breach."""
        self.wips_mitigated = True
        self.wips_mitigated_at = timestamp
        self.wips_mitigated_ref = ref or self.wips_trigger_ref
        self.wips_mitigated_reason = reason or self.wips_trigger_reason or "Beacon Rate-Limit / S4 임계 초과"
        self.wips_trigger_pending = False
        msg = f"WIPS 자동 억제 완료 · {self.wips_mitigated_reason} (가짜 Beacon 송출 차단 및 격리 {len(self.quarantined_bssids)}개)"
        self._add_wips_alert(timestamp, "wips-mitigation", "DEFENSE", msg, ref=self.wips_mitigated_ref)
        self._add_event(timestamp, msg, ref=self.wips_mitigated_ref)

    def update_impact(self, info):
        """Update normal usage impact telemetry from virtual client ping & scan_results."""
        if not isinstance(info, dict):
            return
        self.impact["measured"] = True
        for key in ("client_connected", "client_bssid", "client_channel", "ping_rtt_ms",
                    "ping_loss_pct", "scan_total_bss", "scan_authorized_bss"):
            if key in info and info[key] is not None:
                self.impact[key] = info[key]
        if self.impact["client_bssid"]:
            self.impact["client_bssid"] = str(self.impact["client_bssid"]).lower()
        total_bss = int(self.impact.get("scan_total_bss") or 0)
        auth_bss = int(self.impact.get("scan_authorized_bss") or 0)
        if "scan_fake_bss" in info and info["scan_fake_bss"] is not None:
            self.impact["scan_fake_bss"] = int(info["scan_fake_bss"])
        else:
            self.impact["scan_fake_bss"] = max(0, total_bss - auth_bss)

        if not self.attack_at and self.impact["ping_rtt_ms"] is not None and self.impact["baseline_rtt_ms"] is None:
            self.impact["baseline_rtt_ms"] = self.impact["ping_rtt_ms"]

        # Verify clean channel via client association on clean_channel as well as Beacon observation
        if self.impact.get("client_connected") and self.impact.get("client_channel") is not None:
            self.observed_normal_channel = self.impact["client_channel"]
        if (
            self.defense["channel_hop_enabled"]
            and self.impact.get("client_connected")
            and self.impact.get("client_channel") == self.defense["clean_channel"]
            and not self.channel_hop_verified
        ):
            self.channel_hop_verified = True
            if not self._announced_clean_channel:
                self._announced_clean_channel = True
                ts = int(max((s.get("last", 0) for s in self.sources.values()), default=0) or self.started)
                self._add_event(
                    ts,
                    f"RRM 회피 채널 전환 검증 · 정상 AP·단말 CH {self.defense['clean_channel']} 정상 통신 확인 (RTT {self.impact.get('ping_rtt_ms') or '—'}ms)",
                )
        self._refresh_impact_status()

    def _refresh_impact_status(self):
        fake_scan = int(self.impact.get("scan_fake_bss") or 0)
        loss = self.impact.get("ping_loss_pct")
        rtt = self.impact.get("ping_rtt_ms")
        base_rtt = self.impact.get("baseline_rtt_ms")
        jitter = self.impact.get("normal_ap_jitter_ms")
        if self.channel_hop_verified:
            self.impact["status"] = f"채널 대피 완료 (CH {self.defense['clean_channel']} · 정상 통신 유지)"
        elif self.wips_mitigated:
            self.impact["status"] = "WIPS 억제 완료 · 채널 혼잡 해소"
        elif self.defense["allowlist_enabled"] and self.defense["client_bssid_pinned"]:
            self.impact["status"] = f"허용 목록·단말 BSSID 고정 (가짜 {len(self.quarantined_bssids)}개 필터링)"
        elif (loss is not None and loss >= 10) or (rtt is not None and base_rtt and rtt >= base_rtt * 2.5 and rtt >= 5.0):
            self.impact["status"] = f"통신 지연·손실 관측 (RTT {rtt}ms · 손실 {loss or 0}%)"
        elif fake_scan >= 5 or len(self.unauthorized_bssids) >= BEACON_FLOOD_MIN:
            extra = f" · RTT {rtt}ms" if rtt is not None else ""
            clutter = fake_scan if fake_scan > 0 else len(self.unauthorized_bssids)
            self.impact["status"] = f"스캔 목록 혼잡 (+{clutter} 가짜 SSID{extra})"
        elif self.impact["measured"]:
            if rtt is not None:
                self.impact["status"] = f"정상 (RTT {rtt}ms · 손실 {loss or 0}%)"
            elif jitter is not None:
                self.impact["status"] = f"정상 AP 안정 (Beacon 간격 {self.impact.get('normal_ap_interval_ms')}ms)"
            else:
                self.impact["status"] = "정상 통신 관측"
        else:
            self.impact["status"] = "측정 대기"

    def _is_authorized(self, bssid):
        if bssid in self.authorized_bssids:
            return True
        if not self.attack_at and not self.defense["allowlist_enabled"]:
            if not self.normal_bssid or bssid == self.normal_bssid:
                return True
        return False

    def _maybe_baseline(self, packet):
        if self.baseline or self.attack_at:
            return
        if self.require_normal_ap and self.normal_bssid:
            if self.normal_bssid not in self.aps:
                expected_ssid = (self.devices.get("normal_ap") or {}).get("ssid", "")
                matched_bssid = None
                if expected_ssid:
                    for bssid, ap in self.aps.items():
                        if ap.get("ssid") == expected_ssid:
                            matched_bssid = bssid
                            break
                if matched_bssid:
                    self.authorized_bssids.discard(self.normal_bssid)
                    self.normal_bssid = matched_bssid
                    self.authorized_bssids.add(matched_bssid)
                    oui = _mac_oui(matched_bssid)
                    if oui:
                        self.authorized_ouis.add(oui)
                    if matched_bssid in self.aps:
                        self.aps[matched_bssid]["authorized"] = True
                else:
                    return
        else:
            radio = self.sources.get("radio", {})
            if radio.get("count", 0) < 2 and (packet["time"] - self.started) < 2000:
                return
        normal_ap = self.aps.get(self.normal_bssid) if self.normal_bssid else (next(iter(self.aps.values()), None))
        if not self.authorized_bssids:
            for b in self.aps:
                self.authorized_bssids.add(b)
                oui = _mac_oui(b)
                if oui:
                    self.authorized_ouis.add(oui)
        baseline_pps = self.bins[-1]["count"] if self.bins else 0
        self.baseline = {
            "time": packet["time"],
            "ref": packet["id"],
            "normal_bssid": self.normal_bssid or (normal_ap["bssid"] if normal_ap else None),
            "normal_ssid": normal_ap.get("ssid", "") if normal_ap else "",
            "normal_channel": normal_ap.get("channel") if normal_ap else self.attack_channel,
            "ap_count": len(self.aps),
            "authorized_bssids": sorted(self.authorized_bssids),
            "authorized_ouis": sorted(self.authorized_ouis),
            "pps": baseline_pps,
            "rtt_ms": self.impact.get("ping_rtt_ms"),
            "counts": dict(self.counts),
        }
        ap_label = f"{self.baseline['normal_ssid'] or '<hidden>'} ({self.baseline['normal_bssid']})" if self.baseline["normal_bssid"] else f"관측 AP {len(self.aps)}개"
        self._add_event(
            packet["time"],
            f"정상 Beacon 기준 및 인가 AP 화이트리스트 자동 확보 · {ap_label} · 기준 {baseline_pps} PPS",
            ref=packet["id"],
            frame=packet,
        )

    def _record_beacon(self, p):
        bssid = p["bssid"]
        if not bssid:
            return
        raw = p["fields"]
        ssid = p.get("ssid") or decode_ssid(raw.get("wlan.ssid", ""))
        channel = number(raw.get("wlan.ds.current_channel"))
        rssi = number(raw.get("radiotap.dbm_antsignal"))
        security = "RSN" if raw.get("wlan.rsn.version") else "Privacy" if (number(raw.get("wlan.fixed.capabilities"), 0) & 0x10) else "OPEN"
        ie_fp = _beacon_ie_fingerprint(raw)
        oui = _mac_oui(bssid)
        is_laa = _mac_is_laa(bssid)

        # Register pre-attack APs into authorized baseline allowlist
        if not self.attack_at and not self.defense["allowlist_enabled"]:
            if not self.normal_bssid or bssid == self.normal_bssid:
                self.authorized_bssids.add(bssid)
                if oui:
                    self.authorized_ouis.add(oui)

        is_authorized = self._is_authorized(bssid)

        # Track normal AP beacon interval & channel switch verification
        if self.normal_bssid and bssid == self.normal_bssid:
            self.observed_normal_channel = channel if channel is not None else self.observed_normal_channel
            self._normal_beacon_times.append(p["time"])
            if len(self._normal_beacon_times) >= 2:
                deltas = [
                    self._normal_beacon_times[i] - self._normal_beacon_times[i - 1]
                    for i in range(1, len(self._normal_beacon_times))
                    if 0 < (self._normal_beacon_times[i] - self._normal_beacon_times[i - 1]) < 5000
                ]
                if deltas:
                    avg_iv = sum(deltas) / len(deltas)
                    jitter = sum(abs(d - avg_iv) for d in deltas) / len(deltas)
                    self.impact["measured"] = True
                    self.impact["normal_ap_interval_ms"] = round(avg_iv, 1)
                    self.impact["normal_ap_jitter_ms"] = round(jitter, 1)
            if (
                self.defense["channel_hop_enabled"]
                and channel == self.defense["clean_channel"]
                and not self.channel_hop_verified
            ):
                self.channel_hop_verified = True
                self.channel_hop_ref = p["id"]
                if not self._announced_clean_channel:
                    self._announced_clean_channel = True
                    self._add_event(
                        p["time"],
                        f"RRM 회피 채널 전환 관측 · 정상 AP ({bssid}) CH {channel} Beacon 확인",
                        ref=p["id"],
                        frame=p,
                    )

        # Update AP inventory (bounded to 512, always allow authorized / normal AP)
        is_new_ap = bssid not in self.aps
        is_normal_ap = bool(self.normal_bssid and bssid == self.normal_bssid)
        if not is_new_ap or is_authorized or is_normal_ap or len(self.aps) < 512:
            old = self.aps.get(bssid, {})
            self.aps[bssid] = {
                "bssid": bssid,
                "ssid": ssid or old.get("ssid", ""),
                "channel": channel if channel is not None else old.get("channel"),
                "rssi": rssi if rssi is not None else old.get("rssi"),
                "security": security,
                "ie_fingerprint": old.get("ie_fingerprint") or ie_fp,
                "oui": oui,
                "is_laa": is_laa,
                "authorized": is_authorized,
                "quarantined": bool(old.get("quarantined")),
                "s4_beacon_flood": bool(old.get("s4_beacon_flood")),
                "first": old.get("first", p["time"]),
                "last": p["time"],
                "count": old.get("count", 0) + 1,
                "ref": p["id"],
            }

        # Unauthorized OUI / LAA monitoring
        if not is_authorized:
            self.unauthorized_bssids.add(bssid)
            if oui:
                self._oui_bssids.setdefault(oui, set()).add(bssid)
            if is_laa:
                self.laa_bssids.add(bssid)
            if not self._announced_oui_alert and len(self.unauthorized_bssids) >= 5:
                self._announced_oui_alert = True
                msg = (
                    f"비인가 BSSID/OUI 급증 관측 · 미등록 BSSID {len(self.unauthorized_bssids)}개 "
                    f"(비인가 OUI {len(self._oui_bssids)}종 · LAA {len(self.laa_bssids)}개)"
                )
                self._add_wips_alert(p["time"], "unauthorized-oui", "MEDIUM", msg, ref=p["id"])
                self._add_event(p["time"], msg, ref=p["id"], frame=p)

        # 1-second streaming Beacon timeline
        ts_ms = int(p["time"])
        if self.timeline_start_ms is None:
            self.timeline_start_ms = ts_ms
        sec = int((ts_ms - self.timeline_start_ms) // 1000)
        is_new_bssid = bssid not in self._seen_beacon_bssids
        if is_new_bssid:
            self._seen_beacon_bssids.add(bssid)

        bucket = None
        if 0 <= sec < BEACON_WINDOW_SECONDS:
            while len(self.bins) <= sec:
                self.bins.append({
                    "count": 0,
                    "new_bssids": 0,
                    "allowed_count": 0,
                    "suppressed_count": 0,
                    "frames": [],
                })
            bucket = self.bins[sec]
            bucket["count"] += 1
            if is_new_bssid:
                bucket["new_bssids"] += 1
                self._bin_new_bssids.setdefault(sec, set()).add(bssid)
            if len(bucket["frames"]) < BEACON_FRAMES_PER_SECOND:
                bucket["frames"].append({
                    "timestamp_ms": ts_ms,
                    "ssid": ssid,
                    "source": p.get("tx") or p.get("src") or "",
                    "bssid": bssid,
                    "channel": channel,
                    "authorized": is_authorized,
                })
        else:
            self.outside_window += 1

        # Defense enforcement: allowlist filter + Beacon rate-limit quarantine
        suppressed = False
        if not is_authorized:
            if self.defense["allowlist_enabled"]:
                suppressed = True
            elif self.defense["ratelimit_enabled"]:
                cur_pps = bucket["count"] if bucket is not None else 0
                if cur_pps > self.defense["ratelimit_pps"] or bssid in self.quarantined_bssids:
                    suppressed = True

        if suppressed:
            self.suppressed_beacons += 1
            self.quarantined_bssids.add(bssid)
            if bssid in self.aps:
                self.aps[bssid]["quarantined"] = True
            if bucket is not None:
                bucket["suppressed_count"] += 1
        else:
            self.allowed_beacons += 1
            if bucket is not None:
                bucket["allowed_count"] += 1

        # Real-time streaming S4 (numeric-ssid-group) detection
        base = _beacon_ssid_base(ssid)
        if base:
            group = self._numeric_groups.setdefault(base, set())
            group.add(bssid)
            if len(group) >= BEACON_FLOOD_MIN:
                for member_b in group:
                    if member_b in self.aps:
                        self.aps[member_b]["s4_beacon_flood"] = True
                    if self.defense["allowlist_enabled"] or self.defense["ratelimit_enabled"]:
                        if member_b not in self.authorized_bssids:
                            self.quarantined_bssids.add(member_b)
                            if member_b in self.aps:
                                self.aps[member_b]["quarantined"] = True
                if base not in self._announced_numeric:
                    self._announced_numeric.add(base)
                    msg = f"실시간 WIDS S4 탐지 · '{base}*' 숫자형 SSID 그룹 ({len(group)}개 BSSID)"
                    self._add_wips_alert(p["time"], "S4-numeric", "HIGH", msg, ref=p["id"])
                    self._add_event(p["time"], msg, ref=p["id"], frame=p)
                    if self.defense["ratelimit_enabled"] and not self.wips_mitigated:
                        self.wips_trigger_pending = True
                        self.wips_trigger_ref = p["id"]
                        self.wips_trigger_reason = f"S4 숫자형 SSID 그룹 '{base}*' ({len(group)} BSSID)"

        # Real-time streaming S4-burst (non-numeric/random SSID burst + IE similarity)
        if bucket is not None and sec in self._bin_new_bssids:
            matched_numeric = {b for grp in self._numeric_groups.values() if len(grp) >= BEACON_FLOOD_MIN for b in grp}
            unmatched = [
                self.aps[b] for b in self._bin_new_bssids[sec]
                if b in self.aps and b not in matched_numeric and b not in self.authorized_bssids
            ]
            if len(unmatched) >= BEACON_NEW_BSSID_PER_SEC_MIN:
                pps = bucket["count"]
                fp_counts = Counter(ap["ie_fingerprint"] for ap in unmatched if ap.get("ie_fingerprint"))
                dom_fp, dom_cnt = fp_counts.most_common(1)[0] if fp_counts else ("", 0)
                ie_ratio = (dom_cnt / len(unmatched)) if unmatched else 0.0
                if sec == 0:
                    triggered = pps >= BEACON_BURST_PPS_MIN and ie_ratio >= BEACON_IE_SIMILARITY_MIN
                else:
                    triggered = pps >= BEACON_BURST_PPS_MIN or ie_ratio >= BEACON_IE_SIMILARITY_MIN
                if triggered:
                    self._burst_seconds.add(sec)
                    targets = (
                        [ap["bssid"] for ap in unmatched if ap.get("ie_fingerprint") == dom_fp]
                        if (ie_ratio >= BEACON_IE_SIMILARITY_MIN and dom_fp)
                        else [ap["bssid"] for ap in unmatched]
                    )
                    for tb in targets:
                        self._burst_bssids.add(tb)
                        if tb in self.aps:
                            self.aps[tb]["s4_beacon_flood"] = True
                        if self.defense["allowlist_enabled"] or self.defense["ratelimit_enabled"]:
                            self.quarantined_bssids.add(tb)
                            if tb in self.aps:
                                self.aps[tb]["quarantined"] = True
                    if not self._announced_burst:
                        self._announced_burst = True
                        msg = (
                            f"실시간 WIDS S4-burst 탐지 · 신규 BSSID {len(unmatched)}개/초 · "
                            f"{pps} PPS · IE 일치 {round(ie_ratio * 100)}%"
                        )
                        self._add_wips_alert(p["time"], "S4-burst", "HIGH", msg, ref=p["id"])
                        self._add_event(p["time"], msg, ref=p["id"], frame=p)
                        if self.defense["ratelimit_enabled"] and not self.wips_mitigated:
                            self.wips_trigger_pending = True
                            self.wips_trigger_ref = p["id"]
                            self.wips_trigger_reason = f"S4-burst (신규 BSSID {len(unmatched)}개/초 · {pps} PPS)"

        # Real-time Beacon Rate-Limit PPS violation check
        if (
            self.defense["ratelimit_enabled"]
            and not self.wips_mitigated
            and not is_authorized
            and bucket is not None
            and bucket["count"] > self.defense["ratelimit_pps"]
            and len(self.unauthorized_bssids) >= 3
        ):
            self.wips_trigger_pending = True
            self.wips_trigger_ref = self.wips_trigger_ref or p["id"]
            self.wips_trigger_reason = self.wips_trigger_reason or (
                f"Beacon Rate-Limit 초과 ({bucket['count']} PPS > {self.defense['ratelimit_pps']} PPS · 비인가 BSSID {len(self.unauthorized_bssids)}개)"
            )

        self._refresh_impact_status()
        self._maybe_baseline(p)

    def ingest(self, packet):
        if not packet or packet["time"] < self.started or packet["id"] in self._seen_set:
            return
        if len(self._seen) == self._seen.maxlen:
            self._seen_set.discard(self._seen[0])
        self._seen.append(packet["id"])
        self._seen_set.add(packet["id"])

        self.counts[packet["label"]] += 1
        self.counts["total"] += 1
        if self.attack_at and packet["time"] >= self.attack_at:
            self.post_counts[packet["label"]] += 1
            self.post_counts["total"] += 1

        source = self.sources.setdefault(packet["source"], {"count": 0, "last": 0, "file": packet["file"]})
        source["count"] += 1
        source["last"] = max(source["last"], packet["time"])
        self.frames.append(packet)

        if packet["source"] == "normal":
            self.normal_data_count += 1
            self.impact["measured"] = True
            self.impact["normal_data_frames"] = self.normal_data_count
            if packet.get("icmp_type") in (0, 8):
                self.normal_icmp_count += 1
                self.impact["client_connected"] = True
            self._refresh_impact_status()
            return

        if packet["type"] == 0 and packet["subtype"] == 8:
            self._record_beacon(packet)
        elif packet["type"] == 2 and self.normal_bssid and packet.get("bssid") == self.normal_bssid:
            self.normal_data_count += 1
            self.impact["measured"] = True
            self.impact["normal_data_frames"] = self.normal_data_count
            self._refresh_impact_status()
            self._maybe_baseline(packet)
        else:
            self._maybe_baseline(packet)

    def begin_attack(self, timestamp):
        if not self.baseline:
            if self.sources.get("radio", {}).get("count", 0) > 0:
                normal_ap = self.aps.get(self.normal_bssid) if self.normal_bssid else (next(iter(self.aps.values()), None))
                if not self.authorized_bssids:
                    for b in self.aps:
                        self.authorized_bssids.add(b)
                        oui = _mac_oui(b)
                        if oui:
                            self.authorized_ouis.add(oui)
                self.baseline = {
                    "time": timestamp,
                    "ref": self.frames[-1]["id"] if self.frames else None,
                    "normal_bssid": self.normal_bssid or (normal_ap["bssid"] if normal_ap else None),
                    "normal_ssid": normal_ap.get("ssid", "") if normal_ap else "",
                    "normal_channel": normal_ap.get("channel") if normal_ap else self.attack_channel,
                    "ap_count": len(self.aps),
                    "authorized_bssids": sorted(self.authorized_bssids),
                    "authorized_ouis": sorted(self.authorized_ouis),
                    "pps": self.bins[-1]["count"] if self.bins else 0,
                    "rtt_ms": self.impact.get("ping_rtt_ms"),
                    "counts": dict(self.counts),
                }
            else:
                raise RuntimeError("먼저 무선 캡처 정상 기준을 확보하세요.")
        if not self.attack_at:
            self.attack_at = timestamp
        self._refresh_impact_status()

    def _build_live_findings(self, metrics):
        findings = []
        for base, members in sorted(self._numeric_groups.items(), key=lambda kv: -len(kv[1])):
            if len(members) < BEACON_FLOOD_MIN:
                continue
            member_aps = [self.aps[b] for b in members if b in self.aps]
            channels = sorted({ap["channel"] for ap in member_aps if ap.get("channel") is not None})
            samples = sorted({ap["ssid"] for ap in member_aps if ap.get("ssid")})[:5]
            findings.append({
                "type": "Beacon Flood",
                "pattern": "numeric-ssid-group",
                "severity": "HIGH",
                "ssid": f"{base}* ({len(members)}개)",
                "suspect_bssid": sorted(b.upper() for b in members)[0],
                "channel": channels[0] if channels else None,
                "count": len(members),
                "base": base,
                "samples": samples,
                "score": round(min(1.0, len(members) / 20.0 + 0.5), 3),
                "ref": member_aps[-1]["ref"] if member_aps else "",
            })
        if len(self._burst_bssids) >= BEACON_FLOOD_MIN:
            burst_aps = [self.aps[b] for b in self._burst_bssids if b in self.aps]
            samples = sorted({ap["ssid"] or "<hidden>" for ap in burst_aps})[:5]
            findings.append({
                "type": "Beacon Flood",
                "pattern": "burst-new-bssid",
                "severity": "HIGH",
                "ssid": f"(비숫자·랜덤 SSID {len(self._burst_bssids)}개)",
                "suspect_bssid": sorted(b.upper() for b in self._burst_bssids)[0],
                "channel": burst_aps[0].get("channel") if burst_aps else None,
                "count": len(self._burst_bssids),
                "base": "",
                "samples": samples,
                "peak_pps": metrics["peak_pps"],
                "peak_new_bssids": metrics["peak_new_bssids"],
                "ie_similarity": metrics["ie_dominant_ratio"],
                "score": round(min(1.0, len(self._burst_bssids) / 20.0 + 0.5), 3),
                "ref": burst_aps[-1]["ref"] if burst_aps else "",
            })
        return findings

    def snapshot(self):
        if self.baseline and not self.attack_at:
            self.baseline["ap_count"] = len(self.aps)
            self.baseline["authorized_bssids"] = sorted(self.authorized_bssids)
            self.baseline["authorized_ouis"] = sorted(self.authorized_ouis)
            self.baseline["counts"] = dict(self.counts)
            if self.impact.get("ping_rtt_ms") is not None:
                self.baseline["rtt_ms"] = self.impact["ping_rtt_ms"]

        counts = [b["count"] for b in self.bins]
        new_counts = [b["new_bssids"] for b in self.bins]
        total_in_window = sum(counts)
        total_beacons = total_in_window + self.outside_window
        fp_counts = Counter(ap["ie_fingerprint"] for ap in self.aps.values() if ap.get("ie_fingerprint"))
        dom_cnt = fp_counts.most_common(1)[0][1] if fp_counts else 0
        dom_ratio = round(dom_cnt / len(self.aps), 3) if self.aps else 0.0
        s4_groups = [
            {"base": base, "count": len(members)}
            for base, members in sorted(self._numeric_groups.items(), key=lambda kv: -len(kv[1]))
            if len(members) >= BEACON_FLOOD_MIN
        ]
        metrics = {
            "total_beacons": total_beacons,
            "unique_bssids": len(self.aps),
            "current_pps": counts[-1] if counts else 0,
            "peak_pps": max(counts, default=0),
            "avg_pps": round(total_in_window / len(self.bins), 1) if self.bins else 0.0,
            "peak_new_bssids": max(new_counts, default=0),
            "ie_dominant_count": dom_cnt,
            "ie_dominant_ratio": dom_ratio,
            "authorized_bssid_count": len(self.authorized_bssids),
            "unauthorized_bssid_count": len(self.unauthorized_bssids),
            "unauthorized_oui_count": len(self._oui_bssids),
            "laa_bssid_count": len(self.laa_bssids),
            "s4_group_count": len(s4_groups),
            "s4_burst_detected": len(self._burst_bssids) >= BEACON_FLOOD_MIN,
        }
        findings = self._build_live_findings(metrics)
        unauthorized_ouis = [
            {
                "oui": oui.upper(),
                "count": len(bset),
                "is_laa": _mac_is_laa(oui + ":00:00:00"),
                "authorized": oui in self.authorized_ouis,
            }
            for oui, bset in sorted(self._oui_bssids.items(), key=lambda kv: -len(kv[1]))[:12]
        ]
        defense_snap = {
            **deepcopy(self.defense),
            "observed_normal_channel": self.observed_normal_channel,
            "channel_hop_verified": self.channel_hop_verified,
            "channel_hop_ref": self.channel_hop_ref,
            "suppressed_beacons": self.suppressed_beacons,
            "allowed_beacons": self.allowed_beacons,
            "quarantined_bssid_count": len(self.quarantined_bssids),
            "wips_mitigated": self.wips_mitigated,
            "wips_mitigated_at": self.wips_mitigated_at,
            "wips_mitigated_ref": self.wips_mitigated_ref,
            "wips_mitigated_reason": self.wips_mitigated_reason,
            "wips_alerts": list(self.wips_alerts),
        }
        self._refresh_impact_status()
        timeline = {
            "start_ms": self.timeline_start_ms,
            "outside_window": self.outside_window,
            "bins": deepcopy(self.bins),
            "metrics": metrics,
        } if self.bins else None
        return {
            "kind": "beacon-flood",
            "devices": deepcopy(self.devices),
            "normal_bssid": self.normal_bssid,
            "baseline": deepcopy(self.baseline),
            "attack_at": self.attack_at,
            "aps": list(deepcopy(self.aps).values()),
            "authorized_bssids": sorted(self.authorized_bssids),
            "authorized_ouis": sorted(o.upper() for o in self.authorized_ouis),
            "unauthorized_ouis": unauthorized_ouis,
            "laa_bssid_count": len(self.laa_bssids),
            "s4_groups": s4_groups,
            "findings": findings,
            "metrics": metrics,
            "beacon_timeline": timeline,
            "defense": defense_snap,
            "impact": deepcopy(self.impact),
            "counts": dict(self.counts),
            "post_counts": dict(self.post_counts),
            "sources": deepcopy(self.sources),
            "frames": list(self.frames),
            "events": list(self.events),
            "reference_frames": list(self.event_frames.values()),
            "visible_frame_limit": self.frames.maxlen,
            "limits": [
                "Beacon은 비인증 브로드캐스트 관리 프레임이므로 공중 송출 자체를 단말이 원격 중단시킬 수 없으며, WIDS/WIPS 탐지·허용 목록 필터링·단말 BSSID 고정·RRM 회피 채널 전환으로 피해를 완화합니다.",
                "정상 밀집 환경에서도 높은 PPS가 관측될 수 있으므로 기준선 대비 급증·신규 BSSID 집중·IE 지문 일치율·비인가 OUI/LAA를 함께 대조합니다.",
            ],
        }
