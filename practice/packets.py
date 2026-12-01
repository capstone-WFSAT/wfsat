"""TShark field decoding and bounded, source-attributed packet evidence.

No process/hostapd status or user-entered values establish a packet baseline.
"""
from collections import Counter, deque
from copy import deepcopy
import ipaddress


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
)
REQUIRED = {"frame.number", "frame.time_epoch", "wlan.fc.type", "wlan.fc.subtype",
            "wlan.bssid", "wlan.ssid", "wlan.seq", "wlan.fc.retry"}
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
    return {"id": f"{source}:{frame}", "source": source, "file": filename,
            "frame": frame, "time": timestamp, "label": label, "type": kind,
            "subtype": subtype, "bssid": raw.get("wlan.bssid", "").lower(),
            "ssid": decode_ssid(raw.get("wlan.ssid", "")),
            "src": raw.get("wlan.sa", raw.get("eth.src", "")).lower(),
            "dst": raw.get("wlan.da", raw.get("eth.dst", "")).lower(),
            "tx": raw.get("wlan.ta", "").lower(), "rx": raw.get("wlan.ra", "").lower(),
            "seq": number(raw.get("wlan.seq")), "retry": raw.get("wlan.fc.retry") == "1",
            "protected": raw.get("wlan.fc.protected") == "1", "eapol": eapol,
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
        self._seen = deque(maxlen=2000)
        self._seen_set = set()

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
            self.aps[bssid] = {"bssid": bssid, "ssid": ssid, "ssid_raw": ssid_raw,
                "channel": number(raw.get("wlan.ds.current_channel")), "frequency": freq,
                "rssi": number(raw.get("radiotap.dbm_antsignal")),
                "security": "RSN" if raw.get("wlan.rsn.version") else "Privacy" if
                    (number(raw.get("wlan.fixed.capabilities"), 0) & 0x10) else "OPEN",
                "akm": raw.get("wlan.rsn.akms.type"), "cipher": raw.get("wlan.rsn.pcs.type"),
                "pmf_capable": raw.get("wlan.rsn.capabilities.mfpc"),
                "pmf_required": raw.get("wlan.rsn.capabilities.mfpr"),
                "beacon_interval": raw.get("wlan.fixed.beacon"), "tsf": raw.get("wlan.fixed.timestamp"),
                "first": old.get("first", packet["time"]), "last": packet["time"],
                "count": old.get("count", 0) + 1, "ref": packet["id"]}
            if new:
                self.event(packet, f"AP 광고 관측 · {ssid} · {bssid}")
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
            self.event(p, f"{mac} · {p['label']} · {bssid}")
        if p["type"] == 2:
            if p["subtype"] in (4, 12):
                link["null"] += 1
            elif not p["eapol"]:
                link["data"] += 1
                link["data_at"] = p["time"]
                link["data_ref"] = p["id"]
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
        if link.get("association_status") != 0 or not (link.get("messages") == [1, 2, 3, 4] or link.get("data")):
            return
        self.baseline = {"time": p["time"], "victim": self.victim,
                         "ap": deepcopy(self.aps[self.normal]), "client": deepcopy(self.clients[self.victim]),
                         "counts": dict(self.counts), "ref": p["id"],
                         "frames": [deepcopy(f) for f in self.frames if f["bssid"] == self.normal and
                                    (self.victim in (f["src"], f["dst"]) or f["label"] == "Beacon")][-24:]}
        self.event(p, "정상 무선 연결 기준 자동 확보 · AP 광고 + 연결 수락 + 키 교환/데이터")

    def begin_attack(self, timestamp):
        if not self.baseline:
            raise RuntimeError("정상 AP 광고와 피해자의 연결 수락·키 교환 또는 데이터 패킷을 먼저 확보하세요.")
        self.attack_at = timestamp

    def snapshot(self):
        client = self.clients.get(self.victim)
        # Before attack, enrich the baseline only from observed packets (e.g. DHCP).
        if self.baseline and not self.attack_at:
            self.baseline["client"] = deepcopy(client)
            self.baseline["counts"] = dict(self.counts)
        return {"normal_bssid": self.normal, "victim": self.victim, "first_seen": self.first_seen,
                "baseline": deepcopy(self.baseline), "attack_at": self.attack_at,
                "client": deepcopy(client), "aps": list(deepcopy(self.aps).values()),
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
    """Bounded, packet-and-neighbor attributed evidence for isolated ARP spoofing labs."""

    def __init__(self, started=0, devices=None):
        self.started = started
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
        self.attacker_icmp_count = 0
        self.latest_client_reply_ttl = None
        self.latest_client_reply_ref = None
        self.latest_client_reply_at = 0
        self.latest_gateway_req_ttl = None
        self.latest_gateway_req_ref = None
        self.last_spoofed_ref = None
        self.last_attacker_icmp_ref = None
        self.last_attacker_icmp_at = 0
        self._seen = deque(maxlen=2000)
        self._seen_set = set()
        self._state_flags = {
            "client_poisoned": False,
            "gateway_poisoned": False,
            "ttl_dropped": False,
            "mitm_seen": False,
            "spoof_seen": False,
        }

    def _expected_macs(self):
        expected = {}
        for role in ("client", "gateway", "attacker"):
            info = self.devices.get(role) or {}
            ip, mac = info.get("ip"), (info.get("mac") or "").lower()
            if ip and mac:
                expected[ip] = mac
        return expected

    def _neighbor_mac(self, role, target_ip):
        for entry in self.neighbors.get(role, []):
            if entry.get("ip") == target_ip and entry.get("mac"):
                return entry["mac"].lower()
        return None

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

    def update_neighbors(self, neighbors, timestamp=0):
        self.neighbors = deepcopy(neighbors or {"client": [], "gateway": []})
        gw_ip = (self.devices.get("gateway") or {}).get("ip", "192.0.2.1")
        gw_mac = ((self.devices.get("gateway") or {}).get("mac") or "").lower()
        cl_ip = (self.devices.get("client") or {}).get("ip", "192.0.2.2")
        cl_mac = ((self.devices.get("client") or {}).get("mac") or "").lower()
        atk_mac = ((self.devices.get("attacker") or {}).get("mac") or "").lower()

        cur_cl_gw = self._neighbor_mac("client", gw_ip)
        cur_gw_cl = self._neighbor_mac("gateway", cl_ip)
        cl_poisoned = bool(cur_cl_gw and gw_mac and cur_cl_gw != gw_mac)
        gw_poisoned = bool(cur_gw_cl and cl_mac and cur_gw_cl != cl_mac)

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

    def _maybe_baseline(self, timestamp, frame=None):
        if self.baseline or self.attack_at:
            return
        gw_ip = (self.devices.get("gateway") or {}).get("ip", "192.0.2.1")
        gw_mac = ((self.devices.get("gateway") or {}).get("mac") or "").lower()
        cl_ip = (self.devices.get("client") or {}).get("ip", "192.0.2.2")
        cl_mac = ((self.devices.get("client") or {}).get("mac") or "").lower()
        cur_cl_gw = self._neighbor_mac("client", gw_ip)
        cur_gw_cl = self._neighbor_mac("gateway", cl_ip)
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

        if packet.get("arp_op") == 2 and packet.get("arp_src_ip") and packet.get("arp_src_mac"):
            ip = packet["arp_src_ip"]
            mac = packet["arp_src_mac"]
            mapping = self.ip_macs.setdefault(ip, {})
            entry = mapping.get(mac, {"mac": mac, "first": packet["time"], "count": 0})
            entry["last"] = packet["time"]
            entry["count"] += 1
            entry["ref"] = packet["id"]
            mapping[mac] = entry
            if ip in expected and mac != expected[ip]:
                self.spoofed_arp_count += 1
                self.last_spoofed_ref = packet["id"]
                if not self._state_flags["spoof_seen"]:
                    self._state_flags["spoof_seen"] = True
                    self._add_event(
                        packet["time"],
                        f"위조 ARP Reply 관측 · {ip} → {mac} (기준 {expected[ip]})",
                        ref=packet["id"],
                        frame=packet,
                    )

        if packet.get("icmp_type") in (0, 8):
            if packet["source"] == "client" and packet["icmp_type"] == 0 and packet.get("ip_src") == srv_ip and packet.get("ip_dst") == cl_ip:
                ttl = packet.get("ttl")
                if ttl is not None:
                    self.latest_client_reply_ttl = ttl
                    self.latest_client_reply_ref = packet["id"]
                    self.latest_client_reply_at = packet["time"]
                    self._maybe_baseline(packet["time"], frame=packet)
                    if self.baseline:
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

    def begin_attack(self, timestamp):
        if not self.baseline:
            raise RuntimeError("먼저 정상 ARP 테이블과 ICMP 통신 기준(TTL)이 확보되어야 합니다.")
        if not self.attack_at:
            self.attack_at = timestamp

    def snapshot(self):
        gw_ip = (self.devices.get("gateway") or {}).get("ip", "192.0.2.1")
        gw_mac = ((self.devices.get("gateway") or {}).get("mac") or "").lower()
        cl_ip = (self.devices.get("client") or {}).get("ip", "192.0.2.2")
        cl_mac = ((self.devices.get("client") or {}).get("mac") or "").lower()
        cur_cl_gw = self._neighbor_mac("client", gw_ip)
        cur_gw_cl = self._neighbor_mac("gateway", cl_ip)
        client_poisoned = bool(cur_cl_gw and gw_mac and cur_cl_gw != gw_mac)
        gateway_poisoned = bool(cur_gw_cl and cl_mac and cur_gw_cl != cl_mac)
        ttl_dropped = bool(
            self.baseline
            and self.latest_client_reply_ttl is not None
            and self.latest_client_reply_ttl < self.baseline["client_reply_ttl"]
        )
        return {
            "kind": "arp",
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
            "spoofed_arp_count": self.spoofed_arp_count,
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
            "gateway_client_mac": cur_gw_cl,
            "client_poisoned": client_poisoned,
            "gateway_poisoned": gateway_poisoned,
            "ttl_dropped": ttl_dropped,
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
            else "정상 무선 캡처 기준 자동 확보 · Directed Probe 관측 대기"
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
        if not ssid:
            return
        client = p.get("tx") or p.get("src") or ""
        if not self._is_unicast(client):
            return
        is_test = ssid.startswith(KARMA_PROBE_TEST_PREFIX)
        if not is_test:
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

        return {
            "kind": "karma",
            "devices": deepcopy(self.devices),
            "baseline": deepcopy(self.baseline),
            "attack_at": self.attack_at,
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
