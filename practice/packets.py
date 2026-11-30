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
    "arp.opcode", "arp.src.proto_ipv4", "arp.src.hw_mac", "arp.dst.proto_ipv4", "wps.message_type",
)
REQUIRED = {"frame.number", "frame.time_epoch", "wlan.fc.type", "wlan.fc.subtype",
            "wlan.bssid", "wlan.ssid", "wlan.seq", "wlan.fc.retry"}
NAMES = {0: "Association Request", 1: "Association Response", 2: "Reassociation Request",
         3: "Reassociation Response", 4: "Probe Request", 5: "Probe Response",
         8: "Beacon", 10: "Disassociation", 11: "Authentication", 12: "Deauthentication"}


def number(value, default=None):
    try:
        return int(value, 16) if value.lower().startswith("0x") else int(value)
    except (AttributeError, ValueError, TypeError):
        return default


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
    label = NAMES.get(subtype, "Management") if kind == 0 else (
        "Null Data" if kind == 2 and subtype in (4, 12) else "Data" if kind == 2 else
        "Control" if kind == 1 else raw.get("frame.protocols", "Packet"))
    eapol = number(raw.get("wlan_rsna_eapol.keydes.msgnr"))
    if eapol:
        label = f"EAPOL {eapol}/4"
    return {"id": f"{source}:{frame}", "source": source, "file": filename,
            "frame": frame, "time": timestamp, "label": label, "type": kind,
            "subtype": subtype, "bssid": raw.get("wlan.bssid", "").lower(),
            "src": raw.get("wlan.sa", raw.get("eth.src", "")).lower(),
            "dst": raw.get("wlan.da", raw.get("eth.dst", "")).lower(),
            "tx": raw.get("wlan.ta", "").lower(), "rx": raw.get("wlan.ra", "").lower(),
            "seq": number(raw.get("wlan.seq")), "retry": raw.get("wlan.fc.retry") == "1",
            "protected": raw.get("wlan.fc.protected") == "1", "eapol": eapol,
            "status": number(raw.get("wlan.fixed.status_code")),
            "reason": number(raw.get("wlan.fixed.reason_code")), "fields": raw}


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
