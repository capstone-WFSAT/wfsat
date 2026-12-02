#!/usr/bin/env python3
# ============================================================
# et_detector.py — Evil Twin(기본 공격) 오프라인 pcap 분석기 (P0)
# ============================================================
#
# 입력 : 802.11 관리 프레임(beacon/probe response)이 담긴 pcap/pcapng
#        예) et_scan.sh 의 airodump-ng 를 -w 옵션과 함께 실행해 저장한 .cap
# 출력 : 1) AP 테이블 (dashboard/app.py 의 행 스키마와 호환)
#        2) 탐지 findings (Evil Twin 후보)
#        3) 사람이 읽는 요약 리포트(stdout)
#
# 설계 근거는 docs/evil-twin-defense.md 참조.
# 이 도구는 "실시간 탐지"가 아니라 "정확한 오프라인 분석"이 목적이다.
# 라이브 스니핑 대신 저장된 pcap 을 파싱하므로
#   - 같은 입력에 항상 같은 결과(재현성)
#   - 임계값 튜닝 / 정밀도·재현율 정량 평가 가능
# 이라는 캡스톤 목표에 부합한다.
#
# P0 탐지 신호 (가중치):
#   S1  ESSID 안의 Zero-Width 문자(U+200B 등)        0.45  ← airgeddon ESSID stripping 지문
#   S2  한 nibble 만 다른 쌍둥이 BSSID                 0.20  ← generate_fake_bssid 지문
#   S3  동일 ESSID 의 암호화 다운그레이드(WPA→OPEN)    0.15  ← 오픈 가짜 AP
#
# S4(deauth flood), S5(중복 ESSID 단독), S6(클라이언트 IP 프로파일)는
# 후속 단계에서 확장한다. 구조는 신호 추가가 쉽도록 분리해 두었다.
# ============================================================

import argparse
import hashlib
import json
import os
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

# Windows 등 비 UTF-8 콘솔에서 한글/기호 출력 시 크래시하지 않도록.
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except (AttributeError, ValueError):
    pass

try:
    from scapy.all import (
        ARP,
        Ether,
        ICMP,
        IP,
        PcapReader,
        RadioTap,
        Dot11,
        Dot11AssoReq,
        Dot11AssoResp,
        Dot11Beacon,
        Dot11ProbeReq,
        Dot11ProbeResp,
        Dot11ReassoReq,
        Dot11ReassoResp,
        Dot11Elt,
    )
except ImportError:
    sys.stderr.write(
        "[!] scapy is required.  Run: pip install -r requirements.txt\n"
    )
    sys.exit(2)


# ------------------------------------------------------------
# 상수
# ------------------------------------------------------------

# 표시상 보이지 않는 zero-width 계열 코드포인트.
# airgeddon generate_fake_essid() 가 붙이는 U+200B(ZWSP)가 대표.
ZERO_WIDTH_CODEPOINTS = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF}

# 상관 점수 가중치 (docs/evil-twin-defense.md §2.3)
WEIGHT_S1 = 0.45
WEIGHT_S2 = 0.20
WEIGHT_S3 = 0.15

# 등급 임계값
SCORE_HIGH = 0.6
SCORE_MEDIUM = 0.3

# Beacon flood: 같은 base 이름 + 숫자 접미사(예: Free_WiFi_1, Free_WiFi_2 …)의
# SSID 가 서로 다른 BSSID 로 이 개수 이상 관측되면 flood 로 판정한다.
BEACON_FLOOD_MIN = 8
# 비숫자/랜덤 SSID 플러드 보완 임계값 (1초 구간 기준)
BEACON_NEW_BSSID_PER_SEC_MIN = 10
BEACON_BURST_PPS_MIN = 30
BEACON_IE_SIMILARITY_MIN = 0.70
# 뒤쪽 숫자(및 그 앞의 공백/_/- 구분자)를 떼어 base 이름을 얻는 정규식.
_SSID_TRAILING_NUM = re.compile(r"^(.*?)[\s_\-]*\d+$")
# IE 지문 계산 시 제외할 가변 정보 요소 ID (SSID=0, DS=3, TIM=5, QBSS=11)
_IE_FP_SKIP_IDS = {0, 3, 5, 11}

# KARMA (S5): 단일 BSSID 가 서로 다른 여러 SSID 의 Probe Request 에 반복 응답
KARMA_MIN_SSIDS = 3
KARMA_SUSPECT_MIN_SSIDS = 2
KARMA_PROBE_TEST_PREFIX = "WFSAT_ProbeTest_"
KARMA_PAIR_WINDOW_MS = 2000
KARMA_PAIR_LIMIT = 200

# WPS (S6): 동일 단말이 짧은 시간에 다수의 EAP-WSC 인증 및 WSC_NACK 반복 관측
WPS_VENDOR_PREFIX = b"\x00\x50\xf2\x04"
WSC_VENDOR_ID = b"\x00\x37\x2a"
WSC_VENDOR_TYPE = b"\x00\x00\x00\x01"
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
WPS_MIN_ATTEMPTS = 4
WPS_SUSPECT_ATTEMPTS = 2
WPS_MIN_NACKS = 3
WPS_EXCHANGE_LIMIT = 200

# ARP Spoofing (S7): IP–MAC 매핑 충돌, 단일 MAC 다중 IP 사칭, 비요청 ARP Reply 반복, MITM TTL 감소
ARP_CONFLICT_MIN_MACS = 2
ARP_UNSOLICITED_MIN = 4
ARP_REQUEST_WINDOW_MS = 5000
ARP_EVENT_LIMIT = 200
_ARP_IGNORED_MACS = {"", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}
_ARP_IGNORED_IPS = {"", "0.0.0.0", "255.255.255.255"}

# RSN AKM suite 식별자
AKM_SAE = b"\x00\x0f\xac\x08"  # WPA3-SAE

# 대시보드 상태 라벨 (dashboard/app.py 와 동일)
STATUS_NORMAL = "정상"
STATUS_SUSPECT = "의심"
STATUS_ATTACK = "공격중"


# ------------------------------------------------------------
# 데이터 모델
# ------------------------------------------------------------

@dataclass
class AccessPoint:
    bssid: str
    ssid_raw: bytes = b""          # 원본 SSID 바이트 (ZWSP 검사용)
    ssid: str = ""                 # 디코딩된 표시 문자열
    ssid_norm: str = ""            # zero-width 제거 후 정규화 이름 (그룹핑 키)
    channel: int | None = None
    enc: str = "UNKNOWN"           # OPEN / WEP / WPA / WPA2 / WPA3
    rssi: int | None = None        # 가장 강한 신호값
    beacon_count: int = 0
    first_seen_ms: int | None = None
    last_seen_ms: int | None = None
    ie_fingerprint: str = ""       # 가변 IE 제외 구조 지문 (Beacon Flood 유사도 분석용)
    # 탐지 신호 (True/False)
    s1_zero_width: bool = False
    s2_twin_bssid: bool = False
    s3_downgrade: bool = False
    s4_beacon_flood: bool = False  # beacon flood 그룹의 일원
    s5_karma: bool = False         # 단일 BSSID 다중 SSID Probe Response (KARMA)
    s6_wps: bool = False           # 동일 송신원 WPS EAP-WSC 반복 시도 / NACK 폭증
    # 부가 정보
    zero_width_found: list = field(default_factory=list)
    twin_of: list = field(default_factory=list)      # 쌍둥이로 지목된 상대 BSSID
    beacon_ssids: set = field(default_factory=set)
    probe_resp_ssids: set = field(default_factory=set)
    unadvertised_probe_ssids: set = field(default_factory=set)
    controlled_probe_ssids: set = field(default_factory=set)
    probe_resp_count: int = 0
    wps_enabled: bool = False
    wps_state: str = ""
    wps_locked: bool = False
    wps_attempts: int = 0
    wps_nacks: int = 0
    wps_max_stage: str = ""
    score: float = 0.0
    status: str = STATUS_NORMAL
    reasons: list = field(default_factory=list)


# ------------------------------------------------------------
# 802.11 요소 파싱 헬퍼
# ------------------------------------------------------------

def iter_elements(pkt):
    """정보 요소를 (ID, value_bytes) 튜플로 순회한다.

    scapy 버전에 따라 RSN/DSSet 등이 별도 하위클래스로 분해되어
    ``.info`` 접근이 달라지므로, 요소 전체를 raw 바이트로 얻어
    TLV(ID/len/value)를 직접 파싱한다. 이러면 버전 무관하게 견고하다.
    """
    elt = pkt.getlayer(Dot11Elt)
    if elt is None:
        return
    blob = bytes(elt)
    i, n = 0, len(blob)
    while i + 2 <= n:
        eid = blob[i]
        length = blob[i + 1]
        value = blob[i + 2:i + 2 + length]
        yield eid, value
        i += 2 + length


def rsn_has_sae(rsn: bytes) -> bool:
    """RSN 정보 요소 바이트를 파싱해 AKM 에 SAE(WPA3)가 있는지 확인."""
    try:
        i = 2                       # version(2)
        i += 4                      # group cipher suite(4)
        pcount = int.from_bytes(rsn[i:i + 2], "little")
        i += 2 + 4 * pcount         # pairwise cipher list
        akm_count = int.from_bytes(rsn[i:i + 2], "little")
        i += 2
        for _ in range(akm_count):
            suite = rsn[i:i + 4]
            i += 4
            if suite == AKM_SAE:
                return True
    except (IndexError, ValueError):
        pass
    return False


def parse_wps_ie(value: bytes) -> dict:
    """WPS Vendor-Specific IE(OUI 00:50:F2 type 04) TLV 속성을 파싱한다."""
    info = {"wps_enabled": True, "wps_state": "Configured", "wps_locked": False}
    blob = value[4:]
    i, n = 0, len(blob)
    while i + 4 <= n:
        attr_type = int.from_bytes(blob[i:i + 2], "big")
        attr_len = int.from_bytes(blob[i + 2:i + 4], "big")
        val = blob[i + 4:i + 4 + attr_len]
        i += 4 + attr_len
        if attr_type == 0x1044 and len(val) >= 1:
            info["wps_state"] = "Configured" if val[0] == 2 else "Not Configured" if val[0] == 1 else "Enabled"
        elif attr_type == 0x1057 and len(val) >= 1:
            info["wps_locked"] = val[0] != 0
    return info


def parse_wps_eap_frame(pkt) -> dict | None:
    """802.11 Data 프레임 내부의 EAPOL/EAP-WSC(WPS) 메시지를 버전 무관하게 파싱한다."""
    dot11 = pkt.getlayer(Dot11)
    if dot11 is None or dot11.type != 2:
        return None
    payload = bytes(dot11.payload)
    snap_marker = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"
    pos = payload.find(snap_marker)
    if pos < 0:
        return None
    eapol = payload[pos + len(snap_marker):]
    # EAPOL header: version(1), type(1), length(2) — type 0 == EAP-Packet
    if len(eapol) < 8 or eapol[1] != 0:
        return None
    eap_len = int.from_bytes(eapol[2:4], "big")
    eap = eapol[4:4 + eap_len] if eap_len > 0 else eapol[4:]
    if len(eap) < 4:
        return None
    eap_code = eap[0]
    if eap_code == 4:
        return {"eap_code": 4, "msg_name": "EAP Failure", "stage": 0, "is_nack": True,
                "is_success": False, "config_error": None, "locked": False}
    if len(eap) < 14:
        return None
    eap_type = eap[4]
    if eap_type != 254:
        return None
    if eap[5:8] != WSC_VENDOR_ID or eap[8:12] != WSC_VENDOR_TYPE:
        return None
    opcode = eap[12]
    flags = eap[13]
    # WSC Flags bit 0x02 (LF): 2-byte Message Length precedes TLV data
    tlv = eap[16:] if (flags & 0x02) else eap[14:]
    msg_name = None
    config_error = None
    locked = False
    i, n = 0, len(tlv)
    while i + 4 <= n:
        attr_type = int.from_bytes(tlv[i:i + 2], "big")
        attr_len = int.from_bytes(tlv[i + 2:i + 4], "big")
        val = tlv[i + 4:i + 4 + attr_len]
        i += 4 + attr_len
        if attr_type == 0x1022 and len(val) >= 1:
            msg_name = WPS_MSG_NAMES.get(val[0])
        elif attr_type == 0x1009 and len(val) >= 2:
            config_error = int.from_bytes(val[:2], "big")
            if config_error == 15:
                locked = True
        elif attr_type == 0x1057 and len(val) >= 1 and val[0] != 0:
            locked = True
    if not msg_name:
        op_names = {1: "WSC_Start", 2: "WSC_ACK", 3: "WSC_NACK", 4: "WSC_MSG", 5: "WSC_DONE"}
        msg_name = op_names.get(opcode, "EAP-WSC")
    return {
        "eap_code": eap_code,
        "eap_type": eap_type,
        "opcode": opcode,
        "msg_name": msg_name,
        "stage": WPS_STAGE_ORDER.get(msg_name, 0),
        "is_nack": msg_name == "WSC_NACK",
        "is_success": msg_name in ("M5", "M6", "M7", "M8", "WSC_DONE"),
        "config_error": config_error,
        "locked": locked,
    }


def parse_beacon_elements(pkt) -> tuple[bytes, int | None, str, str]:
    """802.11 정보 요소를 1회 순회해 (ssid_raw, channel, enc, ie_fingerprint)를 추출한다."""
    ssid_raw = b""
    got_ssid = False
    channel = None
    has_rsn = False
    has_wpa = False
    akm_sae = False
    fp_parts = []

    for eid, value in iter_elements(pkt):
        if eid == 0 and not got_ssid:
            ssid_raw = value
            got_ssid = True
        elif eid == 3 and channel is None and len(value) >= 1:
            channel = value[0]
        elif eid == 48:  # RSN (WPA2/WPA3)
            has_rsn = True
            if rsn_has_sae(value):
                akm_sae = True
        elif eid == 221 and value[:4] == b"\x00\x50\xf2\x01":
            has_wpa = True
        if eid not in _IE_FP_SKIP_IDS:
            fp_parts.append((eid, value))

    layer = pkt.getlayer(Dot11Beacon) or pkt.getlayer(Dot11ProbeResp)
    cap = int(layer.cap) if layer is not None else 0
    if has_rsn:
        enc = "WPA3" if akm_sae else "WPA2"
    elif has_wpa:
        enc = "WPA"
    else:
        enc = "WEP" if bool(cap & 0x10) else "OPEN"

    hasher = hashlib.sha1()
    hasher.update((cap & 0x00FF).to_bytes(2, "little"))
    for eid, value in fp_parts:
        hasher.update(bytes((eid, len(value) & 0xFF)))
        hasher.update(value)
    ie_fp = hasher.hexdigest()[:12]
    return ssid_raw, channel, enc, ie_fp


def detect_encryption(pkt) -> str:
    """beacon/probe response 로부터 암호화 방식을 판별."""
    has_rsn = False
    has_wpa = False
    akm_sae = False

    for eid, value in iter_elements(pkt):
        if eid == 48:  # RSN (WPA2/WPA3)
            has_rsn = True
            if rsn_has_sae(value):
                akm_sae = True
        elif eid == 221:  # Vendor Specific
            # Microsoft OUI(00:50:F2) + type 1 == WPA(1)
            if value[:4] == b"\x00\x50\xf2\x01":
                has_wpa = True

    if has_rsn:
        return "WPA3" if akm_sae else "WPA2"
    if has_wpa:
        return "WPA"

    # RSN/WPA 요소가 없으면 capability 의 Privacy 비트로 WEP/OPEN 구분
    layer = pkt.getlayer(Dot11Beacon) or pkt.getlayer(Dot11ProbeResp)
    cap = int(layer.cap) if layer is not None else 0
    privacy = bool(cap & 0x10)      # bit4 = Privacy
    return "WEP" if privacy else "OPEN"


def extract_ssid(pkt) -> bytes:
    """SSID 정보 요소(ID 0)의 원본 바이트를 반환 (없으면 b'')."""
    for eid, value in iter_elements(pkt):
        if eid == 0:
            return value
    return b""


def extract_channel(pkt):
    """DS Parameter Set(ID 3)에서 채널을 읽는다."""
    for eid, value in iter_elements(pkt):
        if eid == 3 and len(value) >= 1:
            return value[0]
    return None


def extract_rssi(pkt):
    """RadioTap 헤더에서 dBm 신호세기를 읽는다 (없으면 None)."""
    if pkt.haslayer(RadioTap):
        try:
            return int(pkt[RadioTap].dBm_AntSignal)
        except (AttributeError, TypeError, ValueError):
            return None
    return None


def find_zero_width(text: str) -> list:
    """문자열에서 zero-width 문자를 찾아 코드포인트 목록을 반환."""
    return sorted({f"U+{ord(c):04X}" for c in text if ord(c) in ZERO_WIDTH_CODEPOINTS})


def normalize_ssid(text: str) -> str:
    """zero-width 문자와 트레일링 null 을 제거한 정규화 이름."""
    stripped = "".join(c for c in text if ord(c) not in ZERO_WIDTH_CODEPOINTS)
    return stripped.rstrip("\x00").strip()


def nibble_distance(mac_a: str, mac_b: str) -> int:
    """두 MAC 의 16진수 nibble 단위 해밍 거리 (형식 오류면 큰 값)."""
    a = mac_a.replace(":", "").lower()
    b = mac_b.replace(":", "").lower()
    if len(a) != 12 or len(b) != 12:
        return 99
    return sum(1 for x, y in zip(a, b) if x != y)


# ------------------------------------------------------------
# 1단계: pcap 파싱 → AP 인벤토리 구축
# ------------------------------------------------------------

BEACON_WINDOW_SECONDS = 120
BEACON_FRAMES_PER_SECOND = 24
ASSOCIATION_FRAME_LIMIT = 500
ASSOCIATION_LAYERS = {
    0: (Dot11AssoReq, "association_request"),
    1: (Dot11AssoResp, "association_response"),
    2: (Dot11ReassoReq, "reassociation_request"),
    3: (Dot11ReassoResp, "reassociation_response"),
}


def new_arp_timeline() -> dict:
    """ARP/ICMP 오프라인 분석용 누적 구조체를 생성한다."""
    return {
        "arp_packets": 0,
        "arp_requests": 0,
        "arp_replies": 0,
        "unsolicited_replies": 0,
        "mac_mismatches": 0,
        "icmp_packets": 0,
        "ip_macs": {},
        "conflicts": [],
        "multi_ip_macs": [],
        "ttl_anomalies": [],
        "events": [],
        "metrics": {},
        "_raw_ip_macs": {},
        "_raw_mac_ips": {},
        "_raw_requests": [],
        "_raw_icmp_flows": {},
    }


def record_arp_packet(arp_timeline: dict, pkt, frame_idx: int, timestamp_ms: int) -> None:
    """Ethernet/IP/ARP/ICMP 패킷에서 ARP 스푸핑 및 MITM TTL 감소 근거를 누적한다."""
    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        op = int(getattr(arp, "op", 0) or 0)
        psrc = str(getattr(arp, "psrc", "") or "").strip()
        hwsrc = str(getattr(arp, "hwsrc", "") or "").strip().lower()
        pdst = str(getattr(arp, "pdst", "") or "").strip()
        hwdst = str(getattr(arp, "hwdst", "") or "").strip().lower()
        eth_src = str(getattr(pkt[Ether], "src", "") or "").strip().lower() if pkt.haslayer(Ether) else ""

        arp_timeline["arp_packets"] += 1
        unsolicited = False
        mac_mismatch = False

        raw_reqs = arp_timeline.setdefault("_raw_requests", [])
        if op == 1:
            arp_timeline["arp_requests"] += 1
            raw_reqs.append({
                "ts": timestamp_ms,
                "psrc": psrc,
                "pdst": pdst,
                "hwsrc": hwsrc,
            })
            if len(raw_reqs) > 200:
                del raw_reqs[:-200]
        elif op == 2:
            arp_timeline["arp_replies"] += 1
            matched = False
            for req in reversed(raw_reqs):
                dt = timestamp_ms - req["ts"]
                if dt < 0 or dt > ARP_REQUEST_WINDOW_MS:
                    continue
                if req["pdst"] == psrc and (req["psrc"] in _ARP_IGNORED_IPS or req["psrc"] == pdst):
                    matched = True
                    break
            unsolicited = not matched
            if unsolicited:
                arp_timeline["unsolicited_replies"] += 1
            mac_mismatch = bool(eth_src and hwsrc and eth_src != hwsrc)
            if mac_mismatch:
                arp_timeline["mac_mismatches"] += 1

        if op in (1, 2) and psrc not in _ARP_IGNORED_IPS and hwsrc not in _ARP_IGNORED_MACS:
            raw_ip_macs = arp_timeline.setdefault("_raw_ip_macs", {})
            ip_map = raw_ip_macs.setdefault(psrc, {})
            rec = ip_map.get(hwsrc)
            if rec is None:
                rec = {
                    "mac": hwsrc,
                    "first_ms": timestamp_ms,
                    "last_ms": timestamp_ms,
                    "first_frame": frame_idx,
                    "last_frame": frame_idx,
                    "request_count": 0,
                    "reply_count": 0,
                    "unsolicited_count": 0,
                    "mac_mismatch_count": 0,
                }
                ip_map[hwsrc] = rec
            rec["last_ms"] = max(rec["last_ms"], timestamp_ms)
            rec["last_frame"] = frame_idx
            if op == 1:
                rec["request_count"] += 1
            else:
                rec["reply_count"] += 1
                if unsolicited:
                    rec["unsolicited_count"] += 1
                if mac_mismatch:
                    rec["mac_mismatch_count"] += 1

            if op == 2:
                raw_mac_ips = arp_timeline.setdefault("_raw_mac_ips", {})
                mrec = raw_mac_ips.setdefault(hwsrc, {
                    "ips": set(),
                    "unsolicited_ips": set(),
                    "reply_count": 0,
                    "unsolicited_count": 0,
                    "first_frame": frame_idx,
                })
                mrec["ips"].add(psrc)
                mrec["reply_count"] += 1
                if unsolicited:
                    mrec["unsolicited_ips"].add(psrc)
                    mrec["unsolicited_count"] += 1

        if op in (1, 2) and len(arp_timeline["events"]) < ARP_EVENT_LIMIT:
            arp_timeline["events"].append({
                "frame": frame_idx,
                "timestamp_ms": timestamp_ms,
                "kind": "ARP Reply" if op == 2 else "ARP Request",
                "op": op,
                "src_ip": psrc,
                "src_mac": hwsrc.upper(),
                "dst_ip": pdst,
                "dst_mac": hwdst.upper(),
                "eth_src": eth_src.upper(),
                "unsolicited": unsolicited,
                "mac_mismatch": mac_mismatch,
            })
        return

    if pkt.haslayer(IP) and pkt.haslayer(ICMP):
        ip_layer = pkt[IP]
        icmp_layer = pkt[ICMP]
        icmp_type = int(getattr(icmp_layer, "type", -1))
        if icmp_type not in (0, 8):
            return
        arp_timeline["icmp_packets"] += 1
        ttl = int(getattr(ip_layer, "ttl", 0) or 0)
        if ttl <= 0:
            return
        src_ip = str(getattr(ip_layer, "src", "") or "")
        dst_ip = str(getattr(ip_layer, "dst", "") or "")
        if not src_ip or not dst_ip:
            return
        flows = arp_timeline.setdefault("_raw_icmp_flows", {})
        fkey = (src_ip, dst_ip, icmp_type)
        flow = flows.get(fkey)
        if flow is None:
            flows[fkey] = {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "icmp_type": icmp_type,
                "first_ttl": ttl,
                "max_ttl": ttl,
                "min_ttl": ttl,
                "last_ttl": ttl,
                "count": 1,
                "drop_count": 0,
                "first_drop_frame": None,
                "first_drop_ms": None,
            }
            return
        flow["count"] += 1
        flow["last_ttl"] = ttl
        if ttl > flow["max_ttl"]:
            flow["max_ttl"] = ttl
        if ttl < flow["min_ttl"]:
            flow["min_ttl"] = ttl
        if 1 <= (flow["max_ttl"] - ttl) <= 4:
            flow["drop_count"] += 1
            if flow["first_drop_frame"] is None:
                flow["first_drop_frame"] = frame_idx
                flow["first_drop_ms"] = timestamp_ms


def parse_pcap(path: str, beacon_timeline: dict | None = None,
               association_timeline: dict | None = None,
               bin_new_bssids: dict | None = None,
               karma_timeline: dict | None = None,
               wps_timeline: dict | None = None,
               arp_timeline: dict | None = None) -> dict:
    """pcap 을 스트리밍으로 읽어 BSSID 별 AccessPoint 및 Probe/WPS/ARP 상관 정보를 구성."""
    aps: dict[str, AccessPoint] = {}
    seen_beacon_bssids: set[str] = set()
    beacon_first: dict[tuple[str, str], int] = {}
    recent_probes: list[dict] = []
    frame_idx = 0

    with PcapReader(path) as reader:
        for pkt in reader:
            frame_idx += 1
            timestamp_ms = int(pkt.time * 1000)
            if arp_timeline is not None and (pkt.haslayer(ARP) or (pkt.haslayer(IP) and pkt.haslayer(ICMP))):
                record_arp_packet(arp_timeline, pkt, frame_idx, timestamp_ms)
            if not pkt.haslayer(Dot11):
                continue
            dot11 = pkt[Dot11]

            if association_timeline is not None and dot11.type == 0 and dot11.subtype in ASSOCIATION_LAYERS:
                record_association(association_timeline, pkt, dot11)

            if dot11.type == 2 and wps_timeline is not None:
                wps_info = parse_wps_eap_frame(pkt)
                if wps_info is not None:
                    fc_ds = int(dot11.FCfield) & 0x03
                    # ToDS=1,FromDS=0 -> BSSID=addr1, SA=addr2
                    # ToDS=0,FromDS=1 -> DA=addr1, BSSID=addr2
                    if fc_ds == 1:
                        bssid = (dot11.addr1 or "").lower()
                        peer = (dot11.addr2 or "").lower()
                        direction = "단말 → AP"
                    elif fc_ds == 2:
                        bssid = (dot11.addr2 or "").lower()
                        peer = (dot11.addr1 or "").lower()
                        direction = "AP → 단말"
                    else:
                        bssid = (dot11.addr3 or "").lower()
                        a1 = (dot11.addr1 or "").lower()
                        a2 = (dot11.addr2 or "").lower()
                        peer = a2 if a2 and a2 != bssid else a1
                        direction = "AP → 단말" if a2 == bssid else "단말 → AP"
                    if bssid and peer and peer != "ff:ff:ff:ff:ff:ff":
                        ap = aps.get(bssid)
                        if ap is None:
                            ap = AccessPoint(bssid=bssid, wps_enabled=True, wps_state="Configured")
                            aps[bssid] = ap
                        ap.wps_enabled = True
                        if wps_info["locked"]:
                            ap.wps_locked = True
                        wps_timeline["eap_wsc_frames"] += 1
                        if len(wps_timeline["exchanges"]) < WPS_EXCHANGE_LIMIT:
                            wps_timeline["exchanges"].append({
                                "frame": frame_idx,
                                "timestamp_ms": timestamp_ms,
                                "bssid": bssid.upper(),
                                "ssid": ap.ssid_norm or ap.ssid or "",
                                "peer": peer.upper(),
                                "direction": direction,
                                "msg_name": wps_info["msg_name"],
                                "stage": wps_info["stage"],
                                "is_nack": wps_info["is_nack"],
                                "is_success": wps_info["is_success"],
                                "locked": wps_info["locked"],
                                "config_error": wps_info["config_error"],
                            })
                        raw_actors = wps_timeline.setdefault("_raw_actors", {})
                        akey = (peer, bssid)
                        rec = raw_actors.setdefault(akey, {
                            "peer": peer.upper(),
                            "bssid": bssid.upper(),
                            "ssid": ap.ssid_norm or ap.ssid or "",
                            "m1_count": 0, "m2_count": 0, "m3_count": 0, "m4_count": 0,
                            "m5_count": 0, "m6_count": 0, "m7_count": 0, "m8_count": 0,
                            "nack_count": 0, "done_count": 0, "eap_fail_count": 0, "eap_wsc_count": 0,
                            "max_stage": "", "max_stage_num": 0, "stages_seen": [],
                            "first_half_cracked": False, "pin_cracked": False, "lockout_seen": False,
                            "first": timestamp_ms, "last": timestamp_ms,
                        })
                        rec["last"] = max(rec["last"], timestamp_ms)
                        rec["first"] = min(rec["first"], timestamp_ms)
                        if not rec["ssid"] and (ap.ssid_norm or ap.ssid):
                            rec["ssid"] = ap.ssid_norm or ap.ssid
                        rec["eap_wsc_count"] += 1
                        mn = wps_info["msg_name"]
                        if wps_info["stage"] > rec["max_stage_num"]:
                            rec["max_stage_num"] = wps_info["stage"]
                            rec["max_stage"] = mn
                        if mn in WPS_STAGE_ORDER and mn not in rec["stages_seen"]:
                            rec["stages_seen"].append(mn)
                        cmap = {
                            "M1": "m1_count", "M2": "m2_count", "M2D": "m2_count",
                            "M3": "m3_count", "M4": "m4_count", "M5": "m5_count",
                            "M6": "m6_count", "M7": "m7_count", "M8": "m8_count",
                            "WSC_NACK": "nack_count", "WSC_DONE": "done_count",
                            "EAP Failure": "eap_fail_count",
                        }
                        if mn in cmap:
                            rec[cmap[mn]] += 1
                        if mn in ("M5", "M6"):
                            rec["first_half_cracked"] = True
                        if mn in ("M7", "M8", "WSC_DONE"):
                            rec["first_half_cracked"] = True
                            rec["pin_cracked"] = True
                        if wps_info["locked"]:
                            rec["lockout_seen"] = True
                continue

            if pkt.haslayer(Dot11ProbeReq):
                ssid_raw = extract_ssid(pkt)
                ssid_norm = normalize_ssid(ssid_raw.decode("utf-8", errors="replace")) if ssid_raw else ""
                client = (dot11.addr2 or "").lower()
                if ssid_norm and client:
                    probe_entry = {
                        "frame": frame_idx,
                        "timestamp_ms": timestamp_ms,
                        "client": client,
                        "ssid": ssid_norm,
                        "is_controlled": ssid_norm.startswith(KARMA_PROBE_TEST_PREFIX),
                    }
                    recent_probes.append(probe_entry)
                    if len(recent_probes) > 200:
                        recent_probes.pop(0)
                    if karma_timeline is not None:
                        karma_timeline["directed_probes"] += 1
                        if not probe_entry["is_controlled"]:
                            exposed = karma_timeline["exposed_ssids"]
                            if ssid_norm not in exposed and len(exposed) < 64:
                                exposed.append(ssid_norm)
                        else:
                            ctrl_list = karma_timeline["controlled_ssids"]
                            if ssid_norm not in ctrl_list and len(ctrl_list) < 32:
                                ctrl_list.append(ssid_norm)
                        if len(karma_timeline["pairs"]) < KARMA_PAIR_LIMIT:
                            karma_timeline["pairs"].append({
                                "req_frame": frame_idx,
                                "req_time_ms": timestamp_ms,
                                "client": client.upper(),
                                "ssid": ssid_norm,
                                "is_controlled": probe_entry["is_controlled"],
                                "resp_frame": None,
                                "resp_time_ms": None,
                                "bssid": None,
                                "latency_ms": None,
                                "unadvertised": False,
                            })
                continue

            if not (pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11ProbeResp)):
                continue

            bssid = dot11.addr3
            if bssid is None:
                continue
            bssid = bssid.lower()

            ap = aps.get(bssid)
            if ap is None:
                ap = AccessPoint(bssid=bssid)
                aps[bssid] = ap

            ap.beacon_count += 1
            ap.first_seen_ms = min(ap.first_seen_ms, timestamp_ms) if ap.first_seen_ms is not None else timestamp_ms
            ap.last_seen_ms = max(ap.last_seen_ms, timestamp_ms) if ap.last_seen_ms is not None else timestamp_ms

            ssid_raw, channel, enc, ie_fp = parse_beacon_elements(pkt)
            frame_ssid = ssid_raw.decode("utf-8", errors="replace") if ssid_raw else ""
            frame_ssid_norm = normalize_ssid(frame_ssid) if frame_ssid else ""
            if ssid_raw and not ap.ssid_raw:
                ap.ssid_raw = ssid_raw
                ap.ssid = frame_ssid
                ap.ssid_norm = frame_ssid_norm

            if ap.channel is None and channel is not None:
                ap.channel = channel
            if not ap.ie_fingerprint and ie_fp:
                ap.ie_fingerprint = ie_fp

            for eid, val in iter_elements(pkt):
                if eid == 221 and val[:4] == WPS_VENDOR_PREFIX:
                    wps_ie = parse_wps_ie(val)
                    was_locked = ap.wps_locked
                    ap.wps_enabled = True
                    ap.wps_state = wps_ie["wps_state"]
                    ap.wps_locked = wps_ie["wps_locked"]
                    if wps_timeline is not None and ap.wps_locked and not was_locked:
                        if len(wps_timeline["exchanges"]) < WPS_EXCHANGE_LIMIT:
                            wps_timeline["exchanges"].append({
                                "frame": frame_idx,
                                "timestamp_ms": timestamp_ms,
                                "bssid": bssid.upper(),
                                "ssid": ap.ssid_norm or ap.ssid or "",
                                "peer": "AP Beacon",
                                "direction": "AP → Broadcast",
                                "msg_name": "WPS_LOCKED",
                                "stage": 0,
                                "is_nack": False,
                                "is_success": False,
                                "locked": True,
                                "config_error": None,
                            })
                    break

            if pkt.haslayer(Dot11Beacon):
                if frame_ssid_norm:
                    ap.beacon_ssids.add(frame_ssid_norm)
                    beacon_first.setdefault((bssid, frame_ssid_norm), timestamp_ms)
                if beacon_timeline is not None:
                    is_new_beacon_bssid = bssid not in seen_beacon_bssids
                    if is_new_beacon_bssid:
                        seen_beacon_bssids.add(bssid)
                    record_beacon(
                        beacon_timeline, pkt, bssid, ssid_raw,
                        channel if channel is not None else ap.channel,
                        is_new_bssid=is_new_beacon_bssid,
                        bin_new_bssids=bin_new_bssids,
                    )
            elif pkt.haslayer(Dot11ProbeResp):
                ap.probe_resp_count += 1
                if frame_ssid_norm:
                    ap.probe_resp_ssids.add(frame_ssid_norm)
                    dst = (dot11.addr1 or "").lower()
                    matched = None
                    for cand in reversed(recent_probes):
                        dt = timestamp_ms - cand["timestamp_ms"]
                        if dt < 0 or dt > KARMA_PAIR_WINDOW_MS:
                            continue
                        if cand["ssid"] != frame_ssid_norm:
                            continue
                        if cand["client"] == dst or not dst or dst == "ff:ff:ff:ff:ff:ff":
                            matched = cand
                            break
                    if matched is None:
                        for cand in reversed(recent_probes):
                            dt = timestamp_ms - cand["timestamp_ms"]
                            if 0 <= dt <= KARMA_PAIR_WINDOW_MS and cand["ssid"] == frame_ssid_norm:
                                matched = cand
                                break
                    ref_ts = matched["timestamp_ms"] if matched is not None else timestamp_ms
                    first_b = beacon_first.get((bssid, frame_ssid_norm))
                    unadvertised = first_b is None or first_b > ref_ts
                    if unadvertised:
                        ap.unadvertised_probe_ssids.add(frame_ssid_norm)
                    if frame_ssid_norm.startswith(KARMA_PROBE_TEST_PREFIX):
                        ap.controlled_probe_ssids.add(frame_ssid_norm)
                    if karma_timeline is not None:
                        karma_timeline["probe_responses"] += 1
                        latency_ms = max(0, timestamp_ms - matched["timestamp_ms"]) if matched is not None else None
                        updated_existing = False
                        if matched is not None:
                            for pair in reversed(karma_timeline["pairs"]):
                                if pair["req_frame"] == matched["frame"] and pair["resp_frame"] is None:
                                    pair["resp_frame"] = frame_idx
                                    pair["resp_time_ms"] = timestamp_ms
                                    pair["bssid"] = bssid.upper()
                                    pair["latency_ms"] = latency_ms
                                    pair["unadvertised"] = unadvertised
                                    updated_existing = True
                                    break
                        if not updated_existing and len(karma_timeline["pairs"]) < KARMA_PAIR_LIMIT:
                            karma_timeline["pairs"].append({
                                "req_frame": matched["frame"] if matched else None,
                                "req_time_ms": matched["timestamp_ms"] if matched else timestamp_ms,
                                "client": (dst or (matched["client"] if matched else "")).upper() or "—",
                                "ssid": frame_ssid_norm,
                                "is_controlled": frame_ssid_norm.startswith(KARMA_PROBE_TEST_PREFIX),
                                "resp_frame": frame_idx,
                                "resp_time_ms": timestamp_ms,
                                "bssid": bssid.upper(),
                                "latency_ms": latency_ms,
                                "unadvertised": unadvertised,
                            })

            # 암호화가 확정(비 UNKNOWN)이면 갱신. OPEN 오탐을 줄이려 한 번이라도
            # 암호화 요소가 잡히면 그 값을 우선한다.
            if ap.enc == "UNKNOWN" or (ap.enc == "OPEN" and enc != "OPEN"):
                ap.enc = enc

            rssi = extract_rssi(pkt)
            if rssi is not None and (ap.rssi is None or rssi > ap.rssi):
                ap.rssi = rssi

    return aps


def record_beacon(timeline, pkt, bssid, ssid_raw, channel, *,
                  is_new_bssid: bool = False, bin_new_bssids: dict | None = None):
    timestamp_ms = int(pkt.time * 1000)
    start_ms = timeline.setdefault("start_ms", timestamp_ms)
    second = (timestamp_ms - start_ms) // 1000
    if not 0 <= second < BEACON_WINDOW_SECONDS:
        timeline["outside_window"] += 1
        return

    bins = timeline["bins"]
    while len(bins) <= second:
        bins.append({"count": 0, "new_bssids": 0, "frames": []})
    bucket = bins[second]
    bucket["count"] += 1
    if is_new_bssid:
        bucket["new_bssids"] += 1
        if bin_new_bssids is not None:
            bin_new_bssids.setdefault(second, set()).add(bssid)
    if len(bucket["frames"]) < BEACON_FRAMES_PER_SECOND:
        bucket["frames"].append({
            "timestamp_ms": timestamp_ms,
            "ssid": ssid_raw.decode("utf-8", errors="replace"),
            "source": pkt[Dot11].addr2,
            "bssid": bssid,
            "channel": channel,
        })


def compute_beacon_metrics(aps: dict, beacon_timeline: dict | None) -> dict:
    """Beacon 타임라인과 AP 인벤토리에서 핵심 지표(PPS, 신규 BSSID, IE 일치율)를 집계."""
    bins = (beacon_timeline or {}).get("bins") or []
    counts = [b.get("count", 0) for b in bins]
    new_counts = [b.get("new_bssids", 0) for b in bins]
    total_in_window = sum(counts)
    total_beacons = total_in_window + int((beacon_timeline or {}).get("outside_window", 0))
    fp_counts = Counter(ap.ie_fingerprint for ap in aps.values() if ap.ie_fingerprint)
    dominant_count = fp_counts.most_common(1)[0][1] if fp_counts else 0
    dominant_ratio = round(dominant_count / len(aps), 3) if aps else 0.0
    return {
        "total_beacons": total_beacons,
        "unique_bssids": len(aps),
        "peak_pps": max(counts, default=0),
        "avg_pps": round(total_in_window / len(bins), 1) if bins else 0.0,
        "peak_new_bssids": max(new_counts, default=0),
        "ie_dominant_count": dominant_count,
        "ie_dominant_ratio": dominant_ratio,
    }


def record_association(timeline, pkt, dot11):
    layer_type, event = ASSOCIATION_LAYERS[dot11.subtype]
    layer = pkt.getlayer(layer_type)
    is_response = dot11.subtype in (1, 3)
    client = dot11.addr1 if is_response else dot11.addr2
    if layer is None or not client or not dot11.addr3:
        return

    frames = timeline["frames"]
    if len(frames) >= ASSOCIATION_FRAME_LIMIT:
        timeline["omitted"] += 1
        return

    frames.append({
        "timestamp_ms": int(pkt.time * 1000),
        "event": event,
        "client": client.upper(),
        "bssid": dot11.addr3.upper(),
        "status": int(layer.status) if is_response else None,
    })


# ------------------------------------------------------------
# 2단계: 탐지 신호 적용
# ------------------------------------------------------------

def apply_signals(aps: dict) -> None:
    """AP 인벤토리에 S1/S2/S3 신호를 채운다."""
    # 정규화 이름(빈 이름=히든 SSID 제외)으로 그룹핑
    groups: dict[str, list] = defaultdict(list)
    for ap in aps.values():
        if ap.ssid_norm:
            groups[ap.ssid_norm].append(ap)

    for ap in aps.values():
        # --- S1: zero-width 문자 ---
        zw = find_zero_width(ap.ssid)
        if zw:
            ap.s1_zero_width = True
            ap.zero_width_found = zw
            ap.reasons.append(f"S1: zero-width character(s) in ESSID: {', '.join(zw)}")

    for name, members in groups.items():
        if len(members) < 2:
            continue

        # 그룹 내 암호화된 AP 존재 여부 (S3 판정 기준)
        encrypted = [m for m in members if m.enc not in ("OPEN", "UNKNOWN")]

        for ap in members:
            # --- S2: 한 nibble 만 다른 쌍둥이 BSSID ---
            for other in members:
                if other is ap:
                    continue
                if nibble_distance(ap.bssid, other.bssid) == 1:
                    ap.s2_twin_bssid = True
                    if other.bssid not in ap.twin_of:
                        ap.twin_of.append(other.bssid)
            if ap.s2_twin_bssid and ap.twin_of:
                ap.reasons.append(
                    f"S2: twin BSSID detected ({', '.join(ap.twin_of)}) — 1 nibble difference"
                )

            # --- S3: 암호화 다운그레이드 (같은 이름의 암호화 AP 가 있는데 본인은 OPEN) ---
            if ap.enc == "OPEN" and encrypted:
                ap.s3_downgrade = True
                peers = ", ".join(f"{e.bssid}={e.enc}" for e in encrypted)
                ap.reasons.append(f"S3: encryption downgrade on same ESSID (OPEN vs {peers})")


# ------------------------------------------------------------
# 3단계: 상관 점수화 → 상태 판정
# ------------------------------------------------------------

def score_aps(aps: dict) -> None:
    for ap in aps.values():
        ap.score = round(
            WEIGHT_S1 * ap.s1_zero_width
            + WEIGHT_S2 * ap.s2_twin_bssid
            + WEIGHT_S3 * ap.s3_downgrade,
            3,
        )

        # ZWSP(S1)는 사실상 지문 → 단독으로도 최고 등급으로 승격
        if ap.s1_zero_width or ap.score >= SCORE_HIGH:
            ap.status = STATUS_ATTACK
        elif ap.score >= SCORE_MEDIUM:
            ap.status = STATUS_SUSPECT
        else:
            ap.status = STATUS_NORMAL


# ------------------------------------------------------------
# 출력
# ------------------------------------------------------------

def to_dashboard_rows(aps: dict) -> list:
    """dashboard/app.py 의 AP_ROWS 스키마와 호환되는 행 목록."""
    rows = []
    for ap in sorted(aps.values(), key=lambda a: (-a.score, a.ssid_norm)):
        duration_s = (
            (ap.last_seen_ms - ap.first_seen_ms) / 1000.0
            if ap.first_seen_ms is not None and ap.last_seen_ms is not None
            else 0.0
        )
        pkt_rate = round(ap.beacon_count / duration_s, 2) if duration_s >= 1.0 else ap.beacon_count
        rows.append({
            # dashboard/app.py 가 쓰는 필드
            "ssid": ap.ssid_norm or ap.ssid or "<hidden>",
            "bssid": ap.bssid.upper(),
            "channel": ap.channel,
            "rssi": ap.rssi,
            "enc": ap.enc,
            "status": ap.status,
            "pkt_rate": pkt_rate,
            "beacon_count": ap.beacon_count,
            "first_seen_ms": ap.first_seen_ms,
            "last_seen_ms": ap.last_seen_ms,
            # 분석 부가 정보 (대시보드는 무시 가능)
            "score": ap.score,
            "signals": {
                "S1_zero_width": ap.s1_zero_width,
                "S2_twin_bssid": ap.s2_twin_bssid,
                "S3_downgrade": ap.s3_downgrade,
                "S4_beacon_flood": ap.s4_beacon_flood,
                "S5_karma": ap.s5_karma,
                "S6_wps": ap.s6_wps,
            },
            "wps_enabled": ap.wps_enabled,
            "wps_locked": ap.wps_locked,
            "responded_ssids": sorted(ap.probe_resp_ssids),
            "ssid_raw_hex": ap.ssid_raw.hex(),
            "reasons": ap.reasons,
        })
    return rows


def build_findings(aps: dict) -> list:
    """상태가 정상이 아닌 AP 를 Evil Twin finding 으로 정리."""
    findings = []
    for ap in aps.values():
        if ap.status == STATUS_NORMAL:
            continue
        # beacon flood / karma / wps 로만 걸린 AP 는 별도 집계 finding 으로 처리하므로 여기선 제외
        if (ap.s4_beacon_flood or ap.s5_karma or ap.s6_wps) and not (
                ap.s1_zero_width or ap.s2_twin_bssid or ap.s3_downgrade):
            continue
        severity = "HIGH" if ap.status == STATUS_ATTACK else "MEDIUM"
        findings.append({
            "type": "Evil Twin",
            "severity": severity,
            "ssid": ap.ssid_norm or ap.ssid,
            "suspect_bssid": ap.bssid.upper(),
            "legit_bssid": [b.upper() for b in ap.twin_of],
            "channel": ap.channel,
            "enc": ap.enc,
            "score": ap.score,
            "reasons": ap.reasons,
        })
    findings.sort(key=lambda f: (f["severity"] != "HIGH", -f["score"]))
    return findings


def ssid_base(name: str):
    """SSID 에서 뒤쪽 숫자 접미사를 떼어 base 이름을 돌려준다.
    숫자로 끝나지 않으면(=번호형 SSID 가 아니면) None."""
    if not name:
        return None
    m = _SSID_TRAILING_NUM.match(name)
    if not m:
        return None
    base = m.group(1).strip()
    return base or None


def detect_beacon_flood(aps: dict, beacon_timeline: dict | None = None,
                        bin_new_bssids: dict | None = None) -> list:
    """Beacon Flood 패턴을 탐지한다.
    1) 고정 base 이름 + 숫자 SSID 가 여러 BSSID 로 대량 관측 (기존 S4)
    2) 비숫자/랜덤 SSID라도 1초 내 신규 BSSID 급증 + PPS 급증/동일 IE 지문 집중 관측"""
    groups: dict[str, list] = defaultdict(list)
    for ap in aps.values():
        base = ssid_base(ap.ssid_norm)
        if base:
            groups[base].append(ap)

    findings = []
    matched_bssids: set[str] = set()
    for base, members in groups.items():
        bssids = {m.bssid for m in members}
        if len(bssids) < BEACON_FLOOD_MIN:
            continue
        count = len(bssids)
        matched_bssids.update(bssids)
        for m in members:
            m.s4_beacon_flood = True
            m.status = STATUS_ATTACK
            if m.score < 0.7:
                m.score = 0.7
            m.reasons.append(f"S4: beacon flood group '{base}*' ({count} BSSIDs)")
        channels = sorted({m.channel for m in members if m.channel is not None})
        samples = sorted(m.ssid_norm for m in members)[:5]
        findings.append({
            "type": "Beacon Flood",
            "pattern": "numeric-ssid-group",
            "severity": "HIGH",
            "ssid": f"{base}* ({count}개)",
            "suspect_bssid": sorted(b.upper() for b in bssids)[0],
            "legit_bssid": [],
            "channel": channels[0] if channels else None,
            "enc": "-",
            "score": round(min(1.0, count / 20.0 + 0.5), 3),
            "count": count,
            "base": base,
            "channels": channels,
            "samples": samples,
            "reasons": [
                f"동일 base 이름 '{base}' 의 숫자형 SSID 가 서로 다른 BSSID {count}개로 "
                f"관측됨 (임계값 {BEACON_FLOOD_MIN}) — beacon flood 로 판단",
                f"예시 SSID: {', '.join(samples)}",
            ],
        })

    # 2) 비숫자/랜덤 SSID 급증 패턴 (신규 BSSID 집중 + PPS 급증 / IE 지문 일치)
    if beacon_timeline and bin_new_bssids:
        bins = beacon_timeline.get("bins") or []
        burst_bssids: set[str] = set()
        burst_seconds: list[int] = []
        peak_burst_pps = 0
        peak_burst_new = 0
        peak_ie_ratio = 0.0
        for sec, bssid_set in sorted(bin_new_bssids.items()):
            if sec >= len(bins):
                continue
            unmatched = [aps[b] for b in bssid_set if b in aps and b not in matched_bssids]
            if len(unmatched) < BEACON_NEW_BSSID_PER_SEC_MIN:
                continue
            pps = bins[sec].get("count", 0)
            fp_counts = Counter(ap.ie_fingerprint for ap in unmatched if ap.ie_fingerprint)
            dom_fp, dom_cnt = fp_counts.most_common(1)[0] if fp_counts else ("", 0)
            ie_ratio = (dom_cnt / len(unmatched)) if unmatched else 0.0
            # 0초(캡처 시작 직후)는 기존 정상 AP들이 처음 관측되므로 높은 PPS와 IE 일치를 모두 요구해 오탐 방지
            if sec == 0:
                triggered = pps >= BEACON_BURST_PPS_MIN and ie_ratio >= BEACON_IE_SIMILARITY_MIN
            else:
                triggered = pps >= BEACON_BURST_PPS_MIN or ie_ratio >= BEACON_IE_SIMILARITY_MIN
            if triggered:
                burst_seconds.append(sec)
                peak_burst_pps = max(peak_burst_pps, pps)
                peak_burst_new = max(peak_burst_new, len(unmatched))
                peak_ie_ratio = max(peak_ie_ratio, ie_ratio)
                # IE 일치가 높으면 동일 지문 그룹만 정밀 선별(정상 AP 혼입 방지)
                if ie_ratio >= BEACON_IE_SIMILARITY_MIN and dom_fp:
                    burst_bssids.update(ap.bssid for ap in unmatched if ap.ie_fingerprint == dom_fp)
                else:
                    burst_bssids.update(ap.bssid for ap in unmatched)

        if len(burst_bssids) >= BEACON_FLOOD_MIN:
            members = [aps[b] for b in burst_bssids if b in aps]
            count = len(members)
            for m in members:
                m.s4_beacon_flood = True
                m.status = STATUS_ATTACK
                if m.score < 0.7:
                    m.score = 0.7
                m.reasons.append(
                    f"S4-burst: 신규 BSSID 급증 구간({burst_seconds[0]}–{burst_seconds[-1] + 1}초, "
                    f"최대 {peak_burst_new} BSSID/초, IE 일치 {round(peak_ie_ratio * 100)}%)"
                )
            channels = sorted({m.channel for m in members if m.channel is not None})
            samples = sorted({m.ssid_norm or m.ssid or "<hidden>" for m in members})[:5]
            findings.append({
                "type": "Beacon Flood",
                "pattern": "burst-new-bssid",
                "severity": "HIGH",
                "ssid": f"(비숫자·랜덤 SSID {count}개)",
                "suspect_bssid": sorted(b.upper() for b in burst_bssids)[0],
                "legit_bssid": [],
                "channel": channels[0] if channels else None,
                "enc": "-",
                "score": round(min(1.0, count / 20.0 + 0.5), 3),
                "count": count,
                "base": "",
                "channels": channels,
                "samples": samples,
                "burst_seconds": burst_seconds,
                "peak_pps": peak_burst_pps,
                "peak_new_bssids": peak_burst_new,
                "ie_similarity": round(peak_ie_ratio, 3),
                "reasons": [
                    f"{burst_seconds[0]}–{burst_seconds[-1] + 1}초 구간에서 신규 BSSID 급증 "
                    f"(최대 {peak_burst_new}개/초, 최대 {peak_burst_pps} PPS, IE 일치 {round(peak_ie_ratio * 100)}%) — "
                    f"비숫자·랜덤 SSID Beacon Flood 의심",
                    f"예시 SSID: {', '.join(samples)}",
                ],
            })

    findings.sort(key=lambda f: -f["count"])
    return findings


def detect_karma(aps: dict, karma_timeline: dict | None = None) -> list:
    """KARMA (S5) 패턴을 탐지한다.
    1) 단일 BSSID가 서로 다른 N개(기본 3개) 이상의 SSID Probe Request에 반복 응답
    2) 단일 BSSID가 통제(존재하지 않는 무작위) Probe SSID에 거짓 응답
    3) 단일 BSSID가 사전 Beacon 광고 없이 2개 이상 서로 다른 SSID에 응답(의심)"""
    findings = []
    responders_summary = []

    for ap in aps.values():
        if not ap.probe_resp_ssids:
            continue
        responded = sorted(ap.probe_resp_ssids)
        unadv = sorted(ap.unadvertised_probe_ssids)
        ctrl = sorted(ap.controlled_probe_ssids)
        beaconed = sorted(ap.beacon_ssids)

        is_high = len(responded) >= KARMA_MIN_SSIDS or len(ctrl) >= 1
        is_medium = not is_high and len(responded) >= KARMA_SUSPECT_MIN_SSIDS and len(unadv) >= 1
        verdict = "attack" if is_high else ("suspect" if is_medium else "normal")

        responders_summary.append({
            "bssid": ap.bssid.upper(),
            "channel": ap.channel,
            "rssi": ap.rssi,
            "enc": ap.enc,
            "beacon_ssids": beaconed,
            "responded_ssids": responded,
            "unadvertised_ssids": unadv,
            "controlled_hits": ctrl,
            "probe_resp_count": ap.probe_resp_count,
            "verdict": verdict,
        })

        if not (is_high or is_medium):
            continue

        ap.s5_karma = True
        if is_high:
            ap.status = STATUS_ATTACK
            score = round(min(1.0, 0.55 + 0.1 * len(responded) + (0.2 if ctrl else 0.0)), 3)
            if ap.score < score:
                ap.score = score
        else:
            if ap.status == STATUS_NORMAL:
                ap.status = STATUS_SUSPECT
            score = 0.45
            if ap.score < score:
                ap.score = score

        reasons = [
            f"S5: 단일 BSSID({ap.bssid.upper()})가 서로 다른 {len(responded)}개 SSID Probe Request에 응답함 "
            f"(예시: {', '.join(responded[:5])})"
        ]
        if unadv:
            reasons.append(
                f"사전 Beacon 광고 없이 Probe Response로 응답한 SSID {len(unadv)}개: {', '.join(unadv[:5])}"
            )
        if ctrl:
            reasons.append(
                f"통제 Probe(존재하지 않는 테스트 SSID) {len(ctrl)}건에 거짓 응답함: {', '.join(ctrl[:3])}"
            )
        ap.reasons.extend(reasons)

        findings.append({
            "type": "KARMA",
            "pattern": "multi-ssid-probe-response",
            "severity": "HIGH" if is_high else "MEDIUM",
            "ssid": f"{responded[0]} 외 {len(responded) - 1}개" if len(responded) > 1 else responded[0],
            "suspect_bssid": ap.bssid.upper(),
            "legit_bssid": [],
            "channel": ap.channel,
            "enc": ap.enc,
            "score": score,
            "count": len(responded),
            "responded_ssids": responded,
            "unadvertised_ssids": unadv,
            "controlled_hits": ctrl,
            "reasons": reasons,
        })

    responders_summary.sort(key=lambda r: (-len(r["responded_ssids"]), -r["probe_resp_count"]))
    if karma_timeline is not None:
        karma_timeline["responders"] = responders_summary
        karma_timeline["metrics"] = {
            "directed_probes": karma_timeline.get("directed_probes", 0),
            "probe_responses": karma_timeline.get("probe_responses", 0),
            "unique_probed_ssids": len(karma_timeline.get("exposed_ssids") or []),
            "suspect_bssids": sum(1 for r in responders_summary if r["verdict"] != "normal"),
            "max_ssids_per_bssid": max((len(r["responded_ssids"]) for r in responders_summary), default=0),
            "controlled_sent": len(karma_timeline.get("controlled_ssids") or []),
            "controlled_responded": len({s for r in responders_summary for s in r["controlled_hits"]}),
        }

    findings.sort(key=lambda f: (f["severity"] != "HIGH", -f["count"]))
    return findings


def detect_wps(aps: dict, wps_timeline: dict | None = None) -> list:
    """WPS PIN 반복 시도 및 WSC_NACK 폭증(S6) 패턴을 탐지한다.
    1) 동일 송신원이 단일 AP에 대해 EAP-WSC 인증을 4회 이상 또는 WSC_NACK 3회 이상 반복 (HIGH)
    2) M5/M6(앞 4자리 통과) 또는 M7/M8/WSC_DONE 도달과 다회 실패가 함께 관측 (HIGH)
    3) 2회 이상 반복 시도/실패 관측 (MEDIUM)"""
    findings = []
    raw_actors = (wps_timeline or {}).pop("_raw_actors", {})
    actors_summary = []

    for (_, bssid), rec in raw_actors.items():
        ap = aps.get(bssid)
        attempts = max(rec["m1_count"], rec["m4_count"], rec["nack_count"], rec["eap_fail_count"])
        nacks = rec["nack_count"] + rec["eap_fail_count"]
        dur_s = max(1.0, (rec["last"] - rec["first"]) / 1000.0)
        rate_min = round((attempts / dur_s) * 60.0, 1) if attempts else 0.0
        lockout_seen = bool(rec["lockout_seen"] or (ap and ap.wps_locked))
        is_high = (
            nacks >= WPS_MIN_NACKS
            or attempts >= WPS_MIN_ATTEMPTS
            or (rec["first_half_cracked"] and nacks >= 1)
            or (rec["pin_cracked"] and nacks >= 1)
            or (lockout_seen and attempts >= 2)
        )
        is_medium = not is_high and (attempts >= WPS_SUSPECT_ATTEMPTS or nacks >= 2)
        verdict = "attack" if is_high else ("suspect" if is_medium else "normal")
        ssid = (ap.ssid_norm or ap.ssid) if ap else rec["ssid"]

        actor_row = {
            **rec,
            "ssid": ssid,
            "attempts": attempts,
            "rate_per_min": rate_min,
            "lockout_seen": lockout_seen,
            "verdict": verdict,
        }
        actors_summary.append(actor_row)

        if ap is not None:
            ap.wps_attempts = max(ap.wps_attempts, attempts)
            ap.wps_nacks = max(ap.wps_nacks, nacks)
            if rec["max_stage"]:
                ap.wps_max_stage = rec["max_stage"]

        if not (is_high or is_medium):
            continue

        score = (
            round(min(1.0, 0.55 + 0.06 * attempts + (0.15 if rec["pin_cracked"] else 0.0) + (0.1 if lockout_seen else 0.0)), 3)
            if is_high else 0.45
        )
        reasons = [
            f"S6: 동일 단말({rec['peer']})이 AP({rec['bssid']})에 WPS PIN 인증 {attempts}회 시도 "
            f"(WSC_NACK/실패 {nacks}회 · 분당 {rate_min}회)"
        ]
        if rec["first_half_cracked"]:
            reasons.append("M5/M6 진행 관측 — 8자리 PIN 앞 4자리 검증 통과 징후")
        if rec["pin_cracked"]:
            reasons.append("M7/M8/WSC_DONE 도달 관측 — 유효 PIN 확인 및 WPA PSK 전달 가능성")
        if lockout_seen:
            reasons.append("AP WPS 잠금(AP Setup Locked = 1) 전환 관측")

        if ap is not None:
            ap.s6_wps = True
            if is_high:
                ap.status = STATUS_ATTACK
            elif ap.status == STATUS_NORMAL:
                ap.status = STATUS_SUSPECT
            if ap.score < score:
                ap.score = score
            ap.reasons.extend(reasons)

        findings.append({
            "type": "WPS Attack",
            "pattern": "wps-pin-bruteforce",
            "severity": "HIGH" if is_high else "MEDIUM",
            "ssid": ssid or "<hidden>",
            "suspect_bssid": rec["bssid"],
            "attacker_mac": rec["peer"],
            "legit_bssid": [],
            "channel": ap.channel if ap else None,
            "enc": ap.enc if ap else "WPA2",
            "score": score,
            "count": attempts,
            "attempts": attempts,
            "nacks": nacks,
            "max_stage": rec["max_stage"] or "—",
            "first_half_cracked": rec["first_half_cracked"],
            "pin_cracked": rec["pin_cracked"],
            "lockout_seen": lockout_seen,
            "reasons": reasons,
        })

    actors_summary.sort(key=lambda a: (-a["attempts"], -a["nack_count"]))
    wps_aps = [
        {
            "bssid": ap.bssid.upper(),
            "ssid": ap.ssid_norm or ap.ssid or "<hidden>",
            "channel": ap.channel,
            "rssi": ap.rssi,
            "security": ap.enc,
            "wps_enabled": True,
            "wps_state": ap.wps_state or "Configured",
            "wps_locked": ap.wps_locked,
            "count": ap.beacon_count,
        }
        for ap in aps.values() if ap.wps_enabled
    ]
    if wps_timeline is not None:
        wps_timeline["actors"] = actors_summary
        wps_timeline["wps_aps"] = wps_aps
        max_actor = max(actors_summary, key=lambda a: a["max_stage_num"], default=None)
        wps_timeline["metrics"] = {
            "wps_ap_count": len(wps_aps),
            "eap_wsc_frames": wps_timeline.get("eap_wsc_frames", 0),
            "total_attempts": sum(a["attempts"] for a in actors_summary),
            "total_nacks": sum(a["nack_count"] + a["eap_fail_count"] for a in actors_summary),
            "suspect_actors": sum(1 for a in actors_summary if a["verdict"] != "normal"),
            "max_stage": max_actor["max_stage"] if max_actor and max_actor["max_stage_num"] > 0 else "미관측",
            "lockout_detected": any(ap["wps_locked"] for ap in wps_aps) or any(a["lockout_seen"] for a in actors_summary),
            "first_half_cracked": any(a["first_half_cracked"] for a in actors_summary),
            "pin_cracked": any(a["pin_cracked"] for a in actors_summary),
        }

    findings.sort(key=lambda f: (f["severity"] != "HIGH", -f["attempts"]))
    return findings


def detect_arp_spoofing(arp_timeline: dict | None = None) -> list:
    """ARP 스푸핑(S7) 패턴을 오프라인 PCAP에서 탐지한다.
    1) 동일 IP에 2개 이상 서로 다른 MAC 매핑 충돌 (S7-conflict)
    2) 단일 MAC이 2개 이상 서로 다른 IP를 비요청 ARP Reply로 사칭 (S7-multi-ip)
    3) 사전 ARP Request 없이 반복 주입되는 비요청 ARP Reply 폭증 (S7-unsolicited)
    4) Ethernet 송신 MAC과 ARP Sender MAC 불일치(S7-mac-mismatch) 및 MITM ICMP TTL 감소(S7-ttl-drop)"""
    if not arp_timeline:
        return []

    raw_ip_macs = arp_timeline.pop("_raw_ip_macs", {})
    raw_mac_ips = arp_timeline.pop("_raw_mac_ips", {})
    arp_timeline.pop("_raw_requests", None)
    raw_icmp_flows = arp_timeline.pop("_raw_icmp_flows", {})

    # 직렬화 가능한 ip_macs 맵 구축
    ip_macs_out = {}
    for ip, mac_map in sorted(raw_ip_macs.items()):
        entries = sorted(mac_map.values(), key=lambda r: (r["first_ms"], r["mac"]))
        ip_macs_out[ip] = [
            {
                "mac": e["mac"].upper(),
                "first_ms": e["first_ms"],
                "last_ms": e["last_ms"],
                "first_frame": e["first_frame"],
                "last_frame": e["last_frame"],
                "request_count": e["request_count"],
                "reply_count": e["reply_count"],
                "unsolicited_count": e["unsolicited_count"],
                "mac_mismatch_count": e["mac_mismatch_count"],
            }
            for e in entries
        ]
    arp_timeline["ip_macs"] = ip_macs_out

    # 단일 MAC 다중 IP 주장 집계
    multi_ip_macs = {}
    multi_ip_list = []
    for mac, mrec in sorted(raw_mac_ips.items()):
        ips_sorted = sorted(mrec["ips"])
        unsol_ips = sorted(mrec["unsolicited_ips"])
        if len(ips_sorted) >= 2 and (len(unsol_ips) >= 2 or mrec["unsolicited_count"] >= 2):
            row = {
                "mac": mac.upper(),
                "ips": ips_sorted,
                "unsolicited_ips": unsol_ips,
                "reply_count": mrec["reply_count"],
                "unsolicited_count": mrec["unsolicited_count"],
                "first_frame": mrec["first_frame"],
            }
            multi_ip_macs[mac] = row
            multi_ip_list.append(row)
    multi_ip_list.sort(key=lambda r: (-len(r["ips"]), -r["unsolicited_count"]))
    arp_timeline["multi_ip_macs"] = multi_ip_list

    # ICMP TTL 감소 (MITM 중간 홉 삽입) 집계
    ttl_anomalies = []
    for flow in raw_icmp_flows.values():
        if flow["drop_count"] > 0:
            ttl_anomalies.append({
                "src_ip": flow["src_ip"],
                "dst_ip": flow["dst_ip"],
                "icmp_type": flow["icmp_type"],
                "baseline_ttl": flow["max_ttl"],
                "min_ttl": flow["min_ttl"],
                "drop": flow["max_ttl"] - flow["min_ttl"],
                "drop_count": flow["drop_count"],
                "first_drop_frame": flow["first_drop_frame"],
                "first_drop_ms": flow["first_drop_ms"],
            })
    ttl_anomalies.sort(key=lambda a: (-a["drop_count"], a["src_ip"]))
    arp_timeline["ttl_anomalies"] = ttl_anomalies

    findings = []
    conflicts_out = []
    reported_ips: set[str] = set()
    reported_macs: set[str] = set()

    # 1) 동일 IP 다중 MAC 충돌 (S7-conflict)
    for ip, mac_map in sorted(raw_ip_macs.items()):
        if len(mac_map) < ARP_CONFLICT_MIN_MACS:
            continue
        entries = sorted(mac_map.values(), key=lambda r: (r["first_ms"], r["mac"]))
        # 최소 1건 이상의 ARP Reply가 포함되어야 스푸핑 충돌로 간주
        if not any(e["reply_count"] > 0 for e in entries):
            continue

        # 정상 기준 후보와 의심(스푸핑) MAC 분리
        def _suspicion_key(e):
            return (
                1 if e["mac"] in multi_ip_macs else 0,
                1 if e["mac_mismatch_count"] > 0 else 0,
                e["unsolicited_count"],
                e["first_ms"],
            )

        legit = min(entries, key=_suspicion_key)
        suspects = [e for e in entries if e["mac"] != legit["mac"]]
        primary_suspect = max(suspects, key=_suspicion_key)
        suspect_replies = sum(e["reply_count"] for e in suspects)
        suspect_unsol = sum(e["unsolicited_count"] for e in suspects)
        suspect_mismatch = sum(e["mac_mismatch_count"] for e in suspects)
        in_multi_ip = any(e["mac"] in multi_ip_macs for e in suspects)

        is_high = (
            suspect_unsol >= 2
            or in_multi_ip
            or suspect_mismatch > 0
            or bool(ttl_anomalies)
            or suspect_replies >= 2
        )
        score = round(
            min(
                1.0,
                0.55
                + (0.15 if in_multi_ip else 0.0)
                + (0.12 if suspect_unsol >= 2 else 0.0)
                + (0.12 if ttl_anomalies else 0.0)
                + (0.08 if suspect_mismatch > 0 else 0.0)
                + min(0.15, 0.02 * suspect_replies),
            ),
            3,
        ) if is_high else 0.45

        reasons = [
            f"S7: IP {ip} 에 서로 다른 MAC {len(entries)}개 매핑 충돌 관측 "
            f"(기준 후보 {legit['mac'].upper()} vs 의심 {primary_suspect['mac'].upper()}, Reply {suspect_replies}건)"
        ]
        if suspect_unsol > 0:
            reasons.append(f"사전 ARP Request 없이 주입된 비요청 ARP Reply {suspect_unsol}건 관측")
        if in_multi_ip:
            m_ips = multi_ip_macs[primary_suspect["mac"]]["ips"] if primary_suspect["mac"] in multi_ip_macs else []
            if m_ips:
                reasons.append(
                    f"단일 MAC({primary_suspect['mac'].upper()})이 {len(m_ips)}개 IP({', '.join(m_ips)})를 동시 사칭 (양방향 MITM 징후)"
                )
        if suspect_mismatch > 0:
            reasons.append(f"Ethernet 송신 MAC과 ARP Sender MAC 불일치 {suspect_mismatch}건 관측")
        if ttl_anomalies:
            top_ttl = ttl_anomalies[0]
            reasons.append(
                f"MITM 홉 증가(ICMP TTL 감소) 관측 · {top_ttl['src_ip']} → {top_ttl['dst_ip']} "
                f"TTL {top_ttl['baseline_ttl']} → {top_ttl['min_ttl']} ({top_ttl['drop_count']}건)"
            )

        conflict_row = {
            "ip": ip,
            "legit_mac": legit["mac"].upper(),
            "suspect_mac": primary_suspect["mac"].upper(),
            "macs": [e["mac"].upper() for e in entries],
            "suspect_replies": suspect_replies,
            "unsolicited_replies": suspect_unsol,
            "severity": "HIGH" if is_high else "MEDIUM",
        }
        conflicts_out.append(conflict_row)
        reported_ips.add(ip)
        reported_macs.add(primary_suspect["mac"])

        findings.append({
            "type": "ARP Spoofing",
            "pattern": "arp-ip-mac-conflict",
            "severity": "HIGH" if is_high else "MEDIUM",
            "ssid": f"{ip} (MAC {len(entries)}개 충돌)",
            "suspect_bssid": primary_suspect["mac"].upper(),
            "legit_bssid": [legit["mac"].upper()],
            "ip": ip,
            "macs": [e["mac"].upper() for e in entries],
            "channel": None,
            "enc": "ARP/L2",
            "score": score,
            "count": suspect_replies,
            "unsolicited_count": suspect_unsol,
            "ttl_drop": ttl_anomalies[0] if ttl_anomalies else None,
            "reasons": reasons,
        })

    # 2) 충돌 전 정상 MAC이 캡처되지 않은 공격 중간 캡처 보완: 단일 MAC 다중 IP 사칭 (S7-multi-ip)
    for row in multi_ip_list:
        mac_low = row["mac"].lower()
        if mac_low in reported_macs:
            continue
        reported_macs.add(mac_low)
        reported_ips.update(row["ips"])
        score = round(min(1.0, 0.70 + 0.05 * len(row["ips"]) + (0.10 if ttl_anomalies else 0.0)), 3)
        reasons = [
            f"S7-multi-ip: 단일 MAC({row['mac']})이 서로 다른 {len(row['ips'])}개 IP({', '.join(row['ips'])})를 "
            f"비요청 ARP Reply {row['unsolicited_count']}건으로 동시 사칭함"
        ]
        if ttl_anomalies:
            top_ttl = ttl_anomalies[0]
            reasons.append(
                f"MITM ICMP TTL 감소 동반 · TTL {top_ttl['baseline_ttl']} → {top_ttl['min_ttl']} ({top_ttl['drop_count']}건)"
            )
        findings.append({
            "type": "ARP Spoofing",
            "pattern": "arp-multi-ip-mac",
            "severity": "HIGH",
            "ssid": f"{', '.join(row['ips'][:2])} (단일 MAC 다중 IP)",
            "suspect_bssid": row["mac"],
            "legit_bssid": [],
            "ip": row["ips"][0],
            "ips": row["ips"],
            "macs": [row["mac"]],
            "channel": None,
            "enc": "ARP/L2",
            "score": score,
            "count": row["reply_count"],
            "unsolicited_count": row["unsolicited_count"],
            "ttl_drop": ttl_anomalies[0] if ttl_anomalies else None,
            "reasons": reasons,
        })

    # 3) 요청 없는 ARP Reply 반복 폭증 (S7-unsolicited, 단방향 공격 중간 캡처 보완)
    for ip, mac_map in sorted(raw_ip_macs.items()):
        if ip in reported_ips:
            continue
        for mac, rec in sorted(mac_map.items()):
            if rec["unsolicited_count"] < ARP_UNSOLICITED_MIN and rec["mac_mismatch_count"] == 0:
                continue
            is_high = rec["unsolicited_count"] >= ARP_UNSOLICITED_MIN * 2 or rec["mac_mismatch_count"] > 0 or bool(ttl_anomalies)
            score = round(min(0.95, 0.50 + 0.04 * rec["unsolicited_count"]), 3) if is_high else 0.45
            reasons = [
                f"S7-unsolicited: IP {ip} → {mac.upper()} 에 대해 사전 요청 없는 ARP Reply {rec['unsolicited_count']}건 반복 관측"
            ]
            if rec["mac_mismatch_count"] > 0:
                reasons.append(f"Ethernet 송신 MAC과 ARP Sender MAC 불일치 {rec['mac_mismatch_count']}건 관측")
            if ttl_anomalies:
                top_ttl = ttl_anomalies[0]
                reasons.append(
                    f"MITM ICMP TTL 감소 동반 · TTL {top_ttl['baseline_ttl']} → {top_ttl['min_ttl']} ({top_ttl['drop_count']}건)"
                )
            findings.append({
                "type": "ARP Spoofing",
                "pattern": "arp-unsolicited-reply",
                "severity": "HIGH" if is_high else "MEDIUM",
                "ssid": f"{ip} (비요청 ARP Reply {rec['unsolicited_count']}건)",
                "suspect_bssid": mac.upper(),
                "legit_bssid": [],
                "ip": ip,
                "macs": [mac.upper()],
                "channel": None,
                "enc": "ARP/L2",
                "score": score,
                "count": rec["reply_count"],
                "unsolicited_count": rec["unsolicited_count"],
                "ttl_drop": ttl_anomalies[0] if ttl_anomalies else None,
                "reasons": reasons,
            })

    arp_timeline["conflicts"] = conflicts_out
    arp_timeline["metrics"] = {
        "arp_packets": arp_timeline.get("arp_packets", 0),
        "arp_requests": arp_timeline.get("arp_requests", 0),
        "arp_replies": arp_timeline.get("arp_replies", 0),
        "unsolicited_replies": arp_timeline.get("unsolicited_replies", 0),
        "mac_mismatches": arp_timeline.get("mac_mismatches", 0),
        "icmp_packets": arp_timeline.get("icmp_packets", 0),
        "unique_ips": len(ip_macs_out),
        "conflict_ips": len(conflicts_out),
        "multi_ip_macs": len(multi_ip_list),
        "ttl_drops": sum(a["drop_count"] for a in ttl_anomalies),
        "suspect_findings": len(findings),
    }

    findings.sort(key=lambda f: (f["severity"] != "HIGH", -f.get("score", 0)))
    return findings


def print_report(aps: dict, findings: list, arp_timeline: dict | None = None) -> None:
    arp_metrics = (arp_timeline or {}).get("metrics") or {}
    has_arp = arp_metrics.get("arp_packets", 0) > 0 or arp_metrics.get("icmp_packets", 0) > 0
    print("\n" + "=" * 64)
    if has_arp and not aps:
        print(" WFSAT ARP Spoofing Offline Analysis Report (S7)")
    else:
        print(" WFSAT Evil Twin Offline Analysis Report (P0)")
    print("=" * 64)
    if aps or not has_arp:
        print(f" APs observed : {len(aps)}")
    if has_arp:
        print(f" ARP packets  : {arp_metrics.get('arp_packets', 0)} "
              f"(Req {arp_metrics.get('arp_requests', 0)}, Reply {arp_metrics.get('arp_replies', 0)}, "
              f"Unsolicited {arp_metrics.get('unsolicited_replies', 0)})")
        print(f" IP conflicts : {arp_metrics.get('conflict_ips', 0)}  |  "
              f"Multi-IP MACs: {arp_metrics.get('multi_ip_macs', 0)}  |  "
              f"ICMP TTL drops: {arp_metrics.get('ttl_drops', 0)}")
    print(f" Findings     : {len(findings)}")
    print("-" * 64)

    if aps:
        header = f"{'STATUS':<7} {'SSID':<20} {'BSSID':<18} {'ENC':<6} {'CH':>3} {'SCORE':>6}"
        print(header)
        print("-" * 64)
        for ap in sorted(aps.values(), key=lambda a: (-a.score, a.ssid_norm)):
            name = (ap.ssid_norm or ap.ssid or "<hidden>")[:20]
            ch = ap.channel if ap.channel is not None else "-"
            print(f"{ap.status:<7} {name:<20} {ap.bssid.upper():<18} "
                  f"{ap.enc:<6} {str(ch):>3} {ap.score:>6.2f}")

    if findings:
        print("\n" + "-" * 64)
        print(" [!] Detection Details")
        print("-" * 64)
        for i, f in enumerate(findings, 1):
            label = f"IP='{f['ip']}'" if f.get("ip") else f"SSID='{f.get('ssid', '')}'"
            print(f" [{i}] {f['severity']}  {f['type']}  {label}  "
                  f"suspect MAC={f.get('suspect_bssid', '')}")
            for r in f["reasons"]:
                print(f"       - {r}")
    print("=" * 64 + "\n")


# ------------------------------------------------------------
# main
# ------------------------------------------------------------

def beacon_capture_source(path: Path, log_dir: Path) -> dict:
    source = {"filename": path.name}
    try:
        parts = path.resolve().relative_to((log_dir / "practice").resolve()).parts
    except (OSError, ValueError):
        return source
    if (
        len(parts) == 3
        and (parts[0].startswith("session_") or parts[0].startswith("cli_"))
        and parts[1] == "private"
        and parts[2] in ("radio.pcapng", "gateway.pcapng", "client.pcapng", "attacker.pcapng", "lan.pcapng")
    ):
        source["session_id"] = parts[0]
    return source


def main() -> int:
    parser = argparse.ArgumentParser(
        description="WFSAT offline pcap analyzer (Evil Twin / Beacon Flood / KARMA / WPS / ARP Spoofing)"
    )
    parser.add_argument("pcap", help="path to pcap/pcapng file to analyze")
    parser.add_argument("--json", metavar="PATH",
                        help="save AP, detection and frame timeline results as JSON")
    parser.add_argument("--scenario", choices=("evil-twin", "beacon-flood", "karma", "arp-spoofing", "wps"),
                        help="identify the exercise that produced the capture in the JSON report")
    parser.add_argument("--log-dir", metavar="DIR",
                        help="override WFSAT_LOG_DIR for default JSON path and session source lookup")
    parser.add_argument("--quiet", action="store_true",
                        help="suppress stdout report (save JSON only)")
    args = parser.parse_args()

    log_dir = Path(args.log_dir or os.environ.get("WFSAT_LOG_DIR", "/tmp/et_logs"))
    if args.scenario and not args.json:
        args.json = log_dir / "scenarios" / args.scenario / "detect.json"

    capture_path = Path(args.pcap)
    if not capture_path.is_file():
        sys.stderr.write(f"[!] file not found: {args.pcap}\n")
        return 2

    beacon_timeline = {"bins": [], "outside_window": 0}
    bin_new_bssids: dict[int, set[str]] = {}
    association_timeline = {"frames": [], "omitted": 0} if args.json else None
    karma_timeline = {
        "directed_probes": 0,
        "probe_responses": 0,
        "exposed_ssids": [],
        "controlled_ssids": [],
        "pairs": [],
        "responders": [],
        "metrics": {},
    }
    wps_timeline = {
        "eap_wsc_frames": 0,
        "wps_aps": [],
        "actors": [],
        "exchanges": [],
        "metrics": {},
    }
    arp_timeline = new_arp_timeline()
    aps = parse_pcap(
        args.pcap,
        beacon_timeline,
        association_timeline,
        bin_new_bssids,
        karma_timeline,
        wps_timeline,
        arp_timeline,
    )
    beacon_timeline["metrics"] = compute_beacon_metrics(aps, beacon_timeline)
    if association_timeline is not None:
        association_timeline["frames"].sort(key=lambda frame: frame["timestamp_ms"])
    apply_signals(aps)
    score_aps(aps)
    # beacon flood / karma / wps / arp 는 score_aps 뒤에 판정(멤버 상태/점수를 덮어써야 하므로).
    bf_findings = detect_beacon_flood(aps, beacon_timeline, bin_new_bssids)
    karma_findings = detect_karma(aps, karma_timeline)
    wps_findings = detect_wps(aps, wps_timeline)
    arp_findings = detect_arp_spoofing(arp_timeline)

    rows = to_dashboard_rows(aps)
    findings = build_findings(aps) + bf_findings + karma_findings + wps_findings + arp_findings
    findings.sort(key=lambda f: (f["severity"] != "HIGH", -f.get("score", 0)))

    if not args.quiet:
        print_report(aps, findings, arp_timeline)

    if args.json:
        out_path = Path(args.json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        report = {
            "ap_table": rows,
            "findings": findings,
            "beacon_timeline": beacon_timeline,
            "association_timeline": association_timeline,
            "karma_timeline": karma_timeline,
            "wps_timeline": wps_timeline,
            "arp_timeline": arp_timeline,
        }
        if args.scenario:
            report["scenario"] = args.scenario
        if args.scenario in ("beacon-flood", "karma", "wps", "arp-spoofing"):
            report["capture_source"] = beacon_capture_source(capture_path, log_dir)
        with out_path.open("w", encoding="utf-8") as fh:
            json.dump(report, fh, ensure_ascii=False, indent=2)
        try:
            out_path.chmod(0o644)
        except OSError:
            pass
        if not args.quiet:
            print(f"[+] JSON saved: {out_path}")

    # 탐지가 있으면 종료코드 1(스크립트 연동/CI 용), 없으면 0, 오류는 2
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
