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
    # 부가 정보
    zero_width_found: list = field(default_factory=list)
    twin_of: list = field(default_factory=list)      # 쌍둥이로 지목된 상대 BSSID
    beacon_ssids: set = field(default_factory=set)
    probe_resp_ssids: set = field(default_factory=set)
    unadvertised_probe_ssids: set = field(default_factory=set)
    controlled_probe_ssids: set = field(default_factory=set)
    probe_resp_count: int = 0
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


def parse_pcap(path: str, beacon_timeline: dict | None = None,
               association_timeline: dict | None = None,
               bin_new_bssids: dict | None = None,
               karma_timeline: dict | None = None) -> dict:
    """pcap 을 스트리밍으로 읽어 BSSID 별 AccessPoint 및 Probe 상관 정보를 구성."""
    aps: dict[str, AccessPoint] = {}
    seen_beacon_bssids: set[str] = set()
    beacon_first: dict[tuple[str, str], int] = {}
    recent_probes: list[dict] = []
    frame_idx = 0

    with PcapReader(path) as reader:
        for pkt in reader:
            frame_idx += 1
            if not pkt.haslayer(Dot11):
                continue
            dot11 = pkt[Dot11]
            timestamp_ms = int(pkt.time * 1000)

            if association_timeline is not None and dot11.type == 0 and dot11.subtype in ASSOCIATION_LAYERS:
                record_association(association_timeline, pkt, dot11)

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
            },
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
        # beacon flood / karma 로만 걸린 AP 는 별도 집계 finding 으로 처리하므로 여기선 제외
        if (ap.s4_beacon_flood or ap.s5_karma) and not (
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


def print_report(aps: dict, findings: list) -> None:
    print("\n" + "=" * 64)
    print(" WFSAT Evil Twin Offline Analysis Report (P0)")
    print("=" * 64)
    print(f" APs observed : {len(aps)}")
    print(f" Findings     : {len(findings)}")
    print("-" * 64)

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
            print(f" [{i}] {f['severity']}  {f['type']}  SSID='{f['ssid']}'  "
                  f"suspect BSSID={f['suspect_bssid']}")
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
    if len(parts) == 3 and parts[0].startswith("session_") and parts[1:] == ("private", "radio.pcapng"):
        source["session_id"] = parts[0]
    return source


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Evil Twin offline pcap analyzer (P0)"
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
    aps = parse_pcap(args.pcap, beacon_timeline, association_timeline, bin_new_bssids, karma_timeline)
    beacon_timeline["metrics"] = compute_beacon_metrics(aps, beacon_timeline)
    if association_timeline is not None:
        association_timeline["frames"].sort(key=lambda frame: frame["timestamp_ms"])
    apply_signals(aps)
    score_aps(aps)
    # beacon flood / karma 는 score_aps 뒤에 판정(멤버 상태/점수를 덮어써야 하므로).
    bf_findings = detect_beacon_flood(aps, beacon_timeline, bin_new_bssids)
    karma_findings = detect_karma(aps, karma_timeline)

    rows = to_dashboard_rows(aps)
    findings = build_findings(aps) + bf_findings + karma_findings
    findings.sort(key=lambda f: (f["severity"] != "HIGH", -f.get("score", 0)))

    if not args.quiet:
        print_report(aps, findings)

    if args.json:
        out_path = Path(args.json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        report = {"ap_table": rows, "findings": findings, "beacon_timeline": beacon_timeline,
                  "association_timeline": association_timeline, "karma_timeline": karma_timeline}
        if args.scenario:
            report["scenario"] = args.scenario
        if args.scenario in ("beacon-flood", "karma"):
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
