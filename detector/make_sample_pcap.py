#!/usr/bin/env python3
# ============================================================
# make_sample_pcap.py — et_detector.py 검증용 합성 pcap 생성
# ============================================================
# 실제 무선 카드/캡처 없이 탐지 로직을 검증하기 위해,
# 시나리오별 합성 beacon 프레임들을 만들어 pcap 으로 저장한다.
#   - evil-twin           : 정상 AP + (ZWSP·쌍둥이 BSSID·OPEN) 가짜 AP
#   - beacon-flood        : 8초 타임라인 + 번호형 SSID(Free_WiFi_1..30) 급증
#   - beacon-flood-random : 8초 타임라인 + 비숫자 랜덤 SSID 20개 급증(동일 IE)
#   - karma               : PNL Directed Probe + 단일 BSSID 다중 SSID 응답 + 통제 Probe + 자동 연결
#   - wps                 : WPS 활성 AP 비컨 + 반복 EAP-WSC(M1–M4/WSC_NACK) + 유효 등록(M5–M8/WSC_DONE) + 잠금 전환
#   - arp-spoofing        : 정상 ARP/ICMP(TTL 63) + 양방향 비요청 위조 ARP Reply(IP-MAC 충돌·단일 MAC 다중 IP) + MITM TTL 62 + 복구
# ============================================================

import argparse
import time

from scapy.all import (
    ARP,
    Ether,
    ICMP,
    IP,
    RadioTap,
    Dot11,
    Dot11AssoReq,
    Dot11AssoResp,
    Dot11Beacon,
    Dot11ProbeReq,
    Dot11ProbeResp,
    Dot11Elt,
    Raw,
    wrpcap,
)


def make_beacon(bssid, ssid_bytes, channel, rssi, encrypted, *, timestamp=None, extra_rates=None):
    """하나의 beacon 프레임을 만든다.

    ssid_bytes : SSID 원본 바이트 (ZWSP 삽입을 위해 bytes 로 받음)
    encrypted  : True 면 RSN(WPA2) 정보 요소 + Privacy 비트 추가
    """
    # capability: ESS(0x01) + (암호화면 Privacy 0x10)
    cap = 0x01 | (0x10 if encrypted else 0x00)

    dot11 = Dot11(
        type=0, subtype=8,               # management / beacon
        addr1="ff:ff:ff:ff:ff:ff",
        addr2=bssid, addr3=bssid,
    )
    beacon = Dot11Beacon(cap=cap)

    # SSID (ID 0)
    frame = dot11 / beacon / Dot11Elt(ID=0, info=ssid_bytes)
    if extra_rates is not None:
        frame /= Dot11Elt(ID=1, info=extra_rates)
    # DS Parameter Set (ID 3) = 채널
    frame /= Dot11Elt(ID=3, info=bytes([channel]))

    if encrypted:
        # 최소 RSN 정보 요소 (WPA2-PSK, CCMP)
        rsn = (
            b"\x01\x00"                    # version
            b"\x00\x0f\xac\x04"            # group cipher: CCMP
            b"\x01\x00\x00\x0f\xac\x04"    # pairwise: 1 x CCMP
            b"\x01\x00\x00\x0f\xac\x02"    # AKM: 1 x PSK
            b"\x00\x00"                    # RSN capabilities
        )
        frame /= Dot11Elt(ID=48, info=rsn)

    # RadioTap 헤더에 신호세기 부여
    pkt = RadioTap(present="dBm_AntSignal", dBm_AntSignal=rssi) / frame
    if timestamp is not None:
        pkt.time = timestamp
    return pkt


def build_evil_twin_frames():
    zwsp = "\u200b".encode("utf-8")
    base_ts = float(int(time.time()))
    frames = []
    idx = 0

    def add(bssid, ssid, ch, rssi, enc):
        nonlocal idx
        frames.append(make_beacon(bssid, ssid, ch, rssi, enc, timestamp=base_ts + idx * 0.1))
        idx += 1

    # 1) 정상 AP — HomeWiFi_5G, WPA2, 신호 -45
    for _ in range(20):
        add("aa:11:22:33:44:01", b"HomeWiFi_5G", 6, -45, True)
    # 2) 가짜 AP — 같은 이름 + ZWSP, BSSID 1 nibble 차이(...44:01 → ...44:11), OPEN
    for _ in range(15):
        add("aa:11:22:33:44:11", b"HomeWiFi_5G" + zwsp, 6, -38, False)
    # 3) 정상 AP — OfficeAP, WPA2, 신호 -60 (오탐 확인용)
    for _ in range(12):
        add("cc:33:44:55:66:03", b"OfficeAP", 1, -60, True)
    # 4) 완전 무관한 오픈 AP — Guest_Lobby (오탐 확인용, 쌍둥이 없음)
    for _ in range(8):
        add("dd:44:55:66:77:04", b"Guest_Lobby", 3, -70, False)

    return frames


def build_beacon_flood_frames(*, random_ssids=False):
    """8초 구간의 정상 AP + 3~5초 Beacon Flood 급증 합성 프레임."""
    base_ts = float(int(time.time()))
    frames = []
    normal_aps = [
        ("aa:11:22:33:44:01", b"Campus_WiFi", 6, -48, True, b"\x82\x84\x8b\x96\x24\x30\x48\x6c"),
        ("bb:22:33:44:55:02", b"Office_5G", 6, -55, True, b"\x82\x84\x8b\x96\x0c\x12\x18\x24"),
        ("cc:33:44:55:66:03", b"Lobby_Guest", 6, -64, False, b"\x82\x84\x8b\x96"),
    ]
    if random_ssids:
        flood_names = [
            "AlphaNet", "BravoSpot", "CharlieCafe", "DeltaLink", "EchoZone",
            "FoxtrotHub", "GolfWave", "HotelMesh", "IndiaAir", "JulietWifi",
            "KiloPoint", "LimaCloud", "MikeAccess", "NovemberNet", "OscarBar",
            "PapaLounge", "QuebecPub", "RomeoDesk", "SierraPort", "TangoHall",
        ]
    else:
        flood_names = [f"Free_WiFi_{i}" for i in range(1, 31)]

    flood_rates = b"\x82\x84\x8b\x96\x12\x24\x48\x6c"

    for sec in range(8):
        # 정상 AP: 초당 10개씩 일정하게 송출
        for k in range(10):
            for ap_idx, (bssid, ssid, ch, rssi, enc, rates) in enumerate(normal_aps):
                ts = base_ts + sec + (k * 0.095) + (ap_idx * 0.002)
                frames.append(make_beacon(bssid, ssid, ch, rssi, enc, timestamp=ts, extra_rates=rates))

        # 3~5초 구간: 가짜 SSID 대량 송출 (각 초당 3회 반복 → 60~90+ PPS)
        if 3 <= sec <= 5:
            repeat = 3
            total = len(flood_names) * repeat
            for r in range(repeat):
                for i, name in enumerate(flood_names):
                    bssid = f"02:de:ad:be:{(i // 256):02x}:{(i + 1) & 0xFF:02x}"
                    ts = base_ts + sec + ((r * len(flood_names) + i) / max(total, 1)) * 0.95
                    frames.append(make_beacon(
                        bssid, name.encode("utf-8"), 6, -42, False,
                        timestamp=ts, extra_rates=flood_rates,
                    ))

    frames.sort(key=lambda pkt: float(pkt.time))
    return frames


def make_probe_req(client_mac, ssid_bytes, rssi=-52, *, timestamp=None):
    dot11 = Dot11(
        type=0, subtype=4,
        addr1="ff:ff:ff:ff:ff:ff",
        addr2=client_mac,
        addr3="ff:ff:ff:ff:ff:ff",
    )
    frame = dot11 / Dot11ProbeReq() / Dot11Elt(ID=0, info=ssid_bytes)
    pkt = RadioTap(present="dBm_AntSignal", dBm_AntSignal=rssi) / frame
    if timestamp is not None:
        pkt.time = timestamp
    return pkt


def make_probe_resp(bssid, client_mac, ssid_bytes, channel, rssi=-40, encrypted=False, *, timestamp=None):
    cap = 0x01 | (0x10 if encrypted else 0x00)
    dot11 = Dot11(
        type=0, subtype=5,
        addr1=client_mac,
        addr2=bssid,
        addr3=bssid,
    )
    frame = (
        dot11
        / Dot11ProbeResp(cap=cap)
        / Dot11Elt(ID=0, info=ssid_bytes)
        / Dot11Elt(ID=3, info=bytes([channel]))
    )
    pkt = RadioTap(present="dBm_AntSignal", dBm_AntSignal=rssi) / frame
    if timestamp is not None:
        pkt.time = timestamp
    return pkt


def build_karma_frames():
    """정상 구간(각 AP 고유 SSID 응답 / 미등록 SSID 무응답) + KARMA 다중 SSID 응답 + 통제 Probe + 자동 연결."""
    base_ts = float(int(time.time()))
    frames = []
    victim = "de:ca:fb:ad:00:11"
    sensor = "02:53:45:4e:53:01"
    legit_cafe = "aa:11:22:33:44:01"
    legit_lib = "bb:22:33:44:55:02"
    karma_bssid = "02:de:ad:be:ef:99"

    # 0~2초: 정상 AP 비컨 및 정상 단일 SSID 응답
    for sec in range(3):
        frames.append(make_beacon(legit_cafe, b"Cafe_Free_WiFi", 6, -50, False, timestamp=base_ts + sec + 0.05))
        frames.append(make_beacon(legit_lib, b"Library_Guest", 6, -58, False, timestamp=base_ts + sec + 0.15))
    frames.append(make_probe_req(victim, b"Cafe_Free_WiFi", -52, timestamp=base_ts + 0.40))
    frames.append(make_probe_resp(legit_cafe, victim, b"Cafe_Free_WiFi", 6, -50, False, timestamp=base_ts + 0.405))
    frames.append(make_probe_req(victim, b"Station_Guest", -52, timestamp=base_ts + 1.20))

    # 3~6초: KARMA AP가 사전 비컨 없이 서로 다른 여러 PNL SSID에 동일 BSSID로 즉시 응답
    pnl_ssids = [b"Cafe_Free_WiFi", b"Library_Guest", b"Station_Guest", b"Airport_Free", b"Hotel_Lobby"]
    for idx, ssid in enumerate(pnl_ssids):
        t = base_ts + 3.0 + idx * 0.45
        frames.append(make_probe_req(victim, ssid, -52, timestamp=t))
        frames.append(make_probe_resp(karma_bssid, victim, ssid, 6, -38, False, timestamp=t + 0.004))

    # 6초: 클라이언트가 KARMA AP(Station_Guest)로 자동 Association
    assoc_req = (
        RadioTap(present="dBm_AntSignal", dBm_AntSignal=-50)
        / Dot11(type=0, subtype=0, addr1=karma_bssid, addr2=victim, addr3=karma_bssid)
        / Dot11AssoReq(cap=0x01)
        / Dot11Elt(ID=0, info=b"Station_Guest")
    )
    assoc_req.time = base_ts + 6.0
    assoc_resp = (
        RadioTap(present="dBm_AntSignal", dBm_AntSignal=-38)
        / Dot11(type=0, subtype=1, addr1=victim, addr2=karma_bssid, addr3=karma_bssid)
        / Dot11AssoResp(cap=0x01, status=0, AID=1)
    )
    assoc_resp.time = base_ts + 6.012
    frames.extend([assoc_req, assoc_resp])

    # 7초: 통제 Probe (존재하지 않는 무작위 SSID 3건) → KARMA AP 거짓 응답 검증
    for idx, test_ssid in enumerate((b"WFSAT_ProbeTest_A1B2", b"WFSAT_ProbeTest_C3D4", b"WFSAT_ProbeTest_E5F6")):
        t = base_ts + 7.0 + idx * 0.25
        frames.append(make_probe_req(sensor, test_ssid, -45, timestamp=t))
        frames.append(make_probe_resp(karma_bssid, sensor, test_ssid, 6, -38, False, timestamp=t + 0.003))

    frames.sort(key=lambda pkt: float(pkt.time))
    return frames


def _wps_tlv(attr_type: int, value: bytes) -> bytes:
    return attr_type.to_bytes(2, "big") + len(value).to_bytes(2, "big") + value


def make_wps_beacon(bssid, ssid_bytes, channel, rssi=-44, *, locked=False, timestamp=None):
    """WPS Vendor-Specific IE가 포함된 WPA2 Beacon 프레임 생성."""
    pkt = make_beacon(bssid, ssid_bytes, channel, rssi, True, timestamp=timestamp)
    wps_body = (
        b"\x00\x50\xf2\x04"                # WPS Vendor OUI + Type 4
        + _wps_tlv(0x104A, b"\x10")        # Version 1.0
        + _wps_tlv(0x1044, b"\x02")        # WPS State: Configured (2)
        + _wps_tlv(0x1057, b"\x01" if locked else b"\x00")  # AP Setup Locked
        + _wps_tlv(0x1049, b"\x00\x37\x2a\x00\x01\x20")     # WFA Version2 = 2.0
    )
    pkt = pkt / Dot11Elt(ID=221, info=wps_body)
    if timestamp is not None:
        pkt.time = timestamp
    return pkt


def make_wps_eap_frame(bssid, peer_mac, *, from_ap: bool, eap_id: int,
                       opcode: int, msg_type: int | None = None,
                       config_error: int | None = None, rssi=-46, timestamp=None):
    """IEEE 802.11 Data + LLC/SNAP + EAPOL + EAP-WSC(WPS) 프레임 생성."""
    if from_ap:
        # FromDS=1, ToDS=0 -> addr1=DA(peer), addr2=BSSID(AP), addr3=SA(AP)
        dot11 = Dot11(type=2, subtype=0, FCfield="from-DS", addr1=peer_mac, addr2=bssid, addr3=bssid)
        eap_code = 1  # EAP-Request
    else:
        # ToDS=1, FromDS=0 -> addr1=BSSID(AP), addr2=SA(peer), addr3=DA(AP)
        dot11 = Dot11(type=2, subtype=0, FCfield="to-DS", addr1=bssid, addr2=peer_mac, addr3=bssid)
        eap_code = 2  # EAP-Response

    tlv = b""
    if msg_type is not None:
        tlv += _wps_tlv(0x104A, b"\x10")
        tlv += _wps_tlv(0x1022, bytes([msg_type]))
    if config_error is not None:
        tlv += _wps_tlv(0x1009, config_error.to_bytes(2, "big"))

    wsc_payload = (
        bytes([254])                       # EAP Type: Expanded (254)
        + b"\x00\x37\x2a"                  # WFA Vendor-ID
        + b"\x00\x00\x00\x01"              # Vendor-Type: WSC (1)
        + bytes([opcode, 0x00])            # Op-Code, Flags
        + tlv
    )
    eap_len = 4 + len(wsc_payload)
    eap_packet = bytes([eap_code, eap_id & 0xFF]) + eap_len.to_bytes(2, "big") + wsc_payload
    eapol_packet = bytes([1, 0]) + len(eap_packet).to_bytes(2, "big") + eap_packet
    llc_snap = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e" + eapol_packet

    pkt = RadioTap(present="dBm_AntSignal", dBm_AntSignal=rssi) / dot11 / Raw(load=llc_snap)
    if timestamp is not None:
        pkt.time = timestamp
    return pkt


def build_wps_frames():
    """정상 WPS-OFF AP + 대상 WPS AP + 반복 M1–M4/WSC_NACK + 유효 M5–M8/WSC_DONE + 잠금 전환."""
    base_ts = float(int(time.time()))
    frames = []
    safe_ap = "cc:33:44:55:66:01"
    target_ap = "aa:11:22:33:44:55"
    peer = "de:ad:be:ef:11:07"

    # 0~1.5초: 정상 상태 (WPS 비활성 AP + WPS 활성/미잠금 대상 AP 비컨)
    for sec in range(2):
        frames.append(make_beacon(safe_ap, b"Office_Secure", 6, -54, True, timestamp=base_ts + sec + 0.05))
        frames.append(make_wps_beacon(target_ap, b"Home_WiFi_WPS", 6, -44, locked=False, timestamp=base_ts + sec + 0.10))

    # 2.0~5.0초: 6회 반복 PIN 시도 (WSC_Start → M1 → M2 → M3 → M4 → WSC_NACK)
    eap_id = 1
    for attempt in range(6):
        t0 = base_ts + 2.0 + attempt * 0.45
        seq = [
            (True, 1, None, None),          # WSC_Start
            (False, 4, 0x04, None),         # M1
            (True, 4, 0x05, None),          # M2
            (False, 4, 0x07, None),         # M3
            (True, 4, 0x08, None),          # M4
            (False, 3, 0x0E, 18),           # WSC_NACK (Device Password Auth Failure)
        ]
        for step_idx, (from_ap, opcode, mtype, cerr) in enumerate(seq):
            frames.append(make_wps_eap_frame(
                target_ap, peer, from_ap=from_ap, eap_id=eap_id,
                opcode=opcode, msg_type=mtype, config_error=cerr,
                timestamp=t0 + step_idx * 0.03,
            ))
            eap_id += 1

    # 5.5초: 유효 PIN 등록 통과 시연 (M1..M8 + WSC_DONE)
    t_ok = base_ts + 5.5
    ok_seq = [
        (True, 1, None),
        (False, 4, 0x04),   # M1
        (True, 4, 0x05),    # M2
        (False, 4, 0x07),   # M3
        (True, 4, 0x08),    # M4
        (False, 4, 0x09),   # M5 (앞 4자리 통과)
        (True, 4, 0x0A),    # M6
        (False, 4, 0x0B),   # M7 (자격증명 전달)
        (True, 4, 0x0C),    # M8
        (False, 5, 0x0F),   # WSC_DONE
    ]
    for step_idx, (from_ap, opcode, mtype) in enumerate(ok_seq):
        frames.append(make_wps_eap_frame(
            target_ap, peer, from_ap=from_ap, eap_id=eap_id,
            opcode=opcode, msg_type=mtype, timestamp=t_ok + step_idx * 0.03,
        ))
        eap_id += 1

    # 6.5초: 방어 적용 — AP Beacon에 WPS AP Setup Locked=1 반영
    for k in range(3):
        frames.append(make_wps_beacon(target_ap, b"Home_WiFi_WPS", 6, -44, locked=True, timestamp=base_ts + 6.5 + k * 0.1))

    frames.sort(key=lambda pkt: float(pkt.time))
    return frames


def build_arp_spoofing_frames():
    """정상 ARP/ICMP(TTL 63) + 양방향 위조 ARP Reply(IP-MAC 충돌) + MITM TTL 62 + 정상 복구 합성 프레임."""
    base_ts = float(int(time.time()))
    frames = []
    gw_ip, gw_mac = "192.0.2.1", "aa:11:22:33:44:01"
    cl_ip, cl_mac = "192.0.2.2", "bb:22:33:44:55:02"
    atk_mac = "de:ad:be:ef:00:03"
    srv_ip = "198.51.100.2"

    def add(pkt, offset):
        pkt.time = base_ts + offset
        frames.append(pkt)

    # 0~2초: 정상 ARP 해석 + 정상 ICMP Echo Request/Reply (TTL 63)
    add(Ether(src=cl_mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=cl_ip, hwsrc=cl_mac, pdst=gw_ip), 0.10)
    add(Ether(src=gw_mac, dst=cl_mac) / ARP(op=2, psrc=gw_ip, hwsrc=gw_mac, pdst=cl_ip, hwdst=cl_mac), 0.11)
    add(Ether(src=gw_mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=gw_ip, hwsrc=gw_mac, pdst=cl_ip), 0.50)
    add(Ether(src=cl_mac, dst=gw_mac) / ARP(op=2, psrc=cl_ip, hwsrc=cl_mac, pdst=gw_ip, hwdst=gw_mac), 0.51)

    for seq in range(1, 3):
        t = 0.8 + seq * 0.5
        add(Ether(src=cl_mac, dst=gw_mac) / IP(src=cl_ip, dst=srv_ip, ttl=64) / ICMP(type=8, seq=seq), t)
        add(Ether(src=gw_mac, dst=cl_mac) / IP(src=srv_ip, dst=cl_ip, ttl=63) / ICMP(type=0, seq=seq), t + 0.01)

    # 3~6초: 공격자(de:ad:be:ef:00:03)가 양방향 비요청 위조 ARP Reply 주입 + MITM 중계(TTL 63 → 62)
    for k in range(5):
        t = 3.0 + k * 0.6
        # 피해자에게: 게이트웨이(192.0.2.1) = 공격자 MAC
        add(Ether(src=atk_mac, dst=cl_mac) / ARP(op=2, psrc=gw_ip, hwsrc=atk_mac, pdst=cl_ip, hwdst=cl_mac), t)
        # 게이트웨이에게: 단말(192.0.2.2) = 공격자 MAC
        add(Ether(src=atk_mac, dst=gw_mac) / ARP(op=2, psrc=cl_ip, hwsrc=atk_mac, pdst=gw_ip, hwdst=gw_mac), t + 0.02)
        # MITM 경유로 TTL 1 감소 (64→63, 63→62)
        seq = 10 + k
        add(Ether(src=cl_mac, dst=atk_mac) / IP(src=cl_ip, dst=srv_ip, ttl=64) / ICMP(type=8, seq=seq), t + 0.10)
        add(Ether(src=atk_mac, dst=gw_mac) / IP(src=cl_ip, dst=srv_ip, ttl=63) / ICMP(type=8, seq=seq), t + 0.11)
        add(Ether(src=gw_mac, dst=atk_mac) / IP(src=srv_ip, dst=cl_ip, ttl=63) / ICMP(type=0, seq=seq), t + 0.12)
        add(Ether(src=atk_mac, dst=cl_mac) / IP(src=srv_ip, dst=cl_ip, ttl=62) / ICMP(type=0, seq=seq), t + 0.13)

    # 7~8초: 공격 종료 후 정상 ARP 복구 + 직접 경로(TTL 63) 복원
    add(Ether(src=gw_mac, dst=cl_mac) / ARP(op=2, psrc=gw_ip, hwsrc=gw_mac, pdst=cl_ip, hwdst=cl_mac), 7.0)
    add(Ether(src=cl_mac, dst=gw_mac) / ARP(op=2, psrc=cl_ip, hwsrc=cl_mac, pdst=gw_ip, hwdst=gw_mac), 7.02)
    add(Ether(src=cl_mac, dst=gw_mac) / IP(src=cl_ip, dst=srv_ip, ttl=64) / ICMP(type=8, seq=20), 7.5)
    add(Ether(src=gw_mac, dst=cl_mac) / IP(src=srv_ip, dst=cl_ip, ttl=63) / ICMP(type=0, seq=20), 7.51)

    frames.sort(key=lambda pkt: float(pkt.time))
    return frames


def main():
    parser = argparse.ArgumentParser(description="Generate synthetic PCAP for et_detector.py")
    parser.add_argument("output", nargs="?", default="sample.pcap", help="output pcap path (default: sample.pcap)")
    parser.add_argument(
        "--scenario",
        choices=("evil-twin", "beacon-flood", "beacon-flood-random", "karma", "wps", "arp-spoofing"),
        default="evil-twin",
        help="sample traffic pattern to generate (default: evil-twin)",
    )
    args = parser.parse_args()

    if args.scenario == "evil-twin":
        frames = build_evil_twin_frames()
    elif args.scenario == "beacon-flood":
        frames = build_beacon_flood_frames(random_ssids=False)
    elif args.scenario == "beacon-flood-random":
        frames = build_beacon_flood_frames(random_ssids=True)
    elif args.scenario == "karma":
        frames = build_karma_frames()
    elif args.scenario == "arp-spoofing":
        frames = build_arp_spoofing_frames()
    else:
        frames = build_wps_frames()

    wrpcap(args.output, frames)
    print(f"[+] sample pcap created: {args.output}  (scenario={args.scenario}, frames={len(frames)})")


if __name__ == "__main__":
    main()
