#!/usr/bin/env python3
# ============================================================
# make_sample_pcap.py — et_detector.py 검증용 합성 pcap 생성
# ============================================================
# 실제 무선 카드/캡처 없이 탐지 로직을 검증하기 위해,
# 시나리오별 합성 beacon 프레임들을 만들어 pcap 으로 저장한다.
#   - evil-twin           : 정상 AP + (ZWSP·쌍둥이 BSSID·OPEN) 가짜 AP
#   - beacon-flood        : 8초 타임라인 + 번호형 SSID(Free_WiFi_1..30) 급증
#   - beacon-flood-random : 8초 타임라인 + 비숫자 랜덤 SSID 20개 급증(동일 IE)
# ============================================================

import argparse
import time

from scapy.all import (
    RadioTap,
    Dot11,
    Dot11Beacon,
    Dot11Elt,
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


def main():
    parser = argparse.ArgumentParser(description="Generate synthetic 802.11 Beacon PCAP for et_detector.py")
    parser.add_argument("output", nargs="?", default="sample.pcap", help="output pcap path (default: sample.pcap)")
    parser.add_argument(
        "--scenario",
        choices=("evil-twin", "beacon-flood", "beacon-flood-random"),
        default="evil-twin",
        help="sample traffic pattern to generate (default: evil-twin)",
    )
    args = parser.parse_args()

    if args.scenario == "evil-twin":
        frames = build_evil_twin_frames()
    elif args.scenario == "beacon-flood":
        frames = build_beacon_flood_frames(random_ssids=False)
    else:
        frames = build_beacon_flood_frames(random_ssids=True)

    wrpcap(args.output, frames)
    print(f"[+] sample pcap created: {args.output}  (scenario={args.scenario}, frames={len(frames)})")


if __name__ == "__main__":
    main()
