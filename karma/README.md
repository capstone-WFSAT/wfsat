# karma — KARMA 공격 (`airbase-ng -P`)

클라이언트가 과거 접속했던 네트워크 목록(PNL, Preferred Network List)을 Directed Probe Request로 계속 탐색하는 점을 악용합니다. 어떤 SSID를 물어봐도 `"내가 그 네트워크다"`라고 응답(`airbase-ng -P`)해 자동 연결 설정이 켜진 기기를 공격자의 Open AP(`at0`)로 끌어들입니다.

## 공격 원리

```text
[클라이언트] ──Probe Request "Cafe_Free_WiFi?"──▶ [KARMA AP (airbase-ng -P)]
            ◀──Probe Response "여기 있음"──────── (실제 광고하지 않던 SSID도 응답)
[클라이언트] ──Association / DHCP──▶ at0 (10.0.0.1, dnsmasq) ──NAT──▶ uplink
```

## 요구 도구 및 환경

- **도구**: `aircrack-ng`(`airbase-ng`), `dnsmasq`, `iw`, `ip`, (NAT 시) `iptables` (`sudo bash et_check_deps.sh`)
- **어댑터**: monitor 모드 지원 무선 어댑터 1~2개

## 실행 방법

```bash
# 기본 실행 (2번째 무선 어댑터 자동 선택, NAT 자동)
sudo bash karma/et_karma_attack.sh

# 주요 옵션 지정
sudo KARMA_ESSID="Cafe_Free" KARMA_CHANNEL=6 bash karma/et_karma_attack.sh
sudo interface=wlan1 bash karma/et_karma_attack.sh
sudo KARMA_NAT=0 bash karma/et_karma_attack.sh
```

종료는 **Ctrl+C** (또는 `sudo bash et_stop.sh`)로 `airbase-ng`/`dnsmasq` 종료, 인터페이스 복구, NAT 규칙 정리가 자동 수행됩니다.

### 주요 환경변수

| 변수 | 기본값 | 설명 |
| --- | --- | --- |
| `interface` | 자동(2번째 무선) | 공격 어댑터 (monitor 전환) |
| `KARMA_ESSID` | `Free_WiFi` | 기본 비컨 ESSID |
| `KARMA_CHANNEL` | config `channel` > `6` | 송출 채널 |
| `KARMA_BEACON_SEC` | `30` | Probe로 학습한 SSID 비컨 주기(초) |
| `KARMA_NAT` | `1` | 업링크 인터넷 공유(NAT) on/off |
| `KARMA_UPLINK` | config `internet_interface` > 자동 | NAT 업링크 NIC |
| `KARMA_AP_IP` | `10.0.0.1` | `at0` 게이트웨이 IP |

## 대시보드 학습 · 실습 연동

- **학습 탭**: 정상·의심 Probe Request/Response 비교 표에서 서로 다른 SSID 요청에 단일 BSSID가 반복 응답하는 패턴을 확인합니다.
- **실습 탭**: `et_logger.sh`를 통해 `attack_start`, `client_connected`(DHCPACK), `attack_stop` 이벤트와 PCAP 기반 연결·재연결 타임라인을 표시합니다.

## 탐지 및 방어 포인트

- **탐지 근거**: 존재하지 않는 무작위 SSID로 통제 Probe를 보냈을 때 동일 BSSID가 반복 응답하는지 확인.
- **방어 대책**: 저장된 개방형(Open) Wi-Fi의 **자동 연결 해제**, 단말의 **MAC 랜덤화** 및 Directed Probe 최소화.

> ⚠️ 본인이 소유하거나 명시적으로 허가받은 격리된 실습 환경에서만 사용하세요.
