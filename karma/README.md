# karma — KARMA 공격 (`airbase-ng -P`)

클라이언트가 과거 접속했던 네트워크 목록(PNL, Preferred Network List)을 Directed Probe Request로 계속 탐색하는 점을 악용합니다. 어떤 SSID를 물어봐도 `"내가 그 네트워크다"`라고 응답(`airbase-ng -P`)해 자동 연결 설정이 켜진 기기를 공격자의 Open AP(`at0`)로 끌어들입니다.

## 공격 원리

```text
[클라이언트] ──Probe Request "Cafe_Free_WiFi?"──▶ [KARMA AP (airbase-ng -P)]
            ◀──Probe Response "여기 있음"──────── (사전 Beacon 없이 모든 SSID에 응답)
[클라이언트] ──Association / DHCP──▶ at0 (10.0.0.1, dnsmasq) ──(선택 NAT)──▶ uplink
```

## 요구 도구 및 환경

- **도구**: `aircrack-ng`(`airbase-ng`), `dnsmasq`, `iw`, `ip`, `tshark`, (가상 랩 시) `wpa_supplicant` (`sudo bash et_check_deps.sh`)
- **하드웨어**:
  - **가상 랩(자동 지원)**: 물리 무선 어댑터가 2개 미만인 Linux 환경에서는 `mac80211_hwsim` 3라디오(`transmitter`, `radio`, `victim`) + 격리 네임스페이스(`wfsat-karma-victim`) 가상 PNL 단말이 자동으로 구성됩니다. (`WFSAT_KARMA_VIRTUAL=1` 강제, `0` 비활성화)
  - **실기 실습**: monitor 모드 지원 무선 어댑터 2개(`transmitter`, `radio`) + (선택) NAT 업링크

---

## 실행 방법

### 1. 대시보드 실습 탭 (권장 · 가상 랩 자동 지원 · 2단계 세션)
브리지(`sudo python3 bridge.py`)를 실행하고 **KARMA → 실습** 탭의 버튼 또는 콘솔에서 순서대로 진행합니다.

1. `session start` (`1. 세션 시작`) — 어댑터 2개(또는 `mac80211_hwsim` 3라디오 + 가상 PNL 단말) 배정 및 `radio.pcapng` 연속 캡처 시작 → Directed Probe Request 기반 **정상 기준 자동 확보**
2. `session attack` (`2. KARMA 공격 실행`) — `airbase-ng -P` + `dnsmasq(at0)` 시작, `at0` DHCP 자동 캡처(`karma_ap.pcapng`) → **단일 BSSID 다중 SSID 응답(S5)** 및 자동 연결 관측
3. `session probe-test` (`3. 통제 Probe 검증`) — 존재하지 않는 무작위 SSID 3건(`WFSAT_ProbeTest_*`) 송출 → 거짓 응답률(`3/3`)로 KARMA AP 능동 검증
4. `session defend-autojoin` (`4. Open 자동 연결 해제`) — 가상 단말 `wpa_supplicant`의 저장 Open PNL 네트워크를 `disabled=1`로 전환하고 Wildcard 탐색으로 변경 → **방어 후 PNL 미노출 및 KARMA 유인 차단**을 실제 패킷으로 검증
5. `session defend-macrand` (`5. MAC 랜덤화 적용`) — 가상 단말에 `preassoc_mac_addr=1`·`mac_addr=1` 및 임시 LAA MAC을 적용 → **고정 MAC 미노출 및 임시 LAA Probe 송출**을 실제 패킷으로 검증
6. `session stop-attack` (`6. 공격 중지`) — KARMA AP만 중지해 복구 구간 관측 (`detect`로 즉시 오프라인 S5 분석 가능)
7. `session stop` (`7. 전체 종료`) — 가상 랩/어댑터 복원 및 최종 `radio.pcapng` 자동 S5 오프라인 분석

### 2. 콘솔 가상 랩 실행 + 대시보드 실시간 연동 (`practice.karma_lab`)
물리 Wi-Fi 어댑터나 외부 스마트폰 없이 터미널에서 직접 실습하면서 대시보드(`http://127.0.0.1:5000`)에 실시간 패킷·S5 근거를 연동할 수 있습니다.

```bash
# 터미널 1: mac80211_hwsim 가상 랩 + 가상 PNL 단말 + 대시보드 실시간 연동
sudo python3 -m practice.karma_lab

# 터미널 2: KARMA AP (airbase-ng -P) 실행 (Ctrl+C 시 공격만 중지, 단말·대시보드 유지)
sudo python3 -m practice.karma_lab --attack

# 통제 Probe(가짜 SSID 3건) 능동 검증
sudo python3 -m practice.karma_lab --probe-test

# 단말 방어 검증 모드 (Open 자동 연결 해제 + MAC 랜덤화 활성 상태로 실행)
sudo python3 -m practice.karma_lab --disable-autojoin --mac-randomization

# 상태 확인 / 잔여 네임스페이스 정리
sudo python3 -m practice.karma_lab --status
sudo python3 -m practice.karma_lab --cleanup
```

### 3. 오프라인 합성 PCAP 탐지 검증 (하드웨어 불필요)
```bash
python3 detector/make_sample_pcap.py /tmp/karma_sample.pcap --scenario karma
python3 detector/et_detector.py /tmp/karma_sample.pcap --scenario karma
```

### 4. 단독 CLI 스크립트 실행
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
| `WFSAT_KARMA_VIRTUAL` | `auto` | 가상 랩 모드 (`auto` / `1` / `0`) |
| `KARMA_PNL_SSIDS` | `Cafe_Free_WiFi,Library_Guest,Station_Guest` | 가상 단말 PNL 목록(쉼표 구분) |

## 대시보드 학습 · 실습 연동

- **학습 탭**: 단계 연동 **PNL 탐색 ↔ 단일 BSSID 다중 응답 비교 카드**, 정상·의심 Probe Request/Response 비교 표, 이해도 퀴즈를 제공합니다.
- **실습 탭**: 실시간 Probe Request ↔ Probe Response 매칭 표, BSSID별 응답 SSID 집계 카드(미광고·통제 Probe 배지), 정상 기준 vs 현재 비교표, S5 실시간/오프라인 탐지 결과, `at0` DHCP ACK 유인 근거 및 프레임 원본 인스펙터를 제공합니다.

## 탐지 및 방어 포인트

- **탐지 근거 (S5)**: 단일 BSSID가 사전 Beacon 광고 없이 서로 다른 3개 이상 SSID의 Probe Request에 반복 응답하는 패턴, 그리고 존재하지 않는 무작위 SSID로 통제 Probe를 보냈을 때 동일 BSSID가 거짓 응답하는지 확인.
- **방어 대책**: 저장된 개방형(Open) Wi-Fi의 **자동 연결 해제**, 단말의 **MAC 랜덤화** 및 Directed Probe 최소화.

> ⚠️ 본인이 소유하거나 명시적으로 허가받은 격리된 실습 환경에서만 사용하세요.
