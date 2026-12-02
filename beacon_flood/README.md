# beacon_flood — Beacon Flood (가짜 SSID 대량 송출 DoS)

고정 이름에 숫자를 붙인 형태(예: `Free_WiFi_1`, `Free_WiFi_2` …)의 가짜 AP 이름(SSID)을 서로 다른 BSSID로 대량 송출해 주변 기기의 Wi-Fi 목록과 무선 채널을 혼잡하게 만드는 802.11 관리 프레임 DoS 공격입니다.

## 공격 원리

```text
[공격자 (mdk4/mdk3)] ──대량 Broadcast Beacon (다수 BSSID)──▶ [주변 Wi-Fi 기기 / 센서]
                                                            ├─ 검색 목록 혼잡
                                                            └─ 채널 점유율 상승
```

- Beacon은 연결·인증 없이 주변 모든 기기에 도달하는 브로드캐스트 관리 프레임입니다.
- 하나의 송신 장치가 짧은 시간에 다수의 신규 BSSID를 생성해 동일한 세부 설정(지원 전송률·보안 정보 요소)으로 반복 광고하는 패턴이 특징입니다.

## 파일 구성

| 파일 | 역할 |
| --- | --- |
| `et_beacon_flood.sh` | `mdk4`(또는 `mdk3`)로 숫자 접미사 기반 가짜 SSID 대량 송출 |
| `et_capture.sh` | 탐지 분석용 관리 프레임 PCAP 캡처 |

## 요구 도구 및 환경

- **도구**: `mdk4` (또는 `mdk3`), `tshark`/`tcpdump`, `iw`, `ip` (`sudo bash et_check_deps.sh`)
- **어댑터**: 단독 송출은 무선 어댑터 1개로 가능하며, 송출과 캡처를 동시에 진행하려면 2개를 권장합니다.

## 실행 방법

### 1. 대시보드 실습 탭 (권장 — 가상 랩 자동 지원 · 실시간 WIDS/WIPS 방어)
```text
session start                                       # 1) 정상 AP·가상 단말·센서 radio.pcapng 캡처 및 기준선 확보
session attack  (또는 beacon)                        # 2) Beacon Flood 송출 시작 (실시간 S4·OUI·단말 영향 관측)
session defend-allowlist                            # 3) 인가 BSSID/OUI 허용 목록 필터 + 가상 단말 BSSID 고정 토글
session defend-ratelimit                            # 4) WIDS/WIPS Beacon Rate-Limit 자동 억제 토글 (임계 30 PPS / S4)
session defend-channel                              # 5) RRM 회피 채널 전환 토글 (정상 AP·단말 CH 6 ↔ CH 11 대피)
detect                                              #    최신 세션 PCAP 오프라인 S4/S4-burst 스냅샷 분석
stop                                                # 6) 공격 송출만 중지 (캡처 유지 · 복구 관측)
session stop                                        # 7) 세션 종료 · 최종 자동 분석 · 어댑터/가상 랩 복원
```
> - 물리 무선 어댑터가 2개 미만이고 `mac80211_hwsim`이 사용 가능하면 **4라디오 가상 랩(`practice/beacon_lab.py`)** 이 자동 생성되어 정상 AP(`Beacon_Lab_AP`)와 격리 가상 단말(`wfsat-bf-victim`)의 Ping RTT·손실률·Wi-Fi 스캔 목록 오염을 실시간 계측합니다.
> - 실행 중에도 실시간 스트리밍 WIDS가 1초 단위 타임라인, S4/S4-burst, 비인가 OUI/LAA, 방어 차단 건수를 즉시 갱신하며, 세션을 종료(`session stop`)하면 `radio.pcapng`에 대해 오프라인 `et_detector.py --scenario beacon-flood` 자동 분석이 함께 수행됩니다.

### 2. CLI 가상 랩 실행 (`mac80211_hwsim`, 대시보드 실시간 연동)
```bash
# 터미널 1: 가상 랩 + 정상 AP + 가상 단말(영향 측정) + WIDS 센서
sudo python3 -m practice.beacon_lab
# (방어 옵션 포함 실행 예: --defend-allowlist --defend-ratelimit --defend-channel)

# 터미널 2: Beacon Flood 공격 실행 (Ctrl+C로 송출만 중지)
sudo python3 -m practice.beacon_lab --attack

# 상태 조회 / 잔여 상태 정리
sudo python3 -m practice.beacon_lab --status
sudo python3 -m practice.beacon_lab --cleanup
```

### 3. CLI 단독 실행 (물리 어댑터 / 합성 PCAP)
```bash
# 기본 실행 (Free_WiFi_1..30, 1000 pps, CH 6)
sudo bash beacon_flood/et_beacon_flood.sh

# 옵션 지정
sudo BF_BASE="Cafe_" BF_COUNT=50 BF_PPS=1000 BF_CHANNEL=6 \
     bash beacon_flood/et_beacon_flood.sh

# 별도 캡처 및 오프라인 탐지 분석
sudo bash beacon_flood/et_capture.sh
python3 detector/et_detector.py /tmp/et_logs/capture_*.pcap --scenario beacon-flood

# 무선 어댑터 없이 합성 PCAP으로 탐지기·타임라인 검증
python3 detector/make_sample_pcap.py /tmp/bf_sample.pcap --scenario beacon-flood
python3 detector/et_detector.py /tmp/bf_sample.pcap --scenario beacon-flood
```

### 주요 환경변수

| 변수 | 기본값 | 설명 |
| --- | --- | --- |
| `BF_BASE` | `Free_WiFi_` | 가짜 SSID 기본 접두사 (뒤에 1..N 숫자 부착) |
| `BF_COUNT` | `30` | 생성할 가짜 SSID 개수 |
| `BF_PPS` | `1000` | 초당 Beacon 전송 수 |
| `BF_CHANNEL` | config `channel` 또는 `6` | 송출 채널 |
| `interface` | 자동(2번째 또는 유일 무선) | 송출 어댑터 |

## 대시보드 학습 · 실습 연동

- **학습 탭**: 8초 관측 합성 예시와 정상 밀집 환경(1초)을 대조해 **초당 Beacon 수(PPS)**, **신규 BSSID 출현 수**, **IE 설정 일치 그룹 비율**을 비교합니다.
- **실습 탭**: `detector/et_detector.py --scenario beacon-flood`로 생성한 1초 단위 Beacon 막대 그래프(최대 120초)와 구간별 프레임 표, S4 패턴 관측 여부를 표시합니다. (세부 스키마는 [`detector/README.md`](../detector/README.md) 참고)

## 탐지 및 방어 포인트

- **실시간 스트리밍 + 오프라인 탐지 근거**: 높은 Beacon 수(PPS)만으로는 정상 밀집 환경과 구분하기 어렵습니다. **기준선 대비 급증 + 단시간 신규 BSSID 집중 + 동일 IE 지문 반복 + 숫자형 SSID 패턴(S4, 8개 이상) + 비숫자/랜덤 SSID 급증(S4-burst) + 비인가 OUI/LAA(임의 MAC)** 을 실시간(`BeaconEvidence`)과 오프라인(`et_detector.py`)에서 함께 대조합니다.
- **구현된 실시간 방어 대책 (3종)**:
  1. **인가 BSSID/OUI 허용 목록 & 단말 BSSID 고정 (`session defend-allowlist`)**: 정상 기준선에서 등록한 인가 AP만 허용하고 미등록 BSSID/OUI·LAA를 WIDS에서 실시간 격리하며, 가상 단말(`wpa_supplicant`)을 인가 BSSID에 고정해 스캔 목록 혼잡과 로밍 방해를 차단합니다.
  2. **WIDS/WIPS Beacon Rate-Limit 자동 억제 (`session defend-ratelimit`)**: 초당 비인가 Beacon 임계(기본 30 PPS) 또는 S4/S4-burst 탐지 시 실시간 경보를 발령하고, 초과 가짜 Beacon을 차단·집계하며 WIPS 자동 억제로 송출기를 격리해 채널 혼잡을 즉시 해소합니다.
  3. **RRM 회피 채널 전환 (`session defend-channel`)**: 공격이 집중된 채널(CH 6)에서 정상 AP와 가상 단말을 깨끗한 채널(CH 11)로 전환(`hostapd_cli chan_switch` / 채널 재구성)하고, 실제 Beacon 채널과 단말 Ping RTT·스캔 목록 복구를 검증합니다.

> ⚠️ 본인이 소유하거나 명시적으로 허가받은 격리된 실습 환경에서만 사용하세요.
