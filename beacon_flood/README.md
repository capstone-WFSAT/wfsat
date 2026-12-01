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

### 1. 대시보드 실습 탭 콘솔 (권장 — 세션 동시 캡처)
```text
beacon                                              # 1) 송출 + 센서 radio.pcapng 동시 캡처 세션 시작
detect                                              # 2) 최신 세션 PCAP 자동 분석 (S4 패턴 · PPS · IE 일치율)
stop                                                # 3) 공격 송출만 중지 (캡처 유지 · 복구 관측)
session stop                                        # 4) 세션 종료 · 최종 자동 분석 · 어댑터 복원
```
> - 세션이 실행 중일 때는 어댑터 충돌을 막기 위해 별도의 `capture` 실행이 차단되며, 대신 세션이 연속 수집 중인 `radio.pcapng`를 `detect` 또는 **세션 PCAP 분석** 버튼으로 즉시 분석할 수 있습니다.
> - 세션을 종료(`session stop`)하면 수집된 `radio.pcapng`에 대해 자동으로 `et_detector.py --scenario beacon-flood`가 실행되어 결과가 갱신됩니다.

### 2. CLI 단독 실행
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

- **탐지 근거**: 높은 Beacon 수(PPS)만으로는 정상 밀집 환경과 구분하기 어렵습니다. **기준선 대비 급증 + 단시간 신규 BSSID 집중 + 동일 IE(지원 전송률·RSN) 반복 + 숫자형 SSID 패턴(S4, 기본 8개 이상)** 을 함께 대조합니다.
- **방어 대책**: WIDS/WIPS 기반 비정상 Beacon 속도 탐지, 관리 인프라의 Beacon rate-limit 및 비인가 OUI/BSSID 모니터링.

> ⚠️ 본인이 소유하거나 명시적으로 허가받은 격리된 실습 환경에서만 사용하세요.
