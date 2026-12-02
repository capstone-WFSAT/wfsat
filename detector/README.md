# detector — 오프라인 PCAP 탐지 분석기

`et_detector.py`는 저장된 **PCAP / PCAPNG** 파일을 오프라인으로 분석해 **Evil Twin(S1~S3)**, **Beacon Flood(S4)**, **KARMA(S5)**, **WPS(S6)** 탐지 결과와 대시보드용 타임라인 JSON을 생성합니다.

## 탐지 신호

| 신호 | 내용 | 가중치 | 대상 |
| --- | --- | --- | --- |
| **S1** | ESSID 내 Zero-Width 문자(U+200B 등) 포함 | 0.45 | Evil Twin |
| **S2** | 정상 BSSID와 16진수 1 nibble만 다른 쌍둥이 MAC | 0.20 | Evil Twin |
| **S3** | 동일 ESSID의 암호화 하향 (`WPA/WPA2 → OPEN`) | 0.15 | Evil Twin |
| **S4** | 같은 접두사 + 숫자형 SSID가 서로 다른 BSSID 8개 이상에 등장, 또는 1초 내 신규 BSSID 10개+ 급증과 높은 PPS(30+)/동일 IE 지문(70%+) 집중 | — | Beacon Flood |
| **S5** | 단일 BSSID가 서로 다른 3개 이상 SSID의 Probe Request에 응답(또는 사전 Beacon 없는 다중 SSID 응답 / `WFSAT_ProbeTest_*` 통제 Probe 거짓 응답) | — | KARMA |
| **S6** | 동일 송신원이 단일 AP에 EAP-WSC 인증 4회+ 또는 `WSC_NACK` 3회+ 반복(또는 `M5~M8` 진행·AP Setup Locked 전환 관측) | — | WPS |

- **판정 기준**: `S1` 참이거나 `score ≥ 0.6` → **공격중** / `score ≥ 0.3` → **의심** / 그 외 → **정상**
- 단일 신호는 의심 단서이며, 실제 공격 여부는 프레임 순서·정상 로밍 가능성 등 다른 근거와 함께 확인합니다.

## 설치 및 실행

```bash
pip install -r requirements.txt

# 1) 터미널 리포트만 출력
python3 detector/et_detector.py capture.pcap

# 2) 대시보드 실습 탭 연동 (기본 경로: <WFSAT_LOG_DIR>/scenarios/<ID>/detect.json)
python3 detector/et_detector.py capture.pcap --scenario evil-twin
python3 detector/et_detector.py capture.pcap --scenario beacon-flood
python3 detector/et_detector.py capture.pcap --scenario karma
python3 detector/et_detector.py capture.pcap --scenario wps

# 3) 출력 JSON 경로 직접 지정 (리포트 생략 시 --quiet)
python3 detector/et_detector.py capture.pcap --scenario evil-twin --json /tmp/result.json --quiet
```

- 종료 코드: 탐지 항목이 있으면 `1`, 없으면 `0`, 입력/실행 오류는 `2`.

## 출력 JSON 구조

| 필드 | 설명 |
| --- | --- |
| `ap_table` | 관측된 AP 목록 (`ssid`, `bssid`, `channel`, `rssi`, `enc`, `status`, `pkt_rate`, `beacon_count`, `score`, `signals`) |
| `findings` | Evil Twin · Beacon Flood · KARMA 의심 항목 및 근거 목록 |
| `beacon_timeline` | 첫 Beacon 시각(`start_ms`) 기준 1초 구간(`bins`, 최대 120초)별 Beacon 수(`count`)·신규 BSSID 수(`new_bssids`)·처음 24개 프레임, 범위 초과 수(`outside_window`), 요약 지표(`metrics`: `peak_pps`, `avg_pps`, `peak_new_bssids`, `ie_dominant_ratio`) |
| `association_timeline` | 최대 500개의 802.11 연결·재연결 요청/응답 프레임(시각, 기기 MAC, AP BSSID, 상태 코드) |
| `karma_timeline` | Directed Probe Request ↔ Probe Response 매칭 쌍(`pairs`), BSSID별 응답 SSID 집계(`responders`), 통제 Probe 응답 지표(`metrics`) |
| `wps_timeline` | WPS 활성 AP(`wps_aps`), 송신원별 M1–M8·WSC_NACK 집계(`actors`), EAP-WSC 교환 이력(`exchanges`), 요약 지표(`metrics`) |
| `capture_source` | Beacon Flood · KARMA · WPS 분석 시 원본 파일명과 세션 ID 기록 |

## 검증용 합성 PCAP 생성

실제 무선 어댑터 없이 탐지 로직을 테스트할 때 `make_sample_pcap.py`를 사용합니다.

```bash
# Evil Twin 샘플
python3 detector/make_sample_pcap.py /tmp/sample.pcap
python3 detector/et_detector.py /tmp/sample.pcap --scenario evil-twin

# Beacon Flood 샘플 (번호형 SSID 급증 / 비숫자 랜덤 SSID 급증)
python3 detector/make_sample_pcap.py /tmp/bf_sample.pcap --scenario beacon-flood
python3 detector/et_detector.py /tmp/bf_sample.pcap --scenario beacon-flood

python3 detector/make_sample_pcap.py /tmp/bf_random.pcap --scenario beacon-flood-random
python3 detector/et_detector.py /tmp/bf_random.pcap --scenario beacon-flood

# KARMA 샘플 (PNL Directed Probe + 단일 BSSID 다중 응답 + 통제 Probe + 자동 연결)
python3 detector/make_sample_pcap.py /tmp/karma_sample.pcap --scenario karma
python3 detector/et_detector.py /tmp/karma_sample.pcap --scenario karma

# WPS 샘플 (WPS 활성 AP + 반복 M1–M4/WSC_NACK + 유효 M5–M8/WSC_DONE + AP 잠금 전환)
python3 detector/make_sample_pcap.py /tmp/wps_sample.pcap --scenario wps
python3 detector/et_detector.py /tmp/wps_sample.pcap --scenario wps
```
