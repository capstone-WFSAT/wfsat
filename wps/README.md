# wps — WPS PIN 실습 · 가상 WPS AP · S6 탐지 (`hostapd` / `reaver` / `pixiewps`)

WPS(Wi-Fi Protected Setup) 8자리 PIN이 앞 4자리(10,000)·뒤 3자리(1,000)·체크섬 1자리로 나뉘어 검증되는 설계 약점을 이해하고, **격리된 가상 WPS AP(`mac80211_hwsim` + `hostapd`)** 환경에서 EAP-WSC(`M1~M8`, `WSC_NACK`, `WSC_DONE`) 프레임과 **S6 탐지·AP 잠금 방어**를 실시간으로 검증합니다.

## 공격 및 검증 원리

- **PIN 분할 검증 (최대 11,000회)**: `M4`에서 앞 4자리, `M6`에서 뒤 3자리를 따로 검증하며, 틀릴 때마다 `WSC_NACK`가 반환됩니다.
- **Pixie Dust (`WPS_PIXIE=1`)**: 일부 칩셋의 취약한 난수(E-S1/E-S2)를 이용해 `reaver -K 1` + `pixiewps`로 오프라인에서 PIN을 계산합니다.
- **온라인 PIN 반복 시도 (`WPS_PIXIE=0`)**: 가상 랩 기본 모드로, `M1~M4 / WSC_NACK` 반복 패턴(S6)과 AP 잠금(Lockout) 전환을 실시간 패킷으로 관측합니다.

## 요구 도구 및 환경

- **도구**: `hostapd`, `reaver`, `wash`, `pixiewps`, `tshark`, `iw`, `ip` (`sudo bash et_check_deps.sh`)
- **어댑터**:
  - **가상 랩(자동 기본)**: 물리 Wi-Fi 어댑터가 없어도 `mac80211_hwsim` 3라디오(`target_ap`·`transmitter`·`radio`)로 격리된 WPS 2.0 AP(`WPS_Lab_AP`)를 자동 구성합니다. (`WFSAT_WPS_VIRTUAL=auto|1|0`)
  - **실기 모드**: monitor 모드 지원 무선 어댑터 1~2개

## 실행 방법

### 1) 대시보드 실습 탭 (권장)
1. `sudo python3 bridge.py` 실행 후 브라우저에서 **WPS 공격 → 실습** 탭을 엽니다.
2. **1. 세션 시작 (`session start`)**으로 가상 WPS AP + `tshark` 연속 캡처를 시작하고 정상 기준(시도 0회 · `Locked=0`)을 확보합니다.
3. **2. PIN 공격 실행 (`session attack`)**으로 `M1~M4 / WSC_NACK` 폭증(S6)을 확인하고, **3. 유효 PIN 검증 (`session pin-test`)** 및 **4. WPS 잠금 적용 (`session lock-wps`)**으로 방어 전환을 관찰합니다.
4. **6. 전체 종료 (`session stop`)** 시 장치를 복원하고 `radio.pcapng`에 대해 자동으로 **S6 오프라인 탐지**를 실행합니다.

### 2) Kali 터미널 가상 랩 직접 실행 (대시보드 실시간 연동)
```bash
# 터미널 1: 가상 WPS AP + tshark 캡처 + 대시보드 실시간 연동
sudo python3 -m practice.wps_lab

# 터미널 2: WPS PIN 반복 시도 (Ctrl+C로 시도만 중지, 가상 AP·캡처 유지)
sudo python3 -m practice.wps_lab --attack

# 유효 PIN 등록 흐름(M1–M8 / WSC_DONE) 검증 / WPS 잠금(Lockout) 적용
sudo python3 -m practice.wps_lab --pin-test
sudo python3 -m practice.wps_lab --lock

# 상태 확인 및 정리
sudo python3 -m practice.wps_lab --status
sudo python3 -m practice.wps_lab --cleanup
```

### 3) 단독 스크립트 / 오프라인 합성 PCAP 테스트
```bash
# 단독 스크립트 (대상 미지정 → wash 스캔, BSSID 지정 → reaver 실행)
sudo bash wps/et_wps_attack.sh
sudo WPS_BSSID=AA:BB:CC:11:22:33 WPS_CHANNEL=6 bash wps/et_wps_attack.sh

# 무선 어댑터 없이 오프라인 S6 탐지기 검증
python3 detector/make_sample_pcap.py /tmp/wps_sample.pcap --scenario wps
python3 detector/et_detector.py /tmp/wps_sample.pcap --scenario wps
```

### 주요 환경변수

| 변수 | 기본값 | 설명 |
| --- | --- | --- |
| `WFSAT_WPS_VIRTUAL` | `auto` | `auto`(유휴 어댑터 부족 시 hwsim 자동 전환), `1`(강제 가상), `0`(실기 전용) |
| `WPS_ESSID` / `WPS_LAB_PIN` | `WPS_Lab_AP` / `12345670` | 가상 WPS AP SSID 및 검증용 8자리 PIN |
| `WPS_BSSID` / `WPS_CHANNEL` | 자동 / `6` | 대상 AP BSSID 및 채널 |
| `WPS_PIXIE` | 가상 `0` / 실기 `1` | `1`=Pixie Dust, `0`=온라인 PIN 반복 |
| `WPS_SCAN_SECS` | `15` | 대상 미지정 시 `wash` 스캔 시간(초) |

## 대시보드 학습 · 실습 연동

- **학습 탭**: 8자리 PIN 분할 검증(`10⁴ + 10³ = 11,000`)과 `M1~M8` 단계 비교 카드, 단계별 EAP-WSC 메시지 표 및 5단계 토폴로지를 제공합니다.
- **실습 탭**: 가상 WPS AP 자동 구성, 송신원별 `M1~M8` 진행 카드, 정상 기준 vs 현재 비교, `EAP-WSC` 필터링/프레임 인스펙터, S6 실시간·오프라인 탐지 및 `help wps` 콘솔 가이드를 제공합니다.

## 탐지 및 방어 포인트

- **탐지 근거 (S6)**: 동일 송신원에서 짧은 시간 내 다수의 `EAP-WSC(M1~M4)` 인증 시도(≥ 4회) 및 `WSC_NACK` 반복(≥ 3회), `M5~M8` 진행 관측.
- **방어 대책**: 공유기 관리 페이지에서 **WPS 기능 비활성화**, 불가피할 경우 연속 실패 시 **AP Setup Lockout (`Locked=1`)** 활성화 및 최신 펌웨어 유지.

> ⚠️ 본인이 소유하거나 명시적으로 허가받은 격리된 실습 환경에서만 사용하세요.
