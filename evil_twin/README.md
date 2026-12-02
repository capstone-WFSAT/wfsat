# evil_twin — Evil Twin (사칭 AP · 스니핑 공격)

정상 AP와 **동일한 이름(SSID)** 의 개방형 가짜 AP를 띄우고, Deauthentication 프레임으로 피해자를 원래 AP에서 강제 해제해 가짜 AP로 유인한 뒤 트래픽을 관찰·가로채는 공격입니다.

## 공격 원리

```text
[정상 AP (WPA2)] ◀──정상 연결── [피해 기기]
                                    │  1) 위조 Deauth로 기존 연결 해제 유도
                                    ▼
[가짜 AP (OPEN)] ◀──재연결 시도── [피해 기기] ──▶ DHCP / 트래픽 경로 변경
```

1. **정상 AP 운영**: WPA2 정상 AP(`test_lab`)와 무선 연속 캡처(`radio`)를 동시에 시작합니다.
2. **가짜 AP 생성**: 동일 SSID·유사 BSSID·개방형(`OPEN`) 설정의 사칭 AP를 송출합니다.
3. **연결 해제 유인**: 가짜 AP의 실제 Beacon이 관측된 뒤 전용 모니터 장치(`radio`)에서 Deauth 프레임을 전송합니다.
4. **전후 비교**: 정상 기준 구간과 공격 구간의 SSID 원본 바이트, BSSID, RSN 보안 설정, 연결·재연결 타임라인, 데이터 프레임 BSSID를 비교합니다.

## 파일 구성

| 파일 | 역할 |
| --- | --- |
| `lab_victim_ap.sh` | 실습용 정상/가짜 AP(`hostapd` + `dnsmasq` + NAT) 실행 |
| `et_sniffing_attack.sh` | 단독 CLI 실행용 Evil Twin 스니핑 공격 스크립트 |
| `et_scan.sh` | 주변 AP 스캔 후 `et_config.conf`에 대상 정보 저장 |
| `lab_ap_interface.sh` · `lab_ap_options.sh` · `lab_ap_window.sh` | AP 인터페이스 준비·옵션·정보 창 보조 모듈 |

## 요구 도구 및 환경

- **도구**: `hostapd`, `dnsmasq`, `iptables`, `aireplay-ng`, `tshark`, `iw`, `ip` (`sudo bash et_check_deps.sh`)
- **하드웨어**:
  - 별도 인터넷 업링크 1개 (예: 유선 `eth0`)
  - 유휴 무선 어댑터 3개 (세션 시작 시 자동 배정: `normal_ap`, `fake_ap`, `radio` — AP·monitor 모드 지원 필요)

## 실행 방법

### 1. 대시보드 실습 탭 (권장 · 패킷 기반 세션 · 가상 랩 자동 지원)
브리지(`sudo --preserve-env=DISPLAY,XAUTHORITY python3 bridge.py`)를 실행하고 **Evil Twin → 실습** 탭 콘솔에서 순서대로 진행합니다.

- 유휴 무선 어댑터가 3개 미만인 Linux 환경에서는 `mac80211_hwsim` 기반 가상 무선 랩(4라디오 + 격리 네임스페이스 `wfsat-et-victim` 가상 단말)이 자동으로 구성됩니다. (`WFSAT_EVIL_VIRTUAL=1`로 강제, `0`으로 비활성화 가능)

1. `session start` — 무선 장치 3개 배정(또는 `mac80211_hwsim` 가상 랩 자동 생성), 정상 AP 생성, `radio` 연속 캡처 시작
2. 실기: 피해자 기기를 정상 AP에 연결 / 가상 랩: 가상 단말이 자동 WPA2 접속·DHCP·ping → **정상 기준 자동 확보**
3. `session attack` — 가짜 AP(OPEN) 생성 및 실제 Beacon 확인 후 Deauth 시작
4. **방어 적용·검증** (공격 중 또는 공격 전후 언제든 토글 가능):
   - `session defend-pmf` — 정상 AP(및 가상 단말)에 **802.11w PMF 필수**(`ieee80211w=2`, `WPA-PSK-SHA256`) 적용/해제 → 비보호 Deauth 무시 및 정상 AP 연결 유지 관측
   - `session defend-wpa3` — 정상 AP(및 가상 단말)에 **WPA3-SAE + PMF 필수**(`wpa_key_mgmt=SAE`, `ieee80211w=2`) 적용/해제 (hostapd/드라이버가 SAE 미지원 시 WPA2-PSK-SHA256 + PMF 필수로 자동 폴백)
   - `session block-open` — 가상 단말(`wfsat-et-victim`)의 `key_mgmt=NONE` 프로필 제거/복원 → 동일 SSID 사칭 OPEN AP 자동 로밍 차단 검증
5. `session stop-attack` — 가짜 AP와 Deauth만 중지(정상 AP와 캡처는 유지해 복구 비교 및 방어 후 재공격 검증 가능)
6. `session stop` — 모든 프로세스 정리 및 장치/가상 랩 원래 상태 복원 (PCAP·`frames.jsonl` 보존)

### 2. 콘솔 가상 랩 실행 + 대시보드 실시간 연동 (`practice.evil_lab`)
물리 Wi-Fi 어댑터 없이 터미널에서 직접 실습하면서 대시보드(`http://127.0.0.1:5000`)에 실시간 패킷·증거를 연동할 수 있습니다.

```bash
# 터미널 1: mac80211_hwsim 가상 랩 + 정상 AP + 가상 피해자 단말 + 대시보드 실시간 연동
sudo python3 -m practice.evil_lab
# 방어 모드로 바로 시작할 때:
sudo python3 -m practice.evil_lab --pmf 2 --block-open    # WPA2-PSK-SHA256 + PMF 필수 + Open 로밍 차단
sudo python3 -m practice.evil_lab --wpa3 --block-open     # WPA3-SAE + PMF 필수 + Open 로밍 차단

# 터미널 2: 가짜 OPEN AP + Deauth 공격 (Ctrl+C 시 공격만 중지, 정상 AP·대시보드 유지)
sudo python3 -m practice.evil_lab --attack
# (또는 터미널 1에 출력된 fake_ap/radio 인터페이스로 lab_victim_ap.sh + aireplay-ng 수동 실행도 자동 감지)

# 상태 확인 / 잔여 네임스페이스 정리
sudo python3 -m practice.evil_lab --status
sudo python3 -m practice.evil_lab --cleanup
```

### 3. 단독 CLI 실행 (레거시 스크립트)
```bash
# 1) 피해 AP 생성 (대상 자동 등록)
sudo LAB_OPEN=1 bash evil_twin/lab_victim_ap.sh          # 개방형(OPEN)
sudo LAB_PMF=2 bash evil_twin/lab_victim_ap.sh           # WPA2-PSK-SHA256 + PMF 필수(802.11w)
sudo LAB_WPA3=1 bash evil_twin/lab_victim_ap.sh          # WPA3-SAE + PMF 필수(802.11w)

# 2) 공격 실행 (외부 AP 대상일 땐 먼저 bash evil_twin/et_scan.sh)
sudo bash evil_twin/et_sniffing_attack.sh

# 3) 종료
sudo bash et_stop.sh
```

> SSH/헤드리스 환경에서는 `AIRGEDDON_WINDOWS_HANDLING=tmux`를 지정해 `xterm` 대신 `tmux`로 실행할 수 있습니다.

## 대시보드 학습 · 실습 연동

- **학습 탭**: `정상 AP vs 가짜 AP` 비교 카드, 5단계 토폴로지, 연결 타임라인 예시, 이해도 확인 퀴즈를 제공합니다.
- **실습 탭**: `radio`·`normal`·`fake` PCAP에서 추출한 실시간 AP 비교, 정상 기준 vs 현재 비교표, 변화 타임라인, 프레임 원본 필드 인스펙터를 제공합니다.
  - 가짜 AP가 관측됐다는 이유만으로 피해자 이동을 단정하지 않으며, 실제 피해자 데이터 프레임의 BSSID와 AP 측 DHCP ACK를 별도로 구분해 표시합니다.

## 탐지 및 방어 포인트

- **탐지 근거**: 동일 표시 SSID의 미등록 BSSID 등장(S2), 암호화 하향 `WPA2 → OPEN`(S3), SSID 내 Zero-Width 문자(S1), Deauth 폭증 후 다른 BSSID로의 재연결 시퀀스. (정상 멀티-AP 로밍과 구분하기 위해 단일 지표로 확정하지 않음)
- **방어 대책**: **802.11w PMF(관리 프레임 보호)** 및 **WPA3 / 802.1X** 적용으로 위조 Deauth와 사칭 AP 접속을 근본적으로 차단합니다. (공격 AP에 대한 역-Deauth/재밍은 불법이므로 방어 범위에서 제외)

## 실기 검증 참고 (RTL8192EU 등)

- 가상 모니터 인터페이스(`capmon`)에서 무수신이 발생하는 드라이버에서는 **전용 물리 인터페이스 자체를 monitor 모드로 전환**하는 방식이 안정적입니다(현재 세션 기본 동작).
- `rtl8xxxu` 등에서 `Failed to read beacon valid bit` 오류로 AP가 보이지 않을 경우, 정상 AP를 종료한 뒤 해당 USB 인터페이스만 재연결·초기화해야 합니다.
- 자세한 세션 장치 배정과 증거 보존 규칙은 [`docs/practice-guide.md`](../docs/practice-guide.md)를 참고하세요.

> ⚠️ 본인이 소유하거나 명시적으로 허가받은 격리된 실습 환경에서만 사용하세요.
