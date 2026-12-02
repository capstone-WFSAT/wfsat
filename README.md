# WFSAT — WiFi Frame Security Analysis Tool

무선·LAN 네트워크 공격을 **학습(이론) → 실습(라이브 캡처) → 탐지/분석** 흐름으로 이해하고 검증하는 교육용 보안 시각화 대시보드입니다. ([버전: 2.16.1](VERSION))

> ⚠️ **본인이 소유하거나 명시적으로 허가받은 격리된 실습 환경에서만 사용하세요.**

---

## 대시보드 구성

브라우저 상단 우측에서 **학습**과 **실습** 모드를 전환합니다.

| 모드 | 용도 | 데이터 출처 |
| --- | --- | --- |
| **학습 (이론)** | 공격 원리·5단계 토폴로지·핵심 비교 카드(AP 비교, ARP 테이블 변화 등)·이해도 퀴즈 제공 | 내장 목업 데이터 (`dashboard_html/scenarios.js`) — 브리지 없이 브라우저만으로도 동작 |
| **실습 (라이브)** | 실제 공격 실행, 패킷 캡처, 정상 기준 vs 공격 구간 비교, 프레임 원본 필드 조회 | `bridge.py`의 `/api/state` (세션별 `tshark` PCAP·`frames.jsonl`·로거 이벤트) |

---

## 빠른 시작

### 1. 의존성 점검 (Kali Linux)
```bash
bash et_check_deps.sh --check-only   # 누락 도구 점검만
sudo bash et_check_deps.sh           # 누락 도구 자동 설치
sudo apt install -y python3-scapy    # 오프라인 탐지기(detector)용 패키지 (또는 가상환경에서 pip install -r requirements.txt)
```

### 2. 대시보드 브리지 실행
프로젝트 루트(`wfsat/`)에서 실행한 뒤 브라우저로 `http://127.0.0.1:5000/`에 접속합니다.

```bash
# 권장: Kali 데스크톱에서 실행 (실습 세션 전용 새 터미널 창 + AP 정보 창 지원)
sudo -E python3 bridge.py

# SSH/헤드리스 환경 (새 GUI 터미널 창 없이 실행)
sudo WFSAT_SESSION_CONSOLE=0 python3 bridge.py
```

- `sudo -E`는 현재 데스크톱 세션의 `DISPLAY`/`XAUTHORITY` 등 환경변수를 유지해 `session start` 시 전용 콘솔 창이 정상적으로 열리게 합니다.
- 세션별 장치 배정·초기화·PCAP 보존 규칙은 [실습 세션 운영 가이드](docs/practice-guide.md)를 참고하세요.

### 3. 다른 기기에서 원격 접속 (Tailscale + SSH 터널)
브리지 포트를 외부(`0.0.0.0`)로 열지 않고 Tailscale 사설망과 SSH 포트 포워딩으로 안전하게 접속합니다.

```bash
# [Kali] Tailscale 설치·로그인 및 SSH 서버 활성화
curl -fsSL https://tailscale.com/install.sh | sh
sudo systemctl enable --now tailscaled ssh
sudo tailscale up
tailscale ip -4   # 할당된 100.x.x.x 주소 확인
```

접속할 기기(Windows/macOS 등)에도 같은 계정으로 Tailscale을 설치·로그인한 뒤 SSH 터널을 엽니다:

```bash
# [내 PC] SSH 로컬 포트 포워딩 후 브라우저에서 http://127.0.0.1:5500/ 접속
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:5500:127.0.0.1:5000 <kali계정>@<Kali-Tailscale-IP>
```

- 조회 전용·원격 실습 모드·보안 체크리스트 등 상세 설정은 [보안 및 원격 접속 가이드](docs/security-and-remote.md)를 참고하세요.

---

## 지원 공격 시나리오 (5종)

각 공격의 상세 원리, 요구 장비, CLI/대시보드 실행 방법은 해당 폴더의 `README.md`에 정리되어 있습니다.

| 공격 | 폴더 문서 | 계층 / 핵심 도구 | 필요 환경 |
| --- | --- | --- | --- |
| **Evil Twin** | [`evil_twin/README.md`](evil_twin/README.md) | Rogue AP · `hostapd`, `dnsmasq`, `aireplay-ng`, `mac80211_hwsim` | 가상 랩 자동 지원 (또는 무선 어댑터 3개 + 인터넷 업링크) |
| **Beacon Flood** | [`beacon_flood/README.md`](beacon_flood/README.md) | 802.11 관리 프레임 DoS · `mdk4`/`mdk3`, `mac80211_hwsim` | 가상 랩 자동 지원 (또는 무선 어댑터 1~2개) |
| **KARMA** | [`karma/README.md`](karma/README.md) | Probe Response 위장 · `airbase-ng -P`, `dnsmasq`, `mac80211_hwsim` | 가상 랩 자동 지원 (또는 무선 어댑터 2개) |
| **ARP 스푸핑** | [`arp_spoofing/README.md`](arp_spoofing/README.md) | LAN L2/L3 MITM · `arpspoof`, `ip netns` | Kali VM 단독 (격리 가상망 내장, 무선 어댑터 불필요) |
| **WPS 공격** | [`wps/README.md`](wps/README.md) | WPS PIN / Pixie Dust · `hostapd`, `reaver`, `wash`, `pixiewps`, `mac80211_hwsim` | 가상 WPS AP 자동 지원 (또는 무선 어댑터 2개) |

---

## 오프라인 PCAP 탐지 분석

저장된 PCAP/PCAPNG 파일을 분석해 Evil Twin(S1~S3), Beacon Flood(S4), KARMA(S5), WPS(S6) 탐지 결과 및 타임라인 JSON을 생성합니다. 자세한 내용은 [`detector/README.md`](detector/README.md)를 참고하세요.

```bash
python3 detector/et_detector.py capture.pcap --scenario evil-twin
python3 detector/et_detector.py capture.pcap --scenario beacon-flood
python3 detector/et_detector.py capture.pcap --scenario karma
python3 detector/et_detector.py capture.pcap --scenario wps
```

---

## 대시보드 명령 콘솔 주요 별칭

실습 탭 하단 콘솔에서 화이트리스트에 등록된 명령만 실행할 수 있으며, `help`를 입력하면 현재 시나리오의 다음 단계를 안내합니다.

| 명령 / 별칭 | 설명 |
| --- | --- |
| `session start` / `attack` / `defend-*` / `probe-test` / `pin-test` / `lock-wps` / `stop-attack` / `stop` | 패킷 기반 실습 세션 시작 · 공격 실행 · 시나리오별 방어 토글(PMF/WPA3/로밍차단/허용목록/Rate-Limit/채널전환/정적ARP/DAI 등) · 검증 · 중지 · 전체 종료 |
| `help` (`help evil` · `help beacon` · `help karma` · `help arp` · `help wps`) | 현재 시나리오 단계별 실행 안내 |
| `deps` · `iface` · `wifi` · `config` | 의존성 점검 · 무선 인터페이스 및 `et_config.conf` 조회 |
| `ap` · `attack` · `beacon` · `karma` · `arp` · `wps` | 시나리오별 공격 실행 (세션 경로 연동) |
| `capture` · `detect` · `stop` (`stop all`) | 관리 프레임 캡처 · PCAP 분석 · 실행 중 공격 중지 |

---

## 프로젝트 구조

```text
wfsat/
├─ README.md                 # 프로젝트 및 대시보드 전체 안내 (본 문서)
├─ VERSION                   # 현재 버전 (2.16.1)
├─ bridge.py                 # HTTP 대시보드 서빙 및 /api/state·/api/exec·/api/practice 브리지
├─ et_config.conf            # 공용 설정 (인터페이스, log_dir, dashboard_url 등)
├─ et_logger.sh              # JSONL 이벤트 및 et_summary.json 기록
├─ et_check_deps.sh          # 필수 도구 점검/설치 스크립트
├─ et_stop.sh                # 실행 중인 공격 프로세스 일괄 중지
├─ dashboard_html/           # 프론트엔드 정적 파일 (index.html, app.js, scenarios.js, *-practice.js, styles.css)
├─ practice/                 # 패킷 기반 실습 세션 엔진 (session.py, control.py, console.py, devices.py, packets.py, *_lab.py, arp_network.py)
├─ detector/                 # 오프라인 PCAP 탐지 분석기 및 README.md
├─ evil_twin/                # Evil Twin 스크립트 및 README.md
├─ beacon_flood/             # Beacon Flood 스크립트 및 README.md
├─ karma/                    # KARMA 스크립트 및 README.md
├─ arp_spoofing/             # ARP 스푸핑 스크립트 및 README.md
├─ wps/                      # WPS 공격 스크립트 및 README.md
└─ docs/
   ├─ practice-guide.md      # 실습 세션 수명주기·장치 배정·증거 보존 규칙
   └─ security-and-remote.md # 브리지 보안 설정·환경변수·Tailscale/SSH 원격 열람
```

---

## 자주 겪는 문제

- **Evil Twin에서 가짜 AP가 안 보임**: `xterm` 미설치 시 `sudo apt install -y xterm`으로 설치하거나, SSH 환경에서는 `AIRGEDDON_WINDOWS_HANDLING=tmux`를 사용합니다.
- **ARP 스푸핑 실습망이 이미 존재한다는 오류**: 이전 실행이 강제 종료되어 `wfsat-*` 네임스페이스가 남았을 때 `sudo python3 -m practice.arp_network --cleanup`으로 정리합니다.
- **실습 탭이 비어 있거나 연결 오류 표시**: 프로젝트 루트에서 `sudo -E python3 bridge.py`가 실행 중인지 확인하고, 브라우저를 새로고침(`Ctrl+F5`)하세요.
