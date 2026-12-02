# 브리지 보안 설정 및 원격 열람 가이드

`bridge.py`는 대시보드 정적 파일 서빙과 함께 화이트리스트 기반 명령 실행(`/api/exec`, `/api/practice`)을 제공합니다. 실습 환경에 맞는 안전한 실행 옵션과 SSH 원격 열람 절차를 정리합니다.

---

## 1. 기본 보안 원칙

- `bridge.py`는 기본적으로 **`127.0.0.1:5000`(루프백)** 에서만 수신합니다.
- `/api/exec`는 자체 로그인 인증이 없으므로, **`WFSAT_HOST=0.0.0.0`으로 외부에 노출한 상태에서 명령 실행을 켜 두지 마세요.**
- 격리된 Kali VM 안에서 `127.0.0.1`로 띄우고 VM 내부 브라우저로 접속하는 구성을 권장합니다.

```bash
# 로컬 실습 (권장)
sudo WFSAT_HOST=127.0.0.1 python3 bridge.py
```

---

## 2. 원격 열람 · 실습 접속 (Tailscale + SSH 터널)

다른 기기(노트북·Windows PC 등)에서 Kali의 대시보드에 접속할 때는 브리지 포트(`5000`)를 외부로 열지 말고 **Tailscale 사설망 + SSH 포트 포워딩**을 사용합니다.

### 1단계. Tailscale 설치 및 연결

**① Kali Linux (실습 호스트)**
```bash
# Tailscale 설치 및 서비스 시작
curl -fsSL https://tailscale.com/install.sh | sh
sudo systemctl enable --now tailscaled

# Tailscale 로그인 (콘솔에 출력되는 인증 URL을 브라우저에서 승인)
sudo tailscale up

# 할당된 Tailscale IPv4 주소(100.x.x.x) 확인
tailscale ip -4

# SSH 포트 포워딩을 위해 OpenSSH 서버 활성화
sudo systemctl enable --now ssh
```

**② 접속할 기기 (Windows / macOS / Linux)**
1. [Tailscale 공식 다운로드](https://tailscale.com/download)에서 앱을 설치하고 **Kali와 동일한 계정**으로 로그인합니다.
2. 터미널/PowerShell에서 Kali로 연결되는지 확인합니다:
   ```bash
   tailscale ping <Kali-Tailscale-IP>
   ```

> **참고**: 실습 중에는 Kali에서 Tailscale Exit Node 기능을 꺼 두세요. Exit Node가 켜져 있으면 기본 라우트가 변경되어 NAT 업링크 자동 감지에 영향을 줄 수 있습니다.

### 2단계. Kali에서 브리지 실행 + SSH 포트 포워딩

#### A. 조회 전용 모드 (명령 실행 비활성화 · 권장)
1. 실습 호스트(Kali)에서 일반 사용자로 실행:
   ```bash
   WFSAT_HOST=127.0.0.1 WFSAT_PORT=5000 WFSAT_ENABLE_EXEC=0 python3 bridge.py
   ```
2. 접속 기기(Windows PowerShell / macOS·Linux 터미널)에서 SSH 터널 생성:
   ```bash
   ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:5500:127.0.0.1:5000 <kali계정>@<Kali-Tailscale-IP>
   ```
3. 접속 기기 브라우저에서 `http://127.0.0.1:5500/` 접속 (종료: 터널 터미널 `Ctrl+C`).

#### B. 원격 실습 제어 모드 (본인 전용 Tailscale + SSH 터널 한정)
브리지 자체는 반드시 `127.0.0.1`에만 바인딩하고 SSH 터널을 통해서만 제어합니다.
```bash
# Kali 데스크톱 세션에서 실행 (Kali 화면에 새 콘솔 창 표시)
sudo -E WFSAT_HOST=127.0.0.1 WFSAT_PORT=5000 python3 bridge.py

# SSH로만 Kali에 접속한 헤드리스 환경
sudo WFSAT_HOST=127.0.0.1 WFSAT_PORT=5000 WFSAT_SESSION_CONSOLE=0 python3 bridge.py
```
그다음 위와 동일하게 SSH 터널(`-L 127.0.0.1:5500:127.0.0.1:5000`)을 열어 `http://127.0.0.1:5500/`으로 접속합니다. (헤드리스 환경에서 세션 진행 로그는 별도 SSH 세션에서 `python3 -m practice.console`로 실시간 확인할 수 있습니다.)

#### C. 저장된 탐지 결과 조회 모드 (`report` 전용)
실습 탭 콘솔에서 저장된 `detect.json`만 조회할 때 사용합니다.
```bash
WFSAT_HOST=127.0.0.1 WFSAT_PORT=5000 WFSAT_REPORT_ONLY=1 WFSAT_ENABLE_EXEC=1 python3 bridge.py
```
- 루프백(`127.0.0.1`)에서만 시작 가능하며, 인자 없는 `report` 명령만 허용하고 이벤트 입력·로그 조회는 `403`으로 차단합니다.

> 실습이 끝나면 SSH 터널을 `Ctrl+C`로 종료하고, 필요 시 `sudo tailscale down`으로 Tailscale 연결을 일시 중지할 수 있습니다.

---

## 3. 브리지 환경변수 참고

| 변수 | 기본값 | 설명 |
| --- | --- | --- |
| `WFSAT_HOST` | `127.0.0.1` | HTTP 수신 주소 |
| `WFSAT_PORT` | `5000` | HTTP 수신 포트 |
| `WFSAT_ENABLE_EXEC` | `1` | `0`이면 `/api/exec` 및 실습 실행 비활성화 |
| `WFSAT_REPORT_ONLY` | `0` | `1`이면 저장된 탐지 결과(`report`) 조회 전용 모드 |
| `WFSAT_SUDO` | `sudo -n` | 비root 실행 시 root 명령 앞에 자동 부착할 sudo (`""`로 끄기) |
| `WFSAT_EXEC_TIMEOUT` | `60` | 포그라운드 명령 최대 대기 시간(초) |
| `WFSAT_LOG_DIR` | `/tmp/et_logs` | 이벤트 로그·세션 상태·PCAP 저장 루트 |
| `WFSAT_SESSION_CONSOLE` | `1` | `session start` 시 전용 새 터미널 창 자동 실행 (`0`으로 끄기) |
| `WFSAT_TERMINAL` | *(자동)* | 새 콘솔 창에 사용할 터미널 강제 지정 (`qterminal`, `xfce4-terminal`, `xterm` 등) |

---

## 4. 격리 실습 체크리스트

- [ ] `WFSAT_HOST=127.0.0.1` 유지 (외부 개방 금지)
- [ ] 실습 외 원격 열람 시 `WFSAT_ENABLE_EXEC=0` 또는 `WFSAT_REPORT_ONLY=1` 사용
- [ ] 무선 공격 실습은 허가된 격리 공간·전용 장비에서만 수행
- [ ] 실습 종료 후 민감한 캡처·로그 파일 정리 또는 VM 스냅샷 복원
