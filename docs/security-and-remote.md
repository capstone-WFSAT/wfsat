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

## 2. 원격 열람 (Tailscale + SSH 터널)

다른 기기에서 대시보드를 열람할 때는 브리지 포트(`5000`)를 방화벽으로 열지 말고 **SSH 포트 포워딩**을 사용합니다.

### A. 조회 전용 모드 (명령 실행 완전 비활성화)
1. 실습 호스트(Kali)에서 일반 사용자로 실행:
   ```bash
   WFSAT_HOST=127.0.0.1 WFSAT_PORT=5000 WFSAT_ENABLE_EXEC=0 python3 bridge.py
   ```
2. 접속 기기에서 SSH 터널 생성:
   ```bash
   ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:5500:127.0.0.1:5000 <계정>@<Tailscale주소>
   ```
3. 브라우저에서 `http://127.0.0.1:5500/` 접속 (종료: 터널 터미널 `Ctrl+C`).

### B. 저장된 탐지 결과 조회 모드 (`report` 전용)
실습 탭 콘솔에서 저장된 `detect.json`만 조회할 때 사용합니다.
```bash
WFSAT_HOST=127.0.0.1 WFSAT_PORT=5000 WFSAT_REPORT_ONLY=1 WFSAT_ENABLE_EXEC=1 python3 bridge.py
```
- 루프백(`127.0.0.1`)에서만 시작 가능하며, 인자 없는 `report` 명령만 허용하고 이벤트 입력·로그 조회는 `403`으로 차단합니다.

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

---

## 4. 격리 실습 체크리스트

- [ ] `WFSAT_HOST=127.0.0.1` 유지 (외부 개방 금지)
- [ ] 실습 외 원격 열람 시 `WFSAT_ENABLE_EXEC=0` 또는 `WFSAT_REPORT_ONLY=1` 사용
- [ ] 무선 공격 실습은 허가된 격리 공간·전용 장비에서만 수행
- [ ] 실습 종료 후 민감한 캡처·로그 파일 정리 또는 VM 스냅샷 복원
