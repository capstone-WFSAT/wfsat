# 실습 세션 및 장치 수명주기 운영 가이드

WFSAT 실습 탭의 패킷 기반 세션(`practice/session.py`, `practice/control.py`, `practice/devices.py`)이 장치를 배정하고, 증거를 보존하며, 종료 시 안전하게 복원하는 규칙을 정리합니다.

---

## 1. 세션 실행과 제어

```bash
# 프로젝트 루트에서 실행
sudo --preserve-env=DISPLAY,XAUTHORITY python3 bridge.py
```

실습 탭 버튼 또는 콘솔에서 아래 세션 명령을 사용합니다:

| 명령 | 동작 |
| --- | --- |
| `session start` | 시나리오에 필요한 장치/가상망 준비 + 연속 `tshark` 캡처 시작 |
| `session attack` | 정상 기준이 확보된 상태에서 공격 구간 시작 (정상 관측·캡처는 유지) |
| `session probe-test` | (KARMA) 존재하지 않는 무작위 테스트 SSID 3건 송출로 거짓 응답 능동 검증 |
| `session stop-attack` | 공격 작업만 중지해 복구 과정을 같은 시간축에서 비교 |
| `session stop` | 세션 소유 프로세스 종료, 장치·네트워크 복원, 원본 PCAP·로그 보존 |

---

## 2. 시나리오별 장치 · 네트워크 배정

- **영구 고정 없음**: 실행 시작 시 사용 가능한 유휴 무선 장치를 자연 정렬 순서대로 세션 슬롯에 배정합니다.
- **외부 자원 보호**: 기본 인터넷 업링크, IP가 할당된 활성 장치, 실행 중인 외부 AP는 배정·초기화에서 제외합니다. 전역 서비스 강제 종료(`airmon-ng check kill` 등)나 드라이버 강제 재적재는 수행하지 않습니다.

| 시나리오 | 배정 자원 | 캡처 출처 |
| --- | --- | --- |
| **Evil Twin** | 유휴 무선 장치 3개 (`normal_ap`, `fake_ap`, `radio`) + 별도 인터넷 업링크 | `radio.pcapng`, `normal.pcapng`, `fake.pcapng` |
| **Beacon Flood / WPS** | 유휴 무선 장치 2개 (`transmitter`, `radio`) — 외부 인터넷 업링크 불필요 | `radio.pcapng` (Beacon Flood는 종료 시 자동 오프라인 분석) |
| **KARMA** | 유휴 무선 장치 2개 (`transmitter`, `radio`) — 부족 시 `mac80211_hwsim` 3라디오 + `wfsat-karma-victim` 가상 랩 자동 구성 (업링크 없어도 `KARMA_NAT=0` 동작) | `radio.pcapng`, `karma_ap.pcapng`(`at0` 생성 시) · 종료 시 자동 S5 오프라인 분석 |
| **ARP 스푸핑** | 격리 4-네임스페이스 (`wfsat-client`, `wfsat-attacker`, `wfsat-gateway`, `wfsat-server`) — 무선 장치·외부 업링크 불필요 | `client.pcapng`, `gateway.pcapng`, `attacker.pcapng` + 실시간 `ip neigh` |

---

## 3. 패킷 기반 증거 및 판정 원칙

1. **관측 중심 판정**: 프로세스 생존 여부나 버튼 클릭만으로 공격 성공·클라이언트 이동을 표시하지 않고, 실제 캡처한 패킷과 `ip neigh`에서 산출합니다.
2. **정상 기준 자동 확보**:
   - **Evil Twin**: 정상 AP 광고 + 피해자 Association 성공 + EAPOL 1–4 또는 Data 프레임 관측 시 자동 확보
   - **KARMA**: Directed Probe Request(PNL 노출) 관측 시 자동 확보 (실기 모드에서는 무선 캡처 수신 기준도 허용)
   - **ARP 스푸핑**: 정상 `ip neigh` 매핑 + 단말 수신 ICMP Echo Reply(`TTL 63`) 관측 시 자동 확보
3. **출처와 번호 보존**: 화면은 최근 400개 프레임과 별도 이벤트/기준 근거를 유지하며, 프레임 클릭 시 `tshark` 원본 필드와 파일 내 번호(`출처 #번호`)를 확인할 수 있습니다.

---

## 4. 증거 파일 저장 및 실패 복구

- 세션 파일 경로: `<WFSAT_LOG_DIR>/practice/session_<시각>_<고유값>/`
  - `session.json`: 대시보드 폴링용 현재 세션 상태
  - `private/`: 소유자 전용(`0700`) — 원본 `*.pcapng`, 전체 필드 `frames.jsonl`, 프로세스 로그 보존 (종료 시 삭제·덮어쓰기 금지)
- CLI에서 `sudo python3 -m practice.arp_network` / `practice.evil_lab` / `practice.karma_lab`으로 직접 띄운 가상망은 `<WFSAT_LOG_DIR>/scenarios/<시나리오>/*_live.json`에 상태를 기록해 대시보드와 자동 연동됩니다.
- **중복 실행 방지**: `/run/lock/wfsat-session.lock`으로 호스트당 단일 세션을 보장합니다.
- **정리 실패 시 안전장치**: 장치 분리나 복원 실패가 발생하면 `cleanup_complete: false`로 기록되며, 관리자가 상태를 확인하기 전까지 새 세션을 임의로 재배정하지 않습니다.
