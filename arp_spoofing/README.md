# arp_spoofing — ARP 스푸핑 (중간자, MITM)

같은 LAN에서 **ARP에 인증 절차가 없다**는 약점을 악용합니다. 피해자에게는 `"게이트웨이 = 공격자 MAC"`, 게이트웨이에게는 `"피해자 = 공격자 MAC"`이라는 위조 ARP Reply를 양방향으로 반복 주입해 둘 사이 트래픽이 공격자를 거치도록(MITM) 만듭니다. 공격자가 `ip_forward=1`을 켜 두므로 피해자는 통신이 끊기지 않은 것처럼 느끼지만, 중간 홉이 하나 늘어 패킷 TTL이 1 감소(`63 → 62`)합니다.

## 공격 원리

```text
[피해 단말] ──(원래 직접 통신, TTL 63)──▶ [게이트웨이] ──▶ [서버]
     │  위조 ARP: "게이트웨이는 나(공격자)"
     ▼
[피해 단말] ──▶ [공격자 (ip_forward=1, 중계)] ──▶ [게이트웨이] ──▶ [서버]
                    ▲ 위조 ARP: "피해자는 나"           (TTL 62)
```

## 요구 도구 및 환경

- **도구**: `dsniff`(`arpspoof`), `ip`, `sysctl`, `tshark`, `ping`, `tcpdump` (`sudo bash et_check_deps.sh`)
- **환경**: Kali VM 한 대만으로 실습 가능 (무선 어댑터 불필요 — 내장 4-네임스페이스 격리 가상망 사용)

## 격리 가상 실습망 구조 (`practice/arp_network.py`)

Kali 외부 업링크와 완전히 분리된 4개 네트워크 네임스페이스를 생성합니다.

```text
[wfsat-client]                [wfsat-gateway]                   [wfsat-server]
 client0 ---veth--- cl-br ─┐
                           ├─ br-lan (192.0.2.1/24)
 [wfsat-attacker]          │
  atk0 ---veth--- atk-br ──┘
                      server-lan0 (198.51.100.1) ---veth--- server0 (198.51.100.2)
```

| 역할 | 네임스페이스(기본) | 인터페이스 | IPv4 주소 |
| --- | --- | --- | --- |
| 가상 단말 | `wfsat-client` | `client0` | `192.0.2.2/24` |
| 가상 공격자 | `wfsat-attacker` | `atk0` | `192.0.2.3/24` |
| 가상 게이트웨이 | `wfsat-gateway` | `br-lan` (`cl-br`, `atk-br`) | `192.0.2.1/24` |
| 가상 게이트웨이 | `wfsat-gateway` | `server-lan0` | `198.51.100.1/24` |
| 테스트 서버 | `wfsat-server` | `server0` | `198.51.100.2/24` |

*(다른 접두사가 필요하면 `--prefix <이름>`으로 지정할 수 있습니다.)*

---

## 실행 방법

### 방법 1 — 대시보드 실습 탭에서 직접 실행
`sudo python3 bridge.py` 실행 후 브라우저에서 **ARP 스푸핑 → 실습** 탭을 엽니다.
1. `1. 세션 시작 (가상망+캡처)` (또는 콘솔 `session start`) — 4개 네임스페이스 + 3곳(`client0`·`br-lan`·`atk0`) `tshark` 캡처 + 2초 주기 `ping` 시작 → 정상 기준(원래 MAC · `TTL 63`) 자동 확보
2. `2. ARP 스푸핑 실행` (`session attack`) — 양쪽 ARP 테이블 오염, `TTL 63 → 62`, `atk0` 가로채기 프레임 실시간 확인
3. `3. 정적 ARP 방어 적용` (`session defend-static`) — `wfsat-client`/`wfsat-gateway`에 `ip neigh replace ... nud permanent` 적용해 위조 ARP Reply 무시 및 `TTL 63` 유지 검증
4. `4. 브리지 DAI 방어 적용` (`session defend-dai`) — `wfsat-gateway`의 `br-lan` 브리지에 `nftables`(또는 `ebtables`) IP–MAC–포트 바인딩 필터를 적용해 위조 ARP를 브리지 인그레스에서 드롭(차단 카운터 실시간 확인)
5. `5. 공격 중지 (복구 확인)` (`session stop-attack`) — 정상 ARP 재전송으로 원래 MAC · `TTL 63` 복귀 확인
6. `세션 PCAP 분석 (S7)` (`detect`) / `6. 전체 종료` (`session stop`) — 4개 네임스페이스 정리 및 `gateway.pcapng` S7 오프라인 자동 분석·PCAP 보존

### 방법 2 — Kali 터미널 빠른 실행 (대시보드 자동 연동)
```bash
# 터미널 1: 가상망 + 2초 자동 ping + tshark 캡처 (대시보드 실습 탭 실시간 반영)
sudo python3 -m practice.arp_network

# 터미널 2: 양방향 스푸핑 + ip_forward=1 일괄 실행 (종료: Ctrl+C)
sudo python3 -m practice.arp_network --attack

# 터미널 3 (선택): 공격 중 실시간 방어 적용 검증
sudo python3 -m practice.arp_network --defend-static on
sudo python3 -m practice.arp_network --defend-dai on
```

### 방법 3 — Kali 터미널 세분화 실습 (8단계 · DoS → MITM → 복구 체험)
`--poison`은 `ip_forward`를 건드리지 않으므로, 포워딩이 꺼진 통신 단절(DoS)에서 포워딩을 켜 MITM으로 전환되는 과정을 한 단계씩 체감할 수 있습니다. (대시보드 실시간 연동)

```bash
# 1) 가상망만 시작 (수동 ping 모드) — 터미널 1
sudo python3 -m practice.arp_network --no-ping

# 2) 정상 통신 확인 (TTL 63 · 정상 기준 자동 확보) — 터미널 2
sudo python3 -m practice.arp_network --ping 3

# 3) 공격 전 MAC·ARP 테이블 확인 — 터미널 2
sudo python3 -m practice.arp_network --status

# 4) 공격자 LAN ARP 탐색 (대상 MAC 수집) — 터미널 2
sudo python3 -m practice.arp_network --scan

# 5) ip_forward=0 상태로 위조 ARP만 주입 (통신 단절/DoS 체험) — 터미널 3
sudo python3 -m practice.arp_network --poison both
#    → 터미널 2에서 --ping 3 실행 시 패킷이 공격자에서 드롭되어 100% 손실

# 6) 공격자 ip_forward=1 켜기 → MITM 전환 (TTL 63 → 62) — 터미널 2
sudo python3 -m practice.arp_network --forward on
sudo python3 -m practice.arp_network --ping 3
sudo python3 -m practice.arp_network --status

# 7) 공격자(atk0)에서 가로채는 패킷 직접 감청 — 터미널 2
sudo python3 -m practice.arp_network --ping 5 &
sudo python3 -m practice.arp_network --sniff 10

# 8) 터미널 3(--poison) Ctrl+C → 정상 ARP·TTL 63 복구 확인 후 터미널 1 Ctrl+C 종료
sudo python3 -m practice.arp_network --forward off
sudo python3 -m practice.arp_network --status
sudo python3 -m practice.arp_network --ping 3
```
*(비정상 종료로 잔여 네임스페이스가 남았을 때: `sudo python3 -m practice.arp_network --cleanup`)*

### 방법 4 — 일반 LAN에서 스크립트 단독 실행 및 실시간/오프라인 탐지(S7)
```bash
# 공격 단독 실행 (tshark가 있으면 arp_lan_*.pcapng 자동 캡처 + 종료 시 S7 오프라인 분석)
sudo ARP_TARGET=192.168.10.24 ARP_GATEWAY=192.168.10.1 ARP_IFACE=eth0 \
     bash arp_spoofing/et_arp_spoof.sh

# 일반 LAN 인터페이스 실시간 ARP 스푸핑 탐지기 (대시보드 실시간 연동 + 종료 시 S7 자동 분석)
sudo python3 -m practice.arp_network --monitor-lan eth0

# 합성 PCAP 생성 및 오프라인 S7 탐지기 단독 검증
python3 detector/make_sample_pcap.py /tmp/arp_sample.pcap --scenario arp-spoofing
python3 detector/et_detector.py /tmp/arp_sample.pcap --scenario arp-spoofing
```

| 환경변수 | 기본값 | 설명 |
| --- | --- | --- |
| `ARP_TARGET` | (필수) | 피해자 IP |
| `ARP_GATEWAY` | 기본 라우트 게이트웨이 | 게이트웨이 IP |
| `ARP_IFACE` | `interface` > 기본 라우트 NIC | 공격 인터페이스 |
| `ARP_CAPTURE` | 일반 LAN=`1`, 가상망(`atk0`)=`0` | 단독 실행 시 `tshark` PCAP 캡처 및 종료 시 S7 자동 분석 여부 |

---

## 대시보드 학습 · 실습 연동

- **학습 탭**: 일반 공유기(`192.168.10.x`) 기준 5단계 토폴로지, 단계 연동 **단말·게이트웨이 ARP 테이블 및 경로/TTL 비교 카드**, 누적 ARP 프레임 표, 핵심 요약 3단 카드, 이해도 퀴즈를 제공합니다.
- **실습 탭**: 가상망 호스트 실제 MAC, 실시간 `ip neigh` ARP 테이블, 정상 기준 vs 현재 비교표(`TTL 63 → 62`, `atk0` 가로채기 수, 위조 ARP 수), ARP/ICMP 전용 프레임 목록과 `tshark` 원본 필드 인스펙터를 제공합니다.

## 탐지 및 방어 포인트

- **탐지 근거**: 동일 IP에 서로 다른 MAC이 번갈아 보고되는 충돌, 요청(Request) 없는 Unsolicited ARP Reply 반복, 평소보다 1 감소한 패킷 TTL.
- **방어 대책**: 단말 측 **정적 ARP**(중요 게이트웨이 MAC 고정), 스위치 측 **DAI(Dynamic ARP Inspection)** 및 DHCP Snooping, 종단간 **HTTPS/TLS** 암호화.

> ⚠️ 본인이 소유하거나 명시적으로 허가받은 격리된 실습 환경에서만 사용하세요.
