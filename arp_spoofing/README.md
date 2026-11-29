# arp_spoofing — ARP 스푸핑(중간자, MITM)

LAN 에서 **ARP 에 인증이 없다**는 점을 악용한다. 피해자에게는 "게이트웨이 =
공격자 MAC", 게이트웨이에는 "피해자 = 공격자 MAC" 이라고 위조 ARP 를 반복
주입하면, 둘 사이 트래픽이 공격자를 거쳐 흐른다(MITM). `ip_forward` 를 켜 두므로
피해자는 인터넷이 그대로 되는 것처럼 보인다.

**핵심 도구:** `arpspoof` (dsniff)

## 동작 개요

```
피해자 ─(원래)─▶ 게이트웨이
   │  위조 ARP: "게이트웨이는 나(공격자)"
   ▼
피해자 ──▶ 공격자 ──중계──▶ 게이트웨이 ──▶ 인터넷
           ▲ 위조 ARP: "피해자는 나(공격자)"
```

## 요구 도구

`dsniff`(arpspoof), `ip`. `sudo bash et_check_deps.sh` 로 점검/설치.

## 실행

```bash
# 피해자 IP 만 주면 게이트웨이/인터페이스는 기본 라우트에서 자동 감지
sudo ARP_TARGET=192.168.10.24 bash arp_spoofing/et_arp_spoof.sh

# 전부 지정
sudo ARP_TARGET=192.168.10.24 ARP_GATEWAY=192.168.10.1 ARP_IFACE=eth0 \
     bash arp_spoofing/et_arp_spoof.sh
```

| env | 기본값 | 설명 |
|---|---|---|
| `ARP_TARGET` | (필수) | 피해자 IP |
| `ARP_GATEWAY` | 기본 라우트 게이트웨이 | 게이트웨이 IP |
| `ARP_IFACE` | `interface` > 기본 라우트 NIC | 공격 인터페이스 |

종료는 **Ctrl+C**(또는 `stop`). arpspoof 가 정상 ARP 를 재전송해 피해자/게이트웨이
ARP 테이블을 복구하고, `ip_forward` 도 원래 값으로 되돌린다.

중계되는 트래픽 확인 예:
```bash
sudo tcpdump -i <ARP_IFACE> host <ARP_TARGET>
```

## 게이트웨이 IP–MAC 매핑 비교

**ARP 스푸핑 → 학습**에서 시간과 ARP Reply 번호를 따라 게이트웨이 IP에 보고된 MAC을 확인한다. 정상 구간에서는 기준 MAC이 유지되고, 의심 구간에서는 같은 IP에 두 MAC이 번갈아 관측된다. 표의 값은 각 프레임에서 보고된 주소다. 기기가 실제로 사용한 MAC은 기기의 ARP 테이블이나 연결 자료에서 별도로 확인한다.

## 피해 기기 연결 관찰 기록

1. **ARP 스푸핑 → 실습**에서 피해 기기의 실습 전 기본 게이트웨이 IPv4 주소와 MAC 주소를 기록한다. 기기 설정과 ARP 테이블에서 확인할 수 있는 값만 입력한다.
2. 실습 중 관찰 시각, 연결 유지 여부, 느려짐이나 접속 실패 등 직접 확인한 증상과 게이트웨이 주소를 기록한다.
3. 센서 PCAP을 검토했다면 관련 ARP Reply의 시각, 프레임 번호, 보고된 IP·MAC을 별도 칸에 적는다.
4. 관찰 시각과 주소를 대조하고 판단 근거를 저장한다. 연결 이상에는 여러 원인이 있을 수 있으므로 원인이 불분명하면 판단을 보류한다.

## 대시보드 연동

`et_logger.sh` 로 `attack_start` · `client_connected`(피해자) · `attack_stop` 을
기록해 실습 탭 상태/이벤트 카드에 표시된다.

> ⚠️ 본인이 소유하거나 명시적으로 허가받은 격리된 실습 환경에서만 사용할 것.
