# wps — WPS PIN 공격 (`reaver` / `pixiewps`)

WPS(Wi-Fi Protected Setup) 8자리 PIN이 앞 4자리·뒤 3자리(마지막 1자리 체크섬)로 나뉘어 검증되는 설계 약점을 이용해 PIN을 알아내고, 이를 통해 WPA/WPA2 비밀번호(PSK)를 복구하는 공격입니다.

## 공격 원리

- **Pixie Dust (기본, `WPS_PIXIE=1`)**: 일부 칩셋의 취약한 난수(E-S1/E-S2)를 이용해 `reaver -K 1` + `pixiewps`로 오프라인에서 PIN을 빠르게 계산합니다.
- **온라인 PIN 무차별 대입 (`WPS_PIXIE=0`)**: 가능한 PIN을 AP에 직접 반복 시도합니다(시간 소요 및 AP 잠금 발생 가능).

## 요구 도구 및 환경

- **도구**: `reaver`, `wash`, `pixiewps`, `iw`, `ip` (`sudo bash et_check_deps.sh`)
- **어댑터**: monitor 모드 지원 무선 어댑터 1~2개

## 실행 방법

```bash
# 1) 대상 미지정 → WPS 활성 AP 스캔(wash) 후 종료
sudo bash wps/et_wps_attack.sh

# 2) 스캔된 BSSID와 채널을 지정해 Pixie Dust 공격 실행
sudo WPS_BSSID=AA:BB:CC:11:22:33 WPS_CHANNEL=6 bash wps/et_wps_attack.sh

# 온라인 PIN brute 모드
sudo WPS_PIXIE=0 WPS_BSSID=AA:BB:CC:11:22:33 bash wps/et_wps_attack.sh
```

종료는 **Ctrl+C** (또는 `sudo bash et_stop.sh`)로 프로세스 정리, 인터페이스 복구, `attack_stop` 기록이 자동 수행됩니다.

### 주요 환경변수

| 변수 | 기본값 | 설명 |
| --- | --- | --- |
| `WPS_BSSID` | config `bssid` | 대상 AP BSSID (비워두면 `wash` 스캔) |
| `WPS_CHANNEL` | config `channel` | 대상 채널 |
| `WPS_PIXIE` | `1` | `1`=Pixie Dust(오프라인), `0`=온라인 PIN 대입 |
| `WPS_SCAN_SECS` | `15` | 대상 미지정 시 `wash` 스캔 시간(초) |
| `interface` | 자동(2번째 무선) | 공격 어댑터 (monitor 전환) |

## 대시보드 학습 · 실습 연동

- **학습 탭**: 정상 등록(`WSC_Start → WSC_MSG → WSC_Done`)과 반복 실패(`WSC_NACK` 연속) 비교 표 및 5단계 흐름을 제공합니다.
- **실습 탭**: `reaver` 출력에서 WPS PIN / WPA PSK가 확인되면 `credential_captured` 이벤트로 기록되어 실습 탭의 이벤트 피드에 표시됩니다.

## 탐지 및 방어 포인트

- **탐지 근거**: 동일 송신원에서 짧은 시간 내 다수의 EAP-WSC 인증 시도 및 `WSC_NACK` 반복 관측.
- **방어 대책**: 공유기 관리 페이지에서 **WPS 기능 비활성화**, 불가피할 경우 실패 횟수 초과 시 **WPS 잠금(Lockout)** 활성화.

> ⚠️ 본인이 소유하거나 명시적으로 허가받은 격리된 실습 환경에서만 사용하세요.
