#!/usr/bin/env bash
# ============================================================
# et_stop.sh - 실행 중인 공격을 중지한다.
#   기본: 지원하는 실습 스크립트에 종료 신호를 보내 정리 절차를 시작한다.
#   인자 "all": 실습용 피해 AP(lab_victim_ap.sh)까지 함께 중지.
#
# 사용 예:
#   sudo bash et_stop.sh          # 공격만 중지 (피해 AP 유지)
#   sudo bash et_stop.sh all      # 피해 AP 포함 전부 중지
#   sudo bash et_stop.sh reset    # 공격·실습 데몬 강제 정리 + 가상망(netns/hwsim)·모니터 인터페이스 초기화
# ============================================================
set -u

_mode="${1:-}"
_stopped=0

if [ "$(id -u 2>/dev/null || echo 1)" != "0" ]; then
	echo "[!] Root 권한이 필요합니다. sudo 로 실행하세요." >&2
	exit 1
fi

# 스크립트 프로세스에 TERM 을 보내면 해당 스크립트의 cleanup 트랩이 돌며 정리된다.
_term_script() {
	local pat="$1" name="$2"
	if pgrep -f "${pat}" > /dev/null 2>&1; then
		pkill -TERM -f "${pat}" 2>/dev/null
		echo "[*] 중지 요청: ${name}"
		_stopped=1
	fi
}

_term_script "et_beacon_flood.sh" "Beacon Flood"
_term_script "et_sniffing_attack.sh" "Evil Twin 스니핑 공격"
_term_script "et_karma_attack.sh" "KARMA 공격"
_term_script "et_arp_spoof.sh" "ARP 스푸핑"
_term_script "et_wps_attack.sh" "WPS 공격"
if [ "${_mode}" = "all" ] || [ "${_mode}" = "reset" ]; then
	_term_script "lab_victim_ap.sh" "실습용 피해 AP"
	_term_script "et_capture.sh" "패킷 캡처"
	_term_script "et_scan.sh" "AP 스캔"
fi

if [ "${_mode}" = "reset" ]; then
	_term_script "python3.*-m practice\.(beacon_lab|evil_lab|karma_lab|wps_lab|arp_network|session)" "실습 세션·CLI 가상망 모니터"
fi

# 트랩이 놓칠 수 있는 공격 도구를 직접 정리
_attack_bins=(mdk4 mdk3 aireplay-ng airbase-ng arpspoof reaver wash pixiewps airodump-ng)
for _t in "${_attack_bins[@]}"; do
	if pgrep -x "${_t}" > /dev/null 2>&1; then
		pkill -TERM -x "${_t}" 2>/dev/null
		echo "[*] ${_t} 종료"
		_stopped=1
	fi
done

# reset 모드: 호스트 기본 네트워크(NetworkManager/업링크 supplicant)는 보존하고 실습 전용 데몬·네임스페이스만 정리
if [ "${_mode}" = "reset" ]; then
	_practice_pats=(
		"hostapd.*(lab_victim_ap|beacon_hostapd|wps_hostapd|/practice/)"
		"dnsmasq.*(lab_victim_ap|/practice/|interface=at0)"
		"wpa_supplicant.*(/practice/|victim_wpa|pin_test|wfsat-)"
		"tshark.*(/practice/|et_logs|capture_)"
	)
	for _p in "${_practice_pats[@]}"; do
		if pgrep -f "${_p}" > /dev/null 2>&1; then
			pkill -TERM -f "${_p}" 2>/dev/null
			_stopped=1
		fi
	done
fi

sleep 1

if [ "${_mode}" = "reset" ]; then
	# TERM 후에도 남아 있는 공격 프로세스 및 실습 데몬 강제 종료(SIGKILL)
	for _t in "${_attack_bins[@]}"; do
		if pgrep -x "${_t}" > /dev/null 2>&1; then
			pkill -KILL -x "${_t}" 2>/dev/null
			echo "[*] ${_t} 강제 종료(SIGKILL)"
			_stopped=1
		fi
	done
	for _s in "et_beacon_flood.sh" "et_sniffing_attack.sh" "et_karma_attack.sh" "et_arp_spoof.sh" "et_wps_attack.sh" "lab_victim_ap.sh" "et_capture.sh" "python3.*-m practice\.(beacon_lab|evil_lab|karma_lab|wps_lab|arp_network|session)"; do
		pkill -KILL -f "${_s}" 2>/dev/null || true
	done
	for _p in "${_practice_pats[@]}"; do
		pkill -KILL -f "${_p}" 2>/dev/null || true
	done

	# airbase-ng 잔여 가상 인터페이스(at0) 제거
	if ip link show at0 > /dev/null 2>&1; then
		ip link del at0 2>/dev/null || true
		echo "[*] 잔여 인터페이스 삭제: at0"
		_stopped=1
	fi

	# 잔여 격리 네임스페이스(wfsat-*) 제거
	if command -v ip > /dev/null 2>&1; then
		for _ns in $(ip netns list 2>/dev/null | awk '{print $1}' | grep '^wfsat-'); do
			ip netns del "${_ns}" 2>/dev/null || true
			echo "[*] 격리 네임스페이스 삭제: ${_ns}"
			_stopped=1
		done
	fi

	# 가상 무선 드라이버(mac80211_hwsim) 리셋
	if [ -d /sys/module/mac80211_hwsim ] && command -v modprobe > /dev/null 2>&1; then
		sleep 0.3
		if modprobe -r mac80211_hwsim 2>/dev/null || { sleep 0.4; modprobe -r mac80211_hwsim 2>/dev/null; }; then
			echo "[*] mac80211_hwsim 가상 라디오 언로드 완료"
			_stopped=1
		fi
	fi

	# 업링크가 아니고 IP가 없는 모니터 상태의 물리 무선 어댑터를 managed 로 복원
	_uplinks=" $(ip route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}') "
	for _d in /sys/class/net/*/; do
		_if=$(basename "${_d}")
		[ -d "/sys/class/net/${_if}/wireless" ] || continue
		case "${_uplinks}" in *" ${_if} "*) continue ;; esac
		if ip -4 addr show dev "${_if}" 2>/dev/null | grep -q 'inet '; then
			continue
		fi
		_cur_type=$(iw dev "${_if}" info 2>/dev/null | awk '/type/{print $2; exit}')
		if [ "${_cur_type}" = "monitor" ]; then
			ip link set "${_if}" down 2>/dev/null || true
			iw dev "${_if}" set type managed 2>/dev/null || true
			ip link set "${_if}" up 2>/dev/null || true
			command -v nmcli > /dev/null 2>&1 && nmcli dev set "${_if}" managed yes 2>/dev/null || true
			echo "[*] 무선 어댑터 복원: ${_if} (monitor -> managed)"
			_stopped=1
		fi
	done

	rm -f /run/lock/wfsat-normal-ap.lock /run/lock/wfsat-ap-*.lock 2>/dev/null || true
fi

if [ "${_stopped}" -eq 0 ]; then
	echo "[*] 정리할 실행 중 공격 프로세스나 잔여 가상망이 없습니다."
else
	echo "[+] 실습 공격 프로세스 및 환경 정리가 완료되었습니다."
fi
