#!/usr/bin/env bash
# ============================================================
# lab_victim_ap.sh - 격리된 실습용 "피해 AP"를 두 번째 WiFi
#   어댑터에 hostapd로 띄운다. 이 AP를 et_scan.sh / et_sniffing_attack.sh
#   의 공격 대상으로 삼으면, 실제 홈 네트워크를 건드리지 않고
#   Evil Twin 공격을 안전하게 재현할 수 있다.
#
# 사용 예:
#   sudo ./lab_victim_ap.sh                      # 기본값(WPA2)으로 실행
#   sudo LAB_IFACE=wlan1 ./lab_victim_ap.sh      # 피해 AP 어댑터 지정
#   sudo LAB_OPEN=1 ./lab_victim_ap.sh           # 오픈 AP(페이크 트윈과 동일 보안)
#   sudo LAB_PMF=2 ./lab_victim_ap.sh            # WPA2-PSK-SHA256 + PMF 필수(802.11w)
#   sudo LAB_WPA3=1 ./lab_victim_ap.sh           # WPA3-SAE + PMF 필수(802.11w)
#   sudo LAB_NAT=0 ./lab_victim_ap.sh            # 인터넷 공유(NAT) 끄기
#
# 종료: Ctrl+C  (인터페이스/방화벽/설정을 자동 복원)
# ============================================================

set -u

# --- 설정(환경변수로 덮어쓸 수 있음) ---------------------------------
LAB_ESSID="${LAB_ESSID:-test_lab}"       # 피해 AP 이름 (공격 대상 ESSID)
LAB_PASS="${LAB_PASS:-labpass123}"       # WPA2 암호 (8자 이상)
LAB_CHANNEL="${LAB_CHANNEL:-6}"          # 2.4GHz 채널
LAB_IFACE="${LAB_IFACE:-}"               # 피해 AP용 어댑터(비우면 자동 감지)
LAB_AP_IP="${LAB_AP_IP:-192.168.50.1}"   # 피해 AP 게이트웨이 IP
LAB_CIDR="${LAB_CIDR:-24}"
LAB_NETMASK="${LAB_NETMASK:-255.255.255.0}"
LAB_DHCP_START="${LAB_DHCP_START:-192.168.50.50}"
LAB_DHCP_END="${LAB_DHCP_END:-192.168.50.150}"
LAB_NET="${LAB_NET:-192.168.50.0}"       # NAT 소스 대역
LAB_UPLINK="${LAB_UPLINK:-}"             # 인터넷 공유용 업링크(비우면 기본 라우트 자동)
LAB_NAT="${LAB_NAT:-1}"                  # 1=인터넷 공유(NAT) 켜기, 0=끄기
LAB_OPEN="${LAB_OPEN:-0}"                # 1=오픈 AP, 0=WPA2/WPA3
LAB_PMF="${LAB_PMF:-0}"                  # 0=미사용, 1=PMF 지원(ieee80211w=1), 2=PMF 필수(ieee80211w=2)
LAB_WPA3="${LAB_WPA3:-0}"                # 0=WPA2, 1=WPA3-SAE(PMF 필수), transition=WPA2/WPA3 혼용
LAB_COUNTRY="${LAB_COUNTRY:-}"           # 국가코드(예: KR, US). 비우면 생략(2.4GHz 1~11 채널은 불필요)
                                         # 주의: '00'은 일부 hostapd 버전에서 거부됨 -> 비워두는 게 안전
LAB_WRITE_CONFIG="${LAB_WRITE_CONFIG:-1}" # 1=et_config.conf에 대상(bssid/essid/channel) 자동 기록 -> et_scan 불필요

source "$(dirname "${BASH_SOURCE[0]}")/lab_ap_options.sh" "$@" || exit 1

_script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# et_config.conf 는 스크립트와 같은 폴더 또는 상위(프로젝트 루트)에 있다.
[ -f "${_script_dir}/et_config.conf" ] || _script_dir="${_script_dir}/.."
_config_file="${_script_dir}/et_config.conf"
umask 077
_workdir="${LAB_WORKDIR:-/tmp/lab_victim_ap}"
_hostapd_conf="${_workdir}/hostapd.conf"
_dnsmasq_conf="${_workdir}/dnsmasq.conf"
_dnsmasq_lease="${_workdir}/dnsmasq.leases"

_hostapd_pid=""
_dnsmasq_pid=""
_nat_added=0
_orig_ip_forward=""
_nm_was_managed=0
_ap_interface_prepared=0

source "$(dirname "${BASH_SOURCE[0]}")/lab_ap_interface.sh" || exit 1
source "$(dirname "${BASH_SOURCE[0]}")/lab_ap_window.sh" || exit 1

# et_config.conf 의 특정 key 값을 안전하게 갱신(특수문자 포함 ESSID 대응)
# 공격용 interface 값은 건드리지 않는다(피해 AP와 별개 어댑터이므로).
function _write_config_value() {
	local key="$1" value="$2" tmp="${_workdir}/conf_update.tmp"
	awk -v k="${key}" -v v="${value}" '
		$0 ~ ("^" k "=") { print k "=\"" v "\""; next }
		{ print }
	' "${_config_file}" > "${tmp}" && mv "${tmp}" "${_config_file}"
}

# --- Root 확인 ------------------------------------------------------
if [ "$(id -u)" -ne 0 ]; then
	echo "[!] Root privileges required. Run with sudo." >&2
	exit 1
fi

# --- 의존성 확인 ----------------------------------------------------
_missing_deps=""
for _bin in hostapd dnsmasq iw ip flock; do
	command -v "${_bin}" > /dev/null 2>&1 || _missing_deps="${_missing_deps} ${_bin}"
done
if [ "${LAB_NAT}" = 1 ]; then
	command -v iptables >/dev/null 2>&1 || _missing_deps="${_missing_deps} iptables"
fi
if [ -n "${_missing_deps}" ]; then
	echo "[!] Missing required tools:${_missing_deps}" >&2
	echo "    Install: sudo apt update && sudo apt install -y hostapd dnsmasq iw" >&2
	exit 1
fi

# 동일 작업 디렉터리와 인터페이스 상태를 두 AP 작업이 동시에 변경하지 않도록 한다.
exec 9>"${LAB_LOCK_FILE:-/run/lock/wfsat-normal-ap.lock}" || exit 1
if ! flock -n 9; then
	echo "[!] A normal AP job is already running." >&2
	exit 1
fi

if [ "${_dashboard_mode}" -eq 1 ] && [ ! -d "/sys/class/net/${LAB_IFACE}/wireless" ]; then
	echo "[!] The selected interface is not a Wi-Fi interface." >&2
	exit 1
fi

# --- 공격에 쓰는 인터페이스(피해 AP로 쓰면 안 되는 것) 파악 ---------
_attack_iface=""
if [ "${1:-}" != --session ] && [ -f "${_config_file}" ]; then
	_attack_iface=$(tr -d '\r' < "${_config_file}" | awk -F'"' '/^interface=/{print $2}')
fi

# --- 피해 AP 어댑터 자동 감지 ---------------------------------------
if [ -z "${LAB_IFACE}" ]; then
	for _dir in /sys/class/net/*/; do
		_name=$(basename "${_dir}")
		[ -d "/sys/class/net/${_name}/wireless" ] || continue
		[ "${_name}" = "${_attack_iface}" ] && continue
		LAB_IFACE="${_name}"
		break
	done
fi

if [ -z "${LAB_IFACE}" ]; then
	echo "[!] No second WiFi adapter found for the victim AP." >&2
	echo "    A separate adapter from the attack one (${_attack_iface:-unset}) is required." >&2
	echo "    Set it explicitly with LAB_IFACE=wlanX." >&2
	exit 1
fi

if [ "${LAB_IFACE}" = "${_attack_iface}" ]; then
	echo "[!] LAB_IFACE (${LAB_IFACE}) is the same as the attack interface." >&2
	echo "    The victim AP and the attack must use different adapters." >&2
	exit 1
fi

if [ "${LAB_OPEN}" != "1" ] && [ "${#LAB_PASS}" -lt 8 ]; then
	echo "[!] WPA2/WPA3 passphrase (LAB_PASS) must be at least 8 characters." >&2
	exit 1
fi

case "${LAB_PMF}" in
	0|1|2) ;;
	*)
		echo "[!] Invalid LAB_PMF (${LAB_PMF}). Use 0 (disabled), 1 (capable), or 2 (required)." >&2
		exit 1
		;;
esac

case "${LAB_WPA3}" in
	0|1|transition) ;;
	*)
		echo "[!] Invalid LAB_WPA3 (${LAB_WPA3}). Use 0 (WPA2), 1 (WPA3-SAE), or transition." >&2
		exit 1
		;;
esac

# --- 업링크(NAT) 자동 감지 ------------------------------------------
if [ "${LAB_NAT}" = "1" ] && [ -z "${LAB_UPLINK}" ]; then
	LAB_UPLINK=$(ip route show default 2>/dev/null | awk '/default/{print $5; exit}')
fi
if [ "${LAB_NAT}" = 1 ]; then
	if [ -z "${LAB_UPLINK}" ] || [ "${LAB_UPLINK}" = "${LAB_IFACE}" ] ||
		[ "${LAB_UPLINK}" = "${_attack_iface}" ] || ! ip link show dev "${LAB_UPLINK}" >/dev/null 2>&1; then
		echo "[!] Internet sharing requires a separate working uplink (LAB_UPLINK), outside the AP and attack adapters." >&2
		exit 1
	fi
fi

# ============================================================
# 정리(cleanup): 종료 시 원래 상태로 복원
# ============================================================
function _cleanup() {
	local exit_code=$?
	trap '' INT TERM HUP
	echo
	echo "[*] Cleaning up victim AP..."
	_ap_close_info_window

	[ -n "${_hostapd_pid}" ] && kill "${_hostapd_pid}" 2>/dev/null
	[ -n "${_dnsmasq_pid}" ] && kill "${_dnsmasq_pid}" 2>/dev/null
	wait "${_hostapd_pid}" 2>/dev/null
	wait "${_dnsmasq_pid}" 2>/dev/null

	if [ "${_nat_added}" -eq 1 ]; then
		iptables -t nat -D POSTROUTING -s "${LAB_NET}/${LAB_CIDR}" -o "${LAB_UPLINK}" -m comment --comment wfsat-normal-ap -j MASQUERADE 2>/dev/null
		iptables -D FORWARD -i "${LAB_UPLINK}" -o "${LAB_IFACE}" -m state --state RELATED,ESTABLISHED -m comment --comment wfsat-normal-ap -j ACCEPT 2>/dev/null
		iptables -D FORWARD -i "${LAB_IFACE}" -o "${LAB_UPLINK}" -m comment --comment wfsat-normal-ap -j ACCEPT 2>/dev/null
	fi
	if [ -n "${_orig_ip_forward}" ]; then
		echo "${_orig_ip_forward}" > /proc/sys/net/ipv4/ip_forward 2>/dev/null
	fi

	# hostapd 종료 후 AP 모드를 해제한 다음 NetworkManager에 돌려준다.
	if ! _ap_restore_interface; then
		exit_code=1
	fi

	# preserve_external_aps 를 원래대로(0) 되돌린다: 다음번 실제 대상 공격 때는
	# 전역 check kill(기본 동작)로 돌아가도록.
	if [ "${LAB_WRITE_CONFIG}" = "1" ] && [ -f "${_config_file}" ]; then
		_write_config_value "preserve_external_aps" "0" 2>/dev/null
	fi

	if [ "$exit_code" -eq 0 ]; then
		echo "[+] Cleanup complete."
	else
		echo "[!] AP stopped with an error (code ${exit_code}); check cleanup messages above."
	fi
	exit "$exit_code"
}
trap _cleanup EXIT
trap 'exit 130' INT
# The dashboard reset uses SIGTERM; restoration failures still exit nonzero.
trap 'exit 0' TERM

# ============================================================
# 인터페이스 준비
# ============================================================
_security_label="WPA2"
if [ "${LAB_OPEN}" = "1" ]; then
	_security_label="OPEN"
elif [ "${LAB_WPA3}" = "1" ]; then
	_security_label="WPA3-SAE (PMF Required / 802.11w)"
elif [ "${LAB_WPA3}" = "transition" ]; then
	if [ "${LAB_PMF}" = "2" ]; then
		_security_label="WPA2/WPA3 Transition (PMF Required / 802.11w)"
	else
		_security_label="WPA2/WPA3 Transition (PMF Capable / 802.11w)"
	fi
elif [ "${LAB_PMF}" = "2" ]; then
	_security_label="WPA2-PSK-SHA256 (PMF Required / 802.11w)"
elif [ "${LAB_PMF}" = "1" ]; then
	_security_label="WPA2 (PMF Capable / 802.11w)"
fi

echo "[*] Victim AP configuration"
echo "    ESSID     : ${LAB_ESSID}"
if [ "${LAB_OPEN}" = "1" ]; then
	echo "    Security  : OPEN"
elif [ "${_dashboard_mode}" -eq 0 ]; then
	echo "    Security  : ${_security_label} (passphrase: ${LAB_PASS})"
else
	echo "    Security  : ${_security_label}"
fi
echo "    Channel   : ${LAB_CHANNEL}"
echo "    Interface : ${LAB_IFACE}"
echo "    Gateway   : ${LAB_AP_IP}/${LAB_CIDR}"
if [ "${LAB_NAT}" = "1" ]; then
	echo "    Internet  : ${LAB_IFACE} -> ${LAB_UPLINK} (NAT)"
else
	echo "    Internet  : none"
fi
echo

mkdir -p "${_workdir}"
chmod 700 "${_workdir}"
# Old leases are not evidence of a connection in this run.
rm -f -- "${_dnsmasq_lease}"

if ! _ap_release_interface; then
	echo "[!] Failed to prepare ${LAB_IFACE}; check NetworkManager, supplicant and device state." >&2
	exit 1
fi

# ============================================================
# hostapd 설정 생성
# ============================================================
{
	echo "interface=${LAB_IFACE}"
	echo "driver=nl80211"
	echo "ssid=${LAB_ESSID}"
	echo "hw_mode=g"
	echo "channel=${LAB_CHANNEL}"
	# 유효한 국가코드가 지정된 경우에만 기록('00'은 hostapd가 거부하므로 제외)
	if [ -n "${LAB_COUNTRY}" ] && [ "${LAB_COUNTRY}" != "00" ]; then
		echo "country_code=${LAB_COUNTRY}"
	fi
	echo "ignore_broadcast_ssid=0"
	echo "auth_algs=1"
	if [ "${LAB_OPEN}" != "1" ]; then
		echo "wpa=2"
		echo "wpa_passphrase=${LAB_PASS}"
		echo "rsn_pairwise=CCMP"
		if [ "${LAB_WPA3}" = "1" ]; then
			echo "wpa_key_mgmt=SAE"
			echo "ieee80211w=2"
			echo "sae_require_mfp=1"
		elif [ "${LAB_WPA3}" = "transition" ]; then
			echo "wpa_key_mgmt=WPA-PSK WPA-PSK-SHA256 SAE"
			if [ "${LAB_PMF}" = "2" ]; then
				echo "ieee80211w=2"
			else
				echo "ieee80211w=1"
			fi
		elif [ "${LAB_PMF}" = "2" ]; then
			echo "wpa_key_mgmt=WPA-PSK-SHA256"
			echo "ieee80211w=2"
		elif [ "${LAB_PMF}" = "1" ]; then
			echo "wpa_key_mgmt=WPA-PSK WPA-PSK-SHA256"
			echo "ieee80211w=1"
		else
			echo "wpa_key_mgmt=WPA-PSK"
		fi
	fi
} > "${_hostapd_conf}"

# ============================================================
# dnsmasq(DHCP) 설정 생성
# ============================================================
{
	echo "port=0"                        # DNS 서비스 끔(시스템 dnsmasq 포트 53 충돌 방지) — DHCP만 제공
	echo "interface=${LAB_IFACE}"
	echo "bind-interfaces"
	echo "except-interface=lo"
	echo "dhcp-range=${LAB_DHCP_START},${LAB_DHCP_END},${LAB_NETMASK},12h"
	echo "dhcp-option=3,${LAB_AP_IP}"    # gateway
	echo "dhcp-option=6,8.8.8.8,1.1.1.1" # DNS = 공인 리졸버(NAT 통해 조회)
	echo "dhcp-leasefile=${_dnsmasq_lease}"
	echo "log-dhcp"
} > "${_dnsmasq_conf}"

# ============================================================
# NAT(인터넷 공유) 설정 — 공격 전 "정상" 상태를 만들기 위함
# preserve_external_aps 모드의 공격은 정상 AP의 NAT 규칙을 보존한다.
# ============================================================
if [ "${LAB_NAT}" = "1" ]; then
	_orig_ip_forward=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)
	echo "1" > /proc/sys/net/ipv4/ip_forward || exit 1
	_nat_added=1
	if ! iptables -t nat -A POSTROUTING -s "${LAB_NET}/${LAB_CIDR}" -o "${LAB_UPLINK}" -m comment --comment wfsat-normal-ap -j MASQUERADE ||
		! iptables -I FORWARD 1 -i "${LAB_UPLINK}" -o "${LAB_IFACE}" -m state --state RELATED,ESTABLISHED -m comment --comment wfsat-normal-ap -j ACCEPT ||
		! iptables -I FORWARD 1 -i "${LAB_IFACE}" -o "${LAB_UPLINK}" -m comment --comment wfsat-normal-ap -j ACCEPT; then
		echo "[!] Failed to configure internet sharing; AP startup cancelled." >&2
		exit 1
	fi
fi

# ============================================================
# hostapd / dnsmasq 실행
# ============================================================
echo "[*] Starting hostapd..."
hostapd "${_hostapd_conf}" 9>&- > "${_workdir}/hostapd.log" 2>&1 &
_hostapd_pid=$!

sleep 2
if ! kill -0 "${_hostapd_pid}" 2>/dev/null; then
	echo "[!] hostapd failed to start. Log:" >&2
	sed 's/^/    /' "${_workdir}/hostapd.log" >&2
	exit 1
fi

echo "[*] Starting dnsmasq (DHCP)..."
# 시스템 dnsmasq 서비스와 충돌하지 않게 단독 실행
dnsmasq --conf-file="${_dnsmasq_conf}" --no-daemon 9>&- > "${_workdir}/dnsmasq.log" 2>&1 &
_dnsmasq_pid=$!

sleep 1
if ! kill -0 "${_dnsmasq_pid}" 2>/dev/null; then
	echo "[!] dnsmasq failed to start. Log:" >&2
	sed 's/^/    /' "${_workdir}/dnsmasq.log" >&2
	echo "    (If the system dnsmasq service is running: sudo systemctl stop dnsmasq)" >&2
	exit 1
fi

_bssid=$(cat "/sys/class/net/${LAB_IFACE}/address" 2>/dev/null)

# 대상 값을 et_config.conf 에 기록 -> et_scan.sh 를 건너뛸 수 있다
# (아래 preserve_external_aps=1 덕분에 et_scan 을 돌려 이 AP 를 골라도 죽지 않는다.
#  스캔은 대상을 이미 알고 있으니 불필요할 뿐, 돌려도 문제는 없다.)
if [ "${LAB_WRITE_CONFIG}" = "1" ] && [ -f "${_config_file}" ]; then
	_write_config_value "bssid"   "${_bssid}"
	_write_config_value "essid"   "${LAB_ESSID}"
	_write_config_value "channel" "${LAB_CHANNEL}"
	if [ "${_dashboard_mode}" = 1 ]; then
		_write_config_value "internet_interface" "${LAB_UPLINK}"
	fi
	# 전역 check kill 대신 공격 인터페이스만 NM 해제하도록 해서
	# 스캔/공격이 이 피해 AP(hostapd)를 죽이지 않게 한다.
	_write_config_value "preserve_external_aps" "1"
	echo "[+] Wrote target (bssid/essid/channel) to et_config.conf"
	echo "[+] Set preserve_external_aps=1 (scan/attack won't kill this AP)"
	echo "    -> You can now run et_scan.sh AND et_sniffing_attack.sh without dropping this AP."
fi

echo
echo "================================================================"
echo " [+] Victim AP is up"
echo "     ESSID    : ${LAB_ESSID}"
echo "     BSSID    : ${_bssid}"
echo "     Security : ${_security_label}"
echo "     Channel  : ${LAB_CHANNEL}"
echo "     DHCP     : ${LAB_DHCP_START} - ${LAB_DHCP_END}"
echo "================================================================"

# --session 모드에서는 practice/console.py 전용 콘솔 창이 이미 열리므로 중복 팝업 창을 띄우지 않는다.
if [ "${_session_mode:-0}" -ne 1 ]; then
	_ap_open_info_window
fi

if [ "${_dashboard_mode}" -eq 1 ]; then
	printf 'WFSAT-NET\t%s\t%s\t%s\t%s\n' "$(date +%s%3N)" "${LAB_AP_IP}" "${LAB_UPLINK:-none}" "${LAB_NAT}"
	exec 3< "${_workdir}/hostapd.log"
	_ap_ready=0
	declare -A _known_leases=()
	while kill -0 "${_hostapd_pid}" 2>/dev/null && kill -0 "${_dnsmasq_pid}" 2>/dev/null; do
		while IFS= read -r _line <&3; do
			if [ "${_ap_ready}" -eq 0 ] && [[ "${_line}" == *"AP-ENABLED"* ]]; then
				_ap_ready=1
				printf 'WFSAT-AP\tready\t%s\t%s\t%s\t%s\n' "$(date +%s%3N)" "${_bssid}" "${LAB_CHANNEL}" "${LAB_ESSID}"
			elif [[ "${_line}" =~ AP-STA-(CONNECTED|DISCONNECTED)[[:space:]]+([[:xdigit:]:]{17})([[:space:]]|$) ]]; then
				_event="${BASH_REMATCH[1]}"
				_client="${BASH_REMATCH[2]}"
				printf 'WFSAT-AP\t%s\t%s\t%s\n' "${_event}" "$(date +%s%3N)" "${_client}"
			fi
		done
		if [ -f "${_dnsmasq_lease}" ]; then
			while read -r _expiry _mac _ip _rest; do
				[[ "${_mac}" =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ ]] || continue
				if [ "${_known_leases[${_mac}]:-}" != "${_ip}" ]; then
					_known_leases["${_mac}"]="${_ip}"
					printf 'WFSAT-LEASE\t%s\t%s\t%s\n' "$(date +%s%3N)" "${_mac}" "${_ip}"
				fi
			done < "${_dnsmasq_lease}"
		fi
		sleep 1
	done
	exit
fi
echo
echo " Next steps:"
echo "   1) Connect a victim device to '${LAB_ESSID}'"
echo "   2) In another terminal:  sudo interface=<attack-iface> bash et_sniffing_attack.sh"
echo "      (et_scan.sh is optional - target is already saved to et_config.conf."
echo "       Running et_scan is also safe: preserve_external_aps=1 keeps this AP alive.)"
echo
echo " Press Ctrl+C to stop the victim AP."
echo

# hostapd 가 살아있는 동안 유지(둘 중 하나가 죽으면 정리 후 종료)
while kill -0 "${_hostapd_pid}" 2>/dev/null && kill -0 "${_dnsmasq_pid}" 2>/dev/null; do
	sleep 2
done
