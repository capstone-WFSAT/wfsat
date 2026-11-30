#!/usr/bin/env bash
# Interface ownership and restoration for repeated start -> stop -> start cycles.

_ap_release_interface() {
	local managed state attempt
	_nm_was_managed=0
	if command -v nmcli >/dev/null 2>&1; then
		managed=$(LC_ALL=C nmcli -g GENERAL.NM-MANAGED dev show "${LAB_IFACE}" 2>/dev/null)
		if [ -n "$managed" ]; then
			[ "$managed" != yes ] || _nm_was_managed=1
			nmcli dev set "${LAB_IFACE}" managed no || return 1
			# NetworkManager releases its D-Bus supplicant interface asynchronously.
			# Its process has no wlan1 argument, so pkill by interface cannot find it.
			for (( attempt=0; attempt<50; attempt++ )); do
				state=$(LC_ALL=C nmcli -g GENERAL.STATE dev show "${LAB_IFACE}" 2>/dev/null)
				if [ "${state%% *}" = 10 ] && [ ! -e "${_ap_wpa_ctrl_dir:-/run/wpa_supplicant}/${LAB_IFACE}" ]; then
					break
				fi
				sleep 0.1
			done
			if [ "$attempt" -eq 50 ]; then
				echo "[!] ${LAB_IFACE}: NetworkManager/supplicant has not released the interface; AP startup cancelled." >&2
				return 1
			fi
		fi
	fi
	_ap_interface_prepared=1
	ip link set "${LAB_IFACE}" down &&
		iw dev "${LAB_IFACE}" set type managed &&
		ip addr flush dev "${LAB_IFACE}" &&
		ip addr add "${LAB_AP_IP}/${LAB_CIDR}" dev "${LAB_IFACE}" &&
		ip link set "${LAB_IFACE}" up
}

_ap_restore_interface() {
	local failed=0
	# Called only after both AP daemons have exited. Explicitly leave AP mode
	# before handing the adapter back to NetworkManager.
	if [ "${_ap_interface_prepared:-0}" -eq 1 ]; then
		ip link set "${LAB_IFACE}" down || failed=1
		ip addr flush dev "${LAB_IFACE}" || failed=1
		iw dev "${LAB_IFACE}" set type managed || failed=1
	fi
	if [ "$failed" -ne 0 ]; then
		echo "[!] Failed to restore ${LAB_IFACE} to managed mode; cleanup is incomplete." >&2
		return 1
	fi
	if [ "${_nm_was_managed}" -eq 1 ]; then
		nmcli dev set "${LAB_IFACE}" managed yes || return 1
	fi
}
