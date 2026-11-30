#!/usr/bin/env bash
# Read-only local AP viewer. Sourced by lab_victim_ap.sh.

function _ap_open_info_window() {
	if [ -z "${DISPLAY:-}" ] || ! command -v xterm >/dev/null 2>&1; then
		echo "[*] AP info window unavailable (requires a desktop DISPLAY and xterm)."
		return 0
	fi

	# Keep the lab password out of process arguments and dashboard output.
	_ap_info_file=$(mktemp "${_workdir}/ap-info.XXXXXX") || return 0
	{
		printf 'WFSAT - Lab AP information\n==========================\n'
		printf 'SSID      : %s\nBSSID     : %s\nChannel   : %s\n' "${LAB_ESSID}" "${_bssid}" "${LAB_CHANNEL}"
		printf 'Interface : %s\nGateway   : %s/%s\n' "${LAB_IFACE}" "${LAB_AP_IP}" "${LAB_CIDR}"
		if [ "${LAB_OPEN}" = 1 ]; then
			printf 'Security  : OPEN (no password)\n'
		else
			printf 'Security  : WPA2\nPassword  : %s\n' "${LAB_PASS}"
		fi
		printf 'DHCP      : %s - %s\n' "${LAB_DHCP_START}" "${LAB_DHCP_END}"
		printf '\nClosing this window leaves the AP running.\nStop the AP from the dashboard reset or its original terminal.\n\nLive hostapd connection log:\n'
	} > "${_ap_info_file}"

	# Pass data as arguments, never interpolate SSIDs/passwords into shell code.
	# Close the AP lock FD so a viewer cannot keep it locked after AP shutdown.
	xterm -T "WFSAT - Lab AP Info" -geometry 90x28 -e bash -c '
		cat -- "$1"
		exec tail --pid="$2" -n 15 -f -- "$3"
	' bash "${_ap_info_file}" "${_hostapd_pid}" "${_workdir}/hostapd.log" \
		9>&- > "${_workdir}/ap-info-window.log" 2>&1 &
	_ap_info_pid=$!
	echo "[*] Opening local AP info window (errors: ${_workdir}/ap-info-window.log)."
}

function _ap_close_info_window() {
	if [ -n "${_ap_info_pid:-}" ]; then
		kill "${_ap_info_pid}" 2>/dev/null || :
		wait "${_ap_info_pid}" 2>/dev/null || :
	fi
	if [ -n "${_ap_info_file:-}" ]; then
		rm -f -- "${_ap_info_file}"
	fi
}
