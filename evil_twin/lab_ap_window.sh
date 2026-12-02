#!/usr/bin/env bash
# Read-only local AP viewer (non-xterm). Sourced by lab_victim_ap.sh.

function _ap_pick_terminal() {
	local cand
	for cand in qterminal xfce4-terminal gnome-terminal konsole mate-terminal lxterminal kitty alacritty; do
		if command -v "${cand}" >/dev/null 2>&1; then
			printf '%s\n' "${cand}"
			return 0
		fi
	done
	return 1
}

function _ap_open_info_window() {
	if [ "${LAB_NO_INFO_WINDOW:-0}" = "1" ]; then
		return 0
	fi
	if [ -z "${DISPLAY:-}" ] && [ -z "${WAYLAND_DISPLAY:-}" ]; then
		echo "[*] AP info window unavailable (no desktop DISPLAY)."
		return 0
	fi
	local _term
	if ! _term=$(_ap_pick_terminal); then
		echo "[*] AP info window unavailable (no supported desktop terminal found; xterm is disabled)."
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
			printf 'Security  : %s\nPassword  : %s\n' "${_security_label:-WPA2}" "${LAB_PASS}"
		fi
		printf 'DHCP      : %s - %s\n' "${LAB_DHCP_START}" "${LAB_DHCP_END}"
		printf '\nClosing this window leaves the AP running.\nStop the AP from the dashboard reset or its original terminal.\n\nLive hostapd connection log:\n'
	} > "${_ap_info_file}"

	local _viewer_cmd=(
		bash -c '
			cat -- "$1"
			exec tail --pid="$2" -n 15 -f -- "$3"
		' bash "${_ap_info_file}" "${_hostapd_pid}" "${_workdir}/hostapd.log"
	)

	# Pass data as arguments, never interpolate SSIDs/passwords into shell code.
	# Close the AP lock FD so a viewer cannot keep it locked after AP shutdown.
	case "${_term}" in
		qterminal)
			qterminal -e "${_viewer_cmd[@]}" 9>&- > "${_workdir}/ap-info-window.log" 2>&1 &
			;;
		xfce4-terminal)
			xfce4-terminal --disable-server --window --title "WFSAT - Lab AP Info" --geometry=90x28 -x "${_viewer_cmd[@]}" 9>&- > "${_workdir}/ap-info-window.log" 2>&1 &
			;;
		gnome-terminal)
			gnome-terminal --window --title="WFSAT - Lab AP Info" -- "${_viewer_cmd[@]}" 9>&- > "${_workdir}/ap-info-window.log" 2>&1 &
			;;
		mate-terminal)
			mate-terminal --disable-factory --window --title "WFSAT - Lab AP Info" -x "${_viewer_cmd[@]}" 9>&- > "${_workdir}/ap-info-window.log" 2>&1 &
			;;
		lxterminal)
			lxterminal -t "WFSAT - Lab AP Info" -e "${_viewer_cmd[@]}" 9>&- > "${_workdir}/ap-info-window.log" 2>&1 &
			;;
		kitty)
			kitty --title "WFSAT - Lab AP Info" "${_viewer_cmd[@]}" 9>&- > "${_workdir}/ap-info-window.log" 2>&1 &
			;;
		alacritty)
			alacritty -t "WFSAT - Lab AP Info" -e "${_viewer_cmd[@]}" 9>&- > "${_workdir}/ap-info-window.log" 2>&1 &
			;;
		*)
			"${_term}" -e "${_viewer_cmd[@]}" 9>&- > "${_workdir}/ap-info-window.log" 2>&1 &
			;;
	esac
	_ap_info_pid=$!
	echo "[*] Opening local AP info window via ${_term} (errors: ${_workdir}/ap-info-window.log)."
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
