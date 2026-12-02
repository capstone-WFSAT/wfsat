#!/usr/bin/env bash
# Dashboard telemetry is independent of whether internet sharing is enabled.
_observe_only=0
_dashboard_mode=0
_session_mode=0
if [[ "${1:-}" == --dashboard || "${1:-}" == --observe || "${1:-}" == --session ]]; then
	if [ "$#" -ne 2 ] || [[ ! "${2:-}" =~ ^[a-zA-Z0-9_.-]{1,15}$ ]] || [[ "$2" == -* ]]; then
		echo "[!] Select a Wi-Fi interface for the normal AP." >&2
		return 1
	fi
	_dashboard_mode=1
	LAB_IFACE="$2"
	if [ "$1" = --session ]; then
		_session_mode=1
		LAB_NAT="${LAB_NAT:-1}"
		LAB_WRITE_CONFIG=0
	elif [ "$1" = --observe ]; then
		# Legacy command: retain its offline behavior for existing callers.
		_observe_only=1
		LAB_NAT=0
		LAB_WRITE_CONFIG=0
	else
		LAB_NAT=1
		LAB_WRITE_CONFIG=1
	fi
elif [ "$#" -ne 0 ]; then
	echo "Usage: lab_victim_ap.sh [--dashboard|--observe|--session <interface>]" >&2
	return 1
fi
