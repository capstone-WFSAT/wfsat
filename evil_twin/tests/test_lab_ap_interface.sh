#!/usr/bin/env bash
# Hardware-free lifecycle: NM/supplicant release is asynchronous after reset.
set -eu
test_dir=$(mktemp -d)
trap 'rm -rf -- "$test_dir"' EXIT
source "$(dirname "${BASH_SOURCE[0]}")/../lab_ap_interface.sh"
LAB_IFACE=wlan1
LAB_AP_IP=192.168.50.1
LAB_CIDR=24
_ap_wpa_ctrl_dir="$test_dir/ctrl"
mkdir "$_ap_wpa_ctrl_dir"
echo managed > "$test_dir/mode"
echo nm > "$test_dir/owner"
echo yes > "$test_dir/nm"
touch "$_ap_wpa_ctrl_dir/wlan1"
nmcli() {
	case "$*" in
		'-g GENERAL.NM-MANAGED dev show wlan1') cat "$test_dir/nm" ;;
		'-g GENERAL.STATE dev show wlan1')
			if [ -e "$test_dir/pending" ]; then echo '100 (connected)'; else echo '10 (unmanaged)'; fi ;;
		'dev set wlan1 managed no')
			echo no > "$test_dir/nm"; echo 2 > "$test_dir/pending" ;;
		'dev set wlan1 managed yes')
			# Handing an interface still in AP mode to NM is a lifecycle failure.
			[ "$(cat "$test_dir/mode")" = managed ] || return 1
			echo yes > "$test_dir/nm"; echo nm > "$test_dir/owner"
			touch "$_ap_wpa_ctrl_dir/wlan1" ;;
		*) echo "Unexpected nmcli: $*" >&2; return 1 ;;
	esac
}
sleep() {
	if [ -e "$test_dir/pending" ]; then
		local left
		left=$(cat "$test_dir/pending")
		if [ "$left" -eq 1 ]; then
			rm "$test_dir/pending"
			# NM becomes unmanaged before its supplicant socket disappears.
			touch "$test_dir/socket-pending"
		else echo $((left - 1)) > "$test_dir/pending"; fi
	elif [ -e "$test_dir/socket-pending" ]; then
		rm "$test_dir/socket-pending" "$_ap_wpa_ctrl_dir/wlan1"
		echo none > "$test_dir/owner"
	fi
}
ip() {
	[[ " $* " == *' wlan1 '* ]] || return 1
	echo "$*" >> "$test_dir/ip-calls"
	if [ "$*" = 'link set wlan1 up' ]; then touch "$test_dir/up"; fi
	if [ "$*" = 'link set wlan1 down' ]; then rm -f "$test_dir/up"; fi
}
iw() {
	[ "$*" = 'dev wlan1 set type managed' ] || return 1
	[ "$(cat "$test_dir/owner")" = none ] || return 1
	[ ! -e "$test_dir/fail-restore" ] || return 1
	echo managed > "$test_dir/mode"
}
for cycle in 1 2 3; do
	_ap_interface_prepared=0
	_ap_release_interface
	[ "$(cat "$test_dir/owner")" = none ]
	[ -f "$test_dir/up" ]
	# hostapd takes AP mode and leaves that mode behind when its process exits.
	echo AP > "$test_dir/mode"
	_ap_restore_interface
	[ "$(cat "$test_dir/mode")" = managed ]
	[ "$(cat "$test_dir/nm")" = yes ]
done
# A device originally outside NM must remain outside NM after reset.
echo no > "$test_dir/nm"
echo none > "$test_dir/owner"
rm -f "$_ap_wpa_ctrl_dir/wlan1"
_ap_release_interface
echo AP > "$test_dir/mode"
_ap_restore_interface
[ "$(cat "$test_dir/nm")" = no ]
[ "$(cat "$test_dir/mode")" = managed ]
# A stuck supplicant must stop startup before IP/mode changes.
sleep() { :; }
touch "$_ap_wpa_ctrl_dir/wlan1"
_ap_interface_prepared=0
before=$(wc -l < "$test_dir/ip-calls")
if _ap_release_interface; then
	echo 'FAIL: startup continued while supplicant owned the interface' >&2
	exit 1
fi
[ "$before" -eq "$(wc -l < "$test_dir/ip-calls")" ]
# Resume the mock's pending release for the restoration failure case.
rm -f "$test_dir/pending" "$_ap_wpa_ctrl_dir/wlan1"
sleep() {
	rm -f "$test_dir/pending" "$_ap_wpa_ctrl_dir/wlan1"
	echo none > "$test_dir/owner"
}
# Cleanup errors must propagate and must not hand AP mode back to NM.
_ap_release_interface
echo AP > "$test_dir/mode"
touch "$test_dir/fail-restore"
if _ap_restore_interface; then
	echo 'FAIL: restoration failure was ignored' >&2
	exit 1
fi
[ "$(cat "$test_dir/nm")" = no ]
echo 'PASS: three AP start/reset cycles, async NM/socket release, cleanup error propagation'
