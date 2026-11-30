#!/usr/bin/env bash
# Hardware-free viewer checks; no AP or real desktop is started.
set -eu
source "$(dirname "${BASH_SOURCE[0]}")/../lab_ap_window.sh"
test_dir=$(mktemp -d)
trap '_ap_close_info_window; rm -rf -- "$test_dir"' EXIT
_workdir="$test_dir"
mkdir "$test_dir/bin"
cat > "$test_dir/bin/xterm" <<'SH'
#!/usr/bin/env bash
while [ "$1" != -e ]; do shift; done
shift
exec "$@"
SH
cat > "$test_dir/bin/tail" <<'SH'
#!/usr/bin/env bash
printf 'TAIL %s\n' "$@"
SH
chmod +x "$test_dir/bin/xterm" "$test_dir/bin/tail"
export PATH="$test_dir/bin:$PATH"
LAB_ESSID='Lab $(touch SHOULD_NOT_EXIST); "quoted"'
LAB_PASS='secret $(touch SHOULD_NOT_EXIST)'
LAB_IFACE=wlan1
LAB_AP_IP=192.168.50.1
LAB_CIDR=24
LAB_CHANNEL=6
LAB_DHCP_START=192.168.50.50
LAB_DHCP_END=192.168.50.150
LAB_OPEN=0
_bssid=02:00:00:00:00:01
_hostapd_pid=$$
touch "$test_dir/hostapd.log"

# Headless hosts continue without creating a file or viewer.
export DISPLAY=''
_ap_open_info_window
[ -z "${_ap_info_file:-}" ]

# Desktop data is displayed literally, including shell metacharacters.
export DISPLAY=:test
_ap_open_info_window
wait "$_ap_info_pid"
_ap_info_pid=''
grep -F -- "$LAB_ESSID" "$test_dir/ap-info-window.log"
grep -F -- "$LAB_PASS" "$test_dir/ap-info-window.log"
grep -F -- "$_bssid" "$test_dir/ap-info-window.log"
grep -F -- "TAIL --pid=$$" "$test_dir/ap-info-window.log"
# Windows Git Bash emulates POSIX modes; check actual Linux permissions on Kali.
if [ "$(uname -s)" = Linux ]; then
	[ "$(stat -c %a "$_ap_info_file")" = 600 ]
fi
saved_file=$_ap_info_file
_ap_close_info_window
[ ! -e "$saved_file" ]

# Open APs never show a passphrase.
LAB_OPEN=1
_ap_open_info_window
wait "$_ap_info_pid"
_ap_info_pid=''
grep -F 'OPEN (no password)' "$test_dir/ap-info-window.log"
if grep -F -- "$LAB_PASS" "$test_dir/ap-info-window.log"; then
	echo 'FAIL: open AP showed a password' >&2
	exit 1
fi
[ ! -e SHOULD_NOT_EXIST ]
echo 'PASS: local AP info viewer'
