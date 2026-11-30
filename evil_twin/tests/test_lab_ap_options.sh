#!/usr/bin/env bash
set -eu
base=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
LAB_NAT=0 LAB_WRITE_CONFIG=0 LAB_IFACE=''
source "$base/lab_ap_options.sh" --dashboard wlan1
[ "$LAB_NAT:$LAB_WRITE_CONFIG:$LAB_IFACE:$_dashboard_mode:$_observe_only" = 1:1:wlan1:1:0 ]
source "$base/lab_ap_options.sh" --observe wlan1
[ "$LAB_NAT:$LAB_WRITE_CONFIG:$_observe_only" = 0:0:1 ]
if source "$base/lab_ap_options.sh" --dashboard '-bad'; then exit 1; fi
if source "$base/lab_ap_options.sh" wlan1; then exit 1; fi

# Extract only the routing cleanup function; never execute the attack script.
source <(sed -n '/^function clean_initialize_iptables_nftables()/,/^}/p' "$base/et_sniffing_attack.sh")
debug_print() { :; }
is_first_routing_modifier_airgeddon_instance() { return 0; }
is_last_airgeddon_instance() { return 0; }
clean_all_iptables_nftables() { calls="${calls}global "; }
clean_this_instance_iptables_nftables() { calls="${calls}local "; }
prepare_iptables_nftables() { calls="${calls}prepare "; }
clean_all_iptables_nftables=1
preserve_external_aps=1
calls=''
clean_initialize_iptables_nftables start
clean_initialize_iptables_nftables end
[ "$calls" = 'prepare local ' ]
preserve_external_aps=0
calls=''
clean_initialize_iptables_nftables start
clean_initialize_iptables_nftables end
[ "$calls" = 'global prepare global ' ]
# The instance cleanup removes only its own fake-AP NAT rule and chains.
source <(sed -n '/^function clean_this_instance_iptables_nftables()/,/^}/p' "$base/et_sniffing_attack.sh")
source <(sed -n '/^function prepare_iptables_nftables()/,/^}/p' "$base/et_sniffing_attack.sh")
mock_rules() { printf '%s\n' "$*"; }
iptables_cmd=mock_rules
iptables_nftables=0
airgeddon_instance_name=ag_test
et_ip_range=192.169.1.0
std_c_mask=255.255.255.0
internet_interface=eth0
interface=wlan0
preserve_external_aps=1
output=$(prepare_iptables_nftables)
[[ "$output" == *'-t nat -D POSTROUTING -s 192.169.1.0/255.255.255.0 -o eth0 -j MASQUERADE'* ]]
[[ "$output" == *'-I FORWARD 1 -j forward_ag_test'* ]]
[[ "$output" != *'-P FORWARD'* ]]
[[ "$output" != *'wfsat-normal-ap'* ]]
[[ "$output" != *'-t nat -F'* ]]
echo 'PASS: dashboard internet options and normal AP routing preservation'
