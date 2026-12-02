"""Isolated KARMA virtual wireless testbed (mac80211_hwsim + client netns) and dashboard sync.

Provides:
- KarmaVirtualLab: allocates 3 mac80211_hwsim virtual radios (transmitter, radio, victim),
  places the virtual client radio inside an isolated network namespace (wfsat-karma-victim),
  and runs wpa_supplicant with saved Open SSID entries (PNL) so real 802.11 Directed Probe
  Request, Probe Response, Association, and DHCP frames are captured without external hardware.
- KarmaCliMonitor: runs the isolated virtual testbed from the console while streaming live
  TShark packet evidence to <WFSAT_LOG_DIR>/scenarios/karma/karma_live.json for the WFSAT
  web dashboard.

Usage (Linux, root):
  Terminal 1 (isolated testbed + virtual client + dashboard sync):
    sudo python3 -m practice.karma_lab
  Terminal 2 (run configured KARMA lab exercise script; Ctrl+C stops exercise only):
    sudo python3 -m practice.karma_lab --attack
  Active detection check (send 3 synthetic probe SSIDs to verify responder behavior):
    sudo python3 -m practice.karma_lab --probe-test
  Defense verification mode (disable Open PNL auto-join / enable MAC randomization):
    sudo python3 -m practice.karma_lab --disable-autojoin --mac-randomization
  Inspect / cleanup:
    sudo python3 -m practice.karma_lab --status
    sudo python3 -m practice.karma_lab --cleanup
"""
import argparse
import json
import os
from pathlib import Path
import queue
import random
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid

from practice.evil_lab import (
    CHANNEL_FREQS,
    _detect_ns_wifi_iface,
    _existing_namespaces,
    _move_phy_to_netns,
    _run,
    _stop_proc,
    hwsim_available,
    list_hwsim_radios,
)
from practice.packets import (
    FIELDS,
    KARMA_PROBE_TEST_PREFIX,
    REQUIRED,
    KarmaEvidence,
    decode,
)

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_VICTIM_NS = "wfsat-karma-victim"
DEFAULT_CHANNEL = 6
DEFAULT_PNL_SSIDS = ("Cafe_Free_WiFi", "Library_Guest", "Station_Guest")


def now_ms():
    return int(time.time() * 1000)


def _log_root():
    return Path(os.environ.get("WFSAT_LOG_DIR", "/tmp/et_logs"))


def _live_json_path():
    return _log_root() / "scenarios" / "karma" / "karma_live.json"


def _lab_state_path():
    return _log_root() / "scenarios" / "karma" / "lab_state.json"


def make_probe_test_ssids(count=3):
    """Generate non-existent random SSIDs for active KARMA detection verification."""
    return [f"{KARMA_PROBE_TEST_PREFIX}{uuid.uuid4().hex[:6].upper()}" for _ in range(max(1, count))]


def is_laa_mac(mac):
    """Return True if mac is a unicast Locally Administered Address (LAA)."""
    if not mac or len(mac) != 17:
        return False
    try:
        first = int(mac.split(":")[0], 16)
    except ValueError:
        return False
    return bool(first & 0x02) and not bool(first & 0x01)


def generate_random_laa_mac(exclude=None):
    """Generate a unicast Locally Administered Address (LAA) distinct from excluded MACs."""
    excluded = {m.lower() for m in (exclude or ()) if m}
    for _ in range(32):
        octets = [random.randint(0, 255) for _ in range(6)]
        octets[0] = (octets[0] | 0x02) & 0xFE
        # Avoid 02:00:00 prefix commonly used by default mac80211_hwsim radios
        if octets[0] == 0x02 and octets[1] == 0x00 and octets[2] == 0x00:
            octets[0] = 0x0A
        candidate = ":".join(f"{b:02x}" for b in octets)
        if candidate not in excluded:
            return candidate
    return "0a:57:46:53:41:54"


def send_scapy_probe_requests(iface, ssids, source_mac="02:53:45:4e:53:01"):
    """Best-effort fallback active probe transmission for physical monitor interfaces."""
    try:
        from scapy.all import Dot11, Dot11Elt, Dot11ProbeReq, RadioTap, sendp
    except ImportError:
        return False, "scapy 미설치로 물리 모니터 인터페이스 통제 Probe 송출 불가"
    try:
        for ssid in ssids:
            pkt = (
                RadioTap()
                / Dot11(type=0, subtype=4, addr1="ff:ff:ff:ff:ff:ff", addr2=source_mac, addr3="ff:ff:ff:ff:ff:ff")
                / Dot11ProbeReq()
                / Dot11Elt(ID=0, info=ssid.encode("utf-8"))
            )
            sendp(pkt, iface=iface, count=2, inter=0.05, verbose=False)
        return True, f"통제 Probe {len(ssids)}건 송출 완료"
    except (OSError, RuntimeError, ValueError) as exc:
        return False, f"통제 Probe 송출 실패: {exc}"


class KarmaVirtualLab:
    """Manages 3 mac80211_hwsim radios + an isolated virtual PNL client namespace."""

    def __init__(self, *, victim_ns=DEFAULT_VICTIM_NS, channel=DEFAULT_CHANNEL,
                 pnl_ssids=DEFAULT_PNL_SSIDS, auto_join_disabled=False,
                 mac_randomization=False):
        self.victim_ns = victim_ns
        self.channel = int(channel)
        self.pnl_ssids = tuple(s for s in pnl_ssids if s) or DEFAULT_PNL_SSIDS
        self.auto_join_disabled = bool(auto_join_disabled)
        self.mac_randomization = bool(mac_randomization)
        self.loaded_hwsim = False
        self.created_ns = False
        self.roles = {}  # transmitter, radio, victim
        self.victim_iface = ""
        self.victim_mac = ""
        self.permanent_victim_mac = ""
        self.randomized_macs = []
        self.victim_phy = ""
        self._workdir = None
        self._wpa_proc = None
        self._ping_proc = None
        self._stop_event = threading.Event()
        self._watcher_thread = None
        self._nm_detached = []

    def create(self):
        if not hasattr(os, "geteuid") or os.geteuid() != 0:
            raise RuntimeError("가상 KARMA 실습은 root 권한이 필요합니다.")
        for binary in ("iw", "ip", "modprobe"):
            if not shutil.which(binary):
                raise RuntimeError(f"필수 도구 누락: {binary}")

        if self.victim_ns in _existing_namespaces():
            _run(["ip", "netns", "del", self.victim_ns], check=False)
            time.sleep(0.3)

        radios = list_hwsim_radios()
        if len(radios) < 3:
            if not Path("/sys/module/mac80211_hwsim").exists():
                _run(["modprobe", "mac80211_hwsim", "radios=3"])
                self.loaded_hwsim = True
                time.sleep(0.6)
                radios = list_hwsim_radios()
            else:
                rm = _run(["modprobe", "-r", "mac80211_hwsim"], check=False)
                if rm.returncode == 0:
                    _run(["modprobe", "mac80211_hwsim", "radios=3"])
                    self.loaded_hwsim = True
                    time.sleep(0.6)
                    radios = list_hwsim_radios()
        if len(radios) < 3:
            raise RuntimeError(
                f"mac80211_hwsim 가상 무선 라디오 3개가 필요합니다 (현재 사용 가능 {len(radios)}개). "
                "기존 hwsim 사용 프로세스를 종료한 뒤 'sudo modprobe -r mac80211_hwsim && sudo modprobe mac80211_hwsim radios=3'로 초기화하세요."
            )

        transmitter, radio, victim = radios[:3]
        self.roles = {
            "transmitter": transmitter,
            "radio": radio,
            "victim": victim,
        }
        self.victim_phy = victim["phy"]

        if shutil.which("nmcli"):
            for r in (transmitter, radio, victim):
                res = _run(["nmcli", "dev", "set", r["name"], "managed", "no"], check=False)
                if res.returncode == 0:
                    self._nm_detached.append(r["name"])

        _run(["ip", "netns", "add", self.victim_ns])
        self.created_ns = True
        _run(["ip", "netns", "exec", self.victim_ns, "ip", "link", "set", "lo", "up"])
        _move_phy_to_netns(self.victim_phy, self.victim_ns)
        time.sleep(0.3)
        self.victim_iface, self.victim_mac = _detect_ns_wifi_iface(self.victim_ns)
        self.victim_mac = (self.victim_mac or victim["mac"] or "").lower()
        self.permanent_victim_mac = self.victim_mac
        _run(["ip", "netns", "exec", self.victim_ns, "ip", "link", "set", self.victim_iface, "up"])
        self.roles["victim"] = {
            **victim,
            "name": self.victim_iface,
            "mac": self.victim_mac,
            "permanent_mac": self.permanent_victim_mac,
            "netns": self.victim_ns,
        }
        return self.roles

    def victim_role_dict(self, slot=3):
        v = self.roles.get("victim")
        if not v:
            return None
        return {
            "slot": slot,
            "role": "victim (가상 PNL 단말)",
            "name": v["name"],
            "phy": v["phy"],
            "path": f"netns:{self.victim_ns}",
            "mac": self.victim_mac or v["mac"],
            "permanent_mac": self.permanent_victim_mac or v.get("permanent_mac") or v["mac"],
            "auto_join_disabled": self.auto_join_disabled,
            "mac_randomization": self.mac_randomization,
        }

    def defense_state(self):
        return {
            "auto_join_disabled": self.auto_join_disabled,
            "mac_randomization": self.mac_randomization,
            "permanent_mac": self.permanent_victim_mac,
            "current_mac": self.victim_mac,
            "randomized_macs": list(self.randomized_macs[-8:]),
        }

    def device_info(self):
        out = {}
        for key in ("transmitter", "radio", "victim"):
            r = self.roles.get(key)
            if r:
                entry = {
                    "iface": r["name"],
                    "phy": r["phy"],
                    "mac": (self.victim_mac or r["mac"]) if key == "victim" else r["mac"],
                    "netns": r.get("netns", "root"),
                    "pnl": list(self.pnl_ssids) if key == "victim" else [],
                }
                if key == "victim":
                    entry["permanent_mac"] = self.permanent_victim_mac or r.get("permanent_mac") or r["mac"]
                    entry["auto_join_disabled"] = self.auto_join_disabled
                    entry["mac_randomization"] = self.mac_randomization
                out[key] = entry
        return out

    def build_victim_wpa_conf(self, ctrl_dir):
        """Build wpa_supplicant.conf matching active KARMA client defense settings."""
        freq = CHANNEL_FREQS.get(self.channel, 2437)
        conf_lines = [
            f"ctrl_interface={ctrl_dir}",
            "update_config=0",
            f"freq_list={freq}",
        ]
        if self.mac_randomization:
            conf_lines.extend([
                "mac_addr=1",
                "preassoc_mac_addr=1",
                "rand_addr_lifetime=60",
            ])
        for idx, ssid in enumerate(self.pnl_ssids):
            conf_lines.extend([
                "",
                "network={",
                f'    ssid="{ssid}"',
            ])
            if self.auto_join_disabled:
                conf_lines.append("    disabled=1")
            else:
                conf_lines.append("    scan_ssid=1")
            conf_lines.extend([
                "    key_mgmt=NONE",
                f"    priority={len(self.pnl_ssids) - idx}",
                "}",
            ])
        return "\n".join(conf_lines) + "\n"

    def _set_victim_mac(self, target_mac):
        """Change victim wireless interface MAC inside victim_ns while interface is down."""
        if not target_mac or not self.victim_iface or self.victim_ns not in _existing_namespaces():
            return False, "가상 단말 네임스페이스가 활성화되어 있지 않습니다."
        target_mac = target_mac.lower()
        _run(["ip", "netns", "exec", self.victim_ns, "ip", "link", "set", "dev", self.victim_iface, "down"], check=False)
        res = _run(
            ["ip", "netns", "exec", self.victim_ns, "ip", "link", "set", "dev", self.victim_iface, "address", target_mac],
            check=False,
        )
        _run(["ip", "netns", "exec", self.victim_ns, "ip", "link", "set", "dev", self.victim_iface, "up"], check=False)
        if res.returncode != 0:
            return False, f"가상 단말 MAC 변경 실패: {res.stderr.strip()}"
        self.victim_mac = target_mac
        if "victim" in self.roles:
            self.roles["victim"]["mac"] = target_mac
        return True, target_mac

    def start_victim(self, workdir):
        """Start wpa_supplicant configured with Open PNL entries (and active defenses) inside victim_ns."""
        if not shutil.which("wpa_supplicant"):
            raise RuntimeError("가상 단말 실행에 wpa_supplicant가 필요합니다. (sudo apt install -y wpasupplicant)")
        self._workdir = Path(workdir)
        self._workdir.mkdir(parents=True, exist_ok=True)
        ctrl_dir = self._workdir / "wpa_ctrl"
        ctrl_dir.mkdir(parents=True, exist_ok=True)

        if self.mac_randomization and (not self.victim_mac or self.victim_mac == self.permanent_victim_mac):
            new_mac = generate_random_laa_mac(exclude=(self.permanent_victim_mac, self.victim_mac))
            ok, _ = self._set_victim_mac(new_mac)
            if ok and new_mac not in self.randomized_macs:
                self.randomized_macs.append(new_mac)

        conf_path = self._workdir / "victim_karma_wpa.conf"
        conf_path.write_text(self.build_victim_wpa_conf(ctrl_dir), encoding="utf-8")
        conf_path.chmod(0o600)

        log_path = self._workdir / "victim-wpa.log"
        log_fh = log_path.open("ab")
        try:
            self._wpa_proc = subprocess.Popen(
                [
                    "ip", "netns", "exec", self.victim_ns,
                    "wpa_supplicant", "-D", "nl80211",
                    "-i", self.victim_iface, "-c", str(conf_path),
                ],
                stdin=subprocess.DEVNULL,
                stdout=log_fh,
                stderr=log_fh,
                start_new_session=True,
            )
        finally:
            log_fh.close()

        self._stop_event.clear()
        self._watcher_thread = threading.Thread(target=self._victim_loop, daemon=True)
        self._watcher_thread.start()

    def reconfigure_victim(self, *, auto_join_disabled=None, mac_randomization=None):
        """Apply updated Open auto-join / MAC randomization defense policy immediately."""
        prev_mac_rand = self.mac_randomization
        if auto_join_disabled is not None:
            self.auto_join_disabled = bool(auto_join_disabled)
        if mac_randomization is not None:
            self.mac_randomization = bool(mac_randomization)
        if not self._workdir or not self.victim_iface:
            return False, "가상 PNL 단말이 아직 시작되지 않았습니다."

        self.stop_victim()
        if self.victim_ns in _existing_namespaces():
            _run(["ip", "netns", "exec", self.victim_ns, "ip", "addr", "flush", "dev", self.victim_iface], check=False)

        mac_err = ""
        if self.mac_randomization:
            if not prev_mac_rand or self.victim_mac == self.permanent_victim_mac:
                new_mac = generate_random_laa_mac(exclude=(self.permanent_victim_mac, self.victim_mac))
                ok, detail = self._set_victim_mac(new_mac)
                if ok:
                    if new_mac not in self.randomized_macs:
                        self.randomized_macs.append(new_mac)
                else:
                    mac_err = detail
        elif prev_mac_rand and self.permanent_victim_mac:
            self._set_victim_mac(self.permanent_victim_mac)

        self.start_victim(self._workdir)
        join_txt = "Open 자동 연결 해제(PNL 중단)" if self.auto_join_disabled else "Open PNL 자동 연결 허용"
        mac_txt = f"MAC 랜덤화({self.victim_mac})" if self.mac_randomization else f"고정 MAC({self.victim_mac})"
        if mac_err:
            return False, f"가상 단말 재시작 완료 ({join_txt}) · {mac_err}"
        return True, f"가상 단말 방어 재설정 완료 · {join_txt} · {mac_txt}"

    def send_controlled_probes(self, ssids=None):
        """Trigger Directed Probe Requests for non-existent test SSIDs inside victim_ns."""
        targets = list(ssids or make_probe_test_ssids(3))
        if not self.victim_iface or self.victim_ns not in _existing_namespaces():
            return False, "가상 단말 네임스페이스가 활성화되어 있지 않습니다."
        freq = CHANNEL_FREQS.get(self.channel, 2437)
        argv = [
            "ip", "netns", "exec", self.victim_ns,
            "iw", "dev", self.victim_iface, "scan", "freq", str(freq), "ssid", *targets,
        ]
        res = _run(argv, check=False)
        if res.returncode != 0:
            # Retry with passive trigger if busy
            time.sleep(0.4)
            res = _run(argv, check=False)
        return res.returncode == 0, ", ".join(targets)

    def _trigger_pnl_probe(self):
        freq = CHANNEL_FREQS.get(self.channel, 2437)
        base = ["ip", "netns", "exec", self.victim_ns, "iw", "dev", self.victim_iface, "scan", "freq", str(freq), "ssid", *self.pnl_ssids]
        if self.mac_randomization:
            res = _run([*base, "randomise"], check=False)
            if res.returncode == 0:
                return
        _run(base, check=False)

    def _trigger_wildcard_scan(self):
        """Trigger a wildcard (no saved SSID) probe scan when Open auto-join / PNL is disabled."""
        freq = CHANNEL_FREQS.get(self.channel, 2437)
        base = ["ip", "netns", "exec", self.victim_ns, "iw", "dev", self.victim_iface, "scan", "freq", str(freq)]
        if self.mac_randomization:
            res = _run([*base, "randomise"], check=False)
            if res.returncode == 0:
                return
        _run(base, check=False)

    def _current_victim_bssid(self):
        proc = _run(["ip", "netns", "exec", self.victim_ns, "iw", "dev", self.victim_iface, "link"], check=False)
        if proc.returncode != 0:
            return None
        match = re.search(r"Connected to ([0-9a-fA-F:]{17})", proc.stdout)
        return match.group(1).lower() if match else None

    def _write_dhcp_hook_script(self):
        """Write a minimal DHCP script that configures IP/route only and never touches host /etc/resolv.conf."""
        script = self._workdir / "victim-dhcp-hook.sh"
        script.write_text(
            "#!/bin/sh\n"
            "case \"${reason:-$1}\" in\n"
            "  PREINIT|deconfig)\n"
            "    ip link set \"$interface\" up 2>/dev/null || true\n"
            "    ;;\n"
            "  BOUND|RENEW|REBIND|REBOOT|bound|renew)\n"
            "    ip_addr=\"${new_ip_address:-$ip}\"\n"
            "    netmask=\"${new_subnet_mask:-${subnet:-255.255.255.0}}\"\n"
            "    routers=\"${new_routers:-$router}\"\n"
            "    ip addr flush dev \"$interface\" 2>/dev/null || true\n"
            "    if [ -n \"$ip_addr\" ]; then\n"
            "      ip addr add \"$ip_addr/$netmask\" dev \"$interface\" 2>/dev/null || true\n"
            "    fi\n"
            "    if [ -n \"$routers\" ]; then\n"
            "      gw=\"${routers%% *}\"\n"
            "      ip route replace default via \"$gw\" dev \"$interface\" 2>/dev/null || true\n"
            "    fi\n"
            "    ;;\n"
            "esac\n"
            "exit 0\n",
            encoding="utf-8",
        )
        script.chmod(0o755)
        return script

    def _obtain_dhcp_and_gateway(self):
        _run(["ip", "netns", "exec", self.victim_ns, "ip", "addr", "flush", "dev", self.victim_iface], check=False)
        hook_script = self._write_dhcp_hook_script()
        if shutil.which("dhclient"):
            pidfile = self._workdir / "dhclient.pid"
            leasefile = self._workdir / "dhclient.leases"
            _run([
                "ip", "netns", "exec", self.victim_ns,
                "dhclient", "-1", "-4", "-pf", str(pidfile), "-lf", str(leasefile),
                "-sf", str(hook_script), self.victim_iface,
            ], check=False)
        elif shutil.which("udhcpc"):
            _run([
                "ip", "netns", "exec", self.victim_ns,
                "udhcpc", "-n", "-q", "-t", "5", "-s", str(hook_script), "-i", self.victim_iface,
            ], check=False)
        elif shutil.which("dhcpcd"):
            _run([
                "ip", "netns", "exec", self.victim_ns,
                "dhcpcd", "-4", "-1", "--nohook", "resolv.conf,hostname,ntp.conf,lookup-hostname",
                self.victim_iface,
            ], check=False)
        route = _run(["ip", "netns", "exec", self.victim_ns, "ip", "-j", "route", "show", "default"], check=False)
        if route.returncode == 0 and route.stdout.strip():
            try:
                rows = json.loads(route.stdout)
                if rows and rows[0].get("gateway"):
                    return rows[0]["gateway"]
            except (ValueError, IndexError, KeyError):
                pass
        return None

    def _restart_ping(self, target_ip):
        _stop_proc(self._ping_proc, timeout=2)
        self._ping_proc = None
        if not target_ip or not shutil.which("ping"):
            return
        self._ping_proc = subprocess.Popen(
            ["ip", "netns", "exec", self.victim_ns, "ping", "-i", "2", "-W", "1", target_ip],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )

    def _victim_loop(self):
        last_bssid = None
        last_probe = 0.0
        while not self._stop_event.is_set():
            bssid = self._current_victim_bssid()
            if bssid and not self.auto_join_disabled and bssid != last_bssid:
                last_bssid = bssid
                gw = self._obtain_dhcp_and_gateway()
                if gw and not self._stop_event.is_set():
                    self._restart_ping(gw)
            elif not bssid or self.auto_join_disabled:
                if last_bssid is not None:
                    last_bssid = None
                    _stop_proc(self._ping_proc, timeout=2)
                    self._ping_proc = None
                now_t = time.monotonic()
                if now_t - last_probe >= 4.5:
                    last_probe = now_t
                    if self.auto_join_disabled:
                        self._trigger_wildcard_scan()
                    else:
                        self._trigger_pnl_probe()
            self._stop_event.wait(1.5)

    def stop_victim(self):
        self._stop_event.set()
        if self._watcher_thread and self._watcher_thread.is_alive():
            self._watcher_thread.join(timeout=3)
        _stop_proc(self._ping_proc, timeout=2)
        self._ping_proc = None
        _stop_proc(self._wpa_proc, timeout=4)
        self._wpa_proc = None

    def close(self):
        errors = []
        self.stop_victim()
        if self.created_ns and self.victim_ns in _existing_namespaces():
            res = _run(["ip", "netns", "del", self.victim_ns], check=False)
            if res.returncode != 0:
                errors.append(f"가상 단말 네임스페이스 정리 실패 ({self.victim_ns}): {res.stderr.strip()}")
            else:
                time.sleep(0.3)
        self.created_ns = False
        if self.loaded_hwsim and Path("/sys/module/mac80211_hwsim").exists():
            res = _run(["modprobe", "-r", "mac80211_hwsim"], check=False)
            if res.returncode != 0:
                errors.append(f"mac80211_hwsim 언로드 실패: {res.stderr.strip()}")
        self.loaded_hwsim = False
        return errors


class KarmaCliMonitor:
    """Console KARMA virtual testbed runner with live Dashboard JSON sync."""

    def __init__(self, *, channel=DEFAULT_CHANNEL, pnl_ssids=DEFAULT_PNL_SSIDS,
                 start_victim=True, enable_nat=False,
                 auto_join_disabled=False, mac_randomization=False):
        self.channel = int(channel)
        self.pnl_ssids = tuple(pnl_ssids)
        self.start_victim = start_victim
        self.enable_nat = enable_nat
        self.auto_join_disabled = bool(auto_join_disabled)
        self.mac_randomization = bool(mac_randomization)

        self.session_id = f"cli_karma_{int(time.time())}"
        self.output = _log_root() / "practice" / self.session_id
        self.live_path = _live_json_path()
        self.state_path = _lab_state_path()
        self.lab = KarmaVirtualLab(
            channel=self.channel,
            pnl_ssids=self.pnl_ssids,
            auto_join_disabled=self.auto_join_disabled,
            mac_randomization=self.mac_randomization,
        )
        self.evidence = KarmaEvidence(
            started=now_ms(),
            require_directed_probe=start_victim and not self.auto_join_disabled,
        )
        self.fields = list(FIELDS)
        self.uplink = ""
        self.nat_active = False
        self.packet_queue = queue.Queue(maxsize=12000)
        self.processes = {}
        self.readers = []
        self.commands = []
        self.capture_started = {}
        self.files = []
        self.warnings = []
        self.errors = []
        self.stopping = False

    def _default_uplink(self):
        proc = _run(["ip", "-j", "route", "show", "default"], check=False)
        if proc.returncode != 0 or not proc.stdout.strip():
            return ""
        try:
            for row in json.loads(proc.stdout):
                if row.get("dev"):
                    return row["dev"]
        except ValueError:
            pass
        return ""

    def _prepare_radio_monitor(self, iface):
        _run(["ip", "link", "set", iface, "down"])
        _run(["iw", "dev", iface, "set", "type", "monitor"])
        _run(["ip", "link", "set", iface, "up"])
        _run(["iw", "dev", iface, "set", "channel", str(self.channel)])

    def _prepare_managed(self, iface):
        _run(["ip", "link", "set", iface, "down"])
        _run(["iw", "dev", iface, "set", "type", "managed"])
        _run(["ip", "link", "set", iface, "up"])

    def _iface_has_ipv4(self, iface):
        if not Path(f"/sys/class/net/{iface}").exists():
            return False
        proc = _run(["ip", "-j", "-4", "addr", "show", "dev", iface], check=False)
        if proc.returncode != 0 or not proc.stdout.strip():
            return False
        try:
            info = json.loads(proc.stdout)
            return bool(info and info[0].get("addr_info"))
        except (ValueError, IndexError, KeyError):
            return False

    def _read_capture(self, proc, source, filename):
        try:
            for line in iter(proc.stdout.readline, b""):
                pkt = decode(self.fields, line.decode("utf-8", "replace"), source, filename)
                if pkt:
                    try:
                        self.packet_queue.put_nowait(pkt)
                    except queue.Full:
                        pass
        finally:
            try:
                proc.stdout.close()
            except OSError:
                pass

    def start_capture(self, source, iface):
        if source in self.capture_started:
            return
        filename = f"{source}.pcapng"
        pcap = self.output / "private" / filename
        argv = [
            "tshark", "-n", "-l", "-i", iface,
            "-w", str(pcap), "-P", "-T", "fields",
            "-E", "separator=/t", "-E", "occurrence=f",
        ]
        for field in self.fields:
            argv.extend(["-e", field])
        log_fh = (self.output / "private" / f"capture-{source}.log").open("ab")
        try:
            proc = subprocess.Popen(
                argv, cwd=ROOT, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=log_fh, start_new_session=True,
            )
        finally:
            log_fh.close()
        self.processes[f"capture-{source}"] = proc
        self.commands.append({"name": f"capture-{source}", "time": now_ms(), "command": shlex.join(argv)})
        self.capture_started[source] = now_ms()
        self.files.append(filename)
        reader = threading.Thread(target=self._read_capture, args=(proc, source, filename), daemon=True)
        self.readers.append(reader)
        reader.start()

    def _write_lab_state(self):
        state = {
            "id": self.session_id,
            "pid": os.getpid(),
            "channel": self.channel,
            "pnl_ssids": list(self.pnl_ssids),
            "uplink": self.uplink,
            "nat": self.nat_active,
            "victim_ns": self.lab.victim_ns,
            "defense": self.lab.defense_state(),
            "roles": {
                role: {
                    "name": info["name"],
                    "phy": info["phy"],
                    "mac": info["mac"],
                }
                for role, info in self.lab.roles.items()
            },
        }
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.chmod(0o644)
        tmp.replace(self.state_path)

    def _describe_roles(self):
        out = []
        for idx, role in enumerate(("transmitter", "radio"), start=1):
            info = self.lab.roles.get(role)
            if info:
                out.append({
                    "slot": idx,
                    "role": role,
                    "name": info["name"],
                    "phy": info["phy"],
                    "path": info["path"],
                    "mac": info["mac"],
                })
        victim_desc = self.lab.victim_role_dict(slot=3)
        if victim_desc:
            out.append(victim_desc)
        return out

    def _infer_attack_state(self, snap):
        now = now_ms()
        responders = snap.get("responders") or []
        recent_suspect = any(
            r.get("verdict") != "normal" and now - r.get("last", 0) < 15000
            for r in responders
        )
        at0_up = self._iface_has_ipv4("at0")
        if at0_up and "karma_ap" not in self.capture_started:
            self.start_capture("karma_ap", "at0")
        if self.evidence.baseline and not self.evidence.attack_at and (recent_suspect or at0_up):
            self.evidence.attack_at = now
        if recent_suspect or at0_up:
            return "running"
        if self.evidence.attack_at:
            return "stopped"
        return "idle"

    def publish(self, *, status="running", active=True, cleanup_complete=False):
        snap = self.evidence.snapshot()
        now = now_ms()
        attack_status = self._infer_attack_state(snap) if active else "stopped"
        capture_meta = {
            source: {
                "started": started,
                "status": "stopped" if not active else (
                    "receiving" if now - snap["sources"].get(source, {}).get("last", 0) < 10000 else "no-recent-packets"
                ),
                "count": snap["sources"].get(source, {}).get("count", 0),
            }
            for source, started in self.capture_started.items()
        }
        payload = {
            "id": self.session_id,
            "scenario": "karma",
            "source": "cli",
            "virtual": True,
            "status": status,
            "active": active,
            "cleanup_complete": cleanup_complete,
            "pid": os.getpid(),
            "started": self.evidence.started,
            "updated": now,
            "uplink": self.uplink or None,
            "attack_status": attack_status,
            "roles": self._describe_roles(),
            "commands": self.commands[-30:],
            "capture": capture_meta,
            "files": list(self.files),
            "errors": list(self.errors[-20:]),
            "warnings": list(self.warnings[-40:]),
            "evidence": snap,
        }
        self.live_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.live_path.with_suffix(".json.tmp")
        try:
            tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
            tmp.chmod(0o644)
            tmp.replace(self.live_path)
        except OSError:
            pass

    def drain_packets(self, journal=None):
        while True:
            try:
                pkt = self.packet_queue.get_nowait()
            except queue.Empty:
                break
            self.evidence.ingest(pkt)
            if journal is not None:
                journal.write(json.dumps(pkt, ensure_ascii=False) + "\n")

    def setup(self):
        for binary in ("iw", "ip", "tshark", "modprobe"):
            if not shutil.which(binary):
                raise RuntimeError(f"필수 도구 누락: {binary}")
        raw_fields = _run(["tshark", "-G", "fields"]).stdout
        available = {
            line.split("\t")[2]
            for line in raw_fields.splitlines()
            if line.startswith("F\t") and len(line.split("\t")) > 2
        }
        if not REQUIRED <= available:
            raise RuntimeError(f"TShark 필수 필드 미지원: {sorted(REQUIRED - available)}")
        self.fields = [f for f in FIELDS if f in available]

        self.output.mkdir(parents=True, exist_ok=True)
        (self.output / "private").mkdir(mode=0o700, exist_ok=True)

        self.uplink = os.environ.get("KARMA_UPLINK") or self._default_uplink()
        self.nat_active = bool(self.enable_nat and self.uplink and shutil.which("iptables"))

        self.lab.create()
        self.evidence.devices = self.lab.device_info()
        self._prepare_managed(self.lab.roles["transmitter"]["name"])
        self._prepare_radio_monitor(self.lab.roles["radio"]["name"])
        self.start_capture("radio", self.lab.roles["radio"]["name"])

        if self.start_victim:
            self.lab.start_victim(self.output / "private" / "victim")
            self.evidence.devices = self.lab.device_info()
            self.evidence.set_defense(
                auto_join_disabled=self.auto_join_disabled,
                mac_randomization=self.mac_randomization,
                permanent_victim_mac=self.lab.permanent_victim_mac,
                current_victim_mac=self.lab.victim_mac,
                timestamp=now_ms(),
            )
            self.commands.append({
                "name": "virtual-victim",
                "time": now_ms(),
                "command": (
                    f"ip netns exec {self.lab.victim_ns} wpa_supplicant -i {self.lab.victim_iface} "
                    f"(PNL: {', '.join(self.pnl_ssids)}"
                    f"{', 자동연결해제' if self.auto_join_disabled else ''}"
                    f"{', MAC랜덤화' if self.mac_randomization else ''})"
                ),
            })

        self._write_lab_state()
        self.publish(status="running", active=True, cleanup_complete=False)

    def print_banner(self):
        r = self.lab.roles
        print("=" * 68)
        print("  WFSAT KARMA 가상 무선 실습망 (mac80211_hwsim) 실행 중")
        print("=" * 68)
        print(f"  세션 ID     : {self.session_id}")
        print(f"  채널 / PNL  : CH {self.channel} / {', '.join(self.pnl_ssids)}")
        print(f"  transmitter : {r['transmitter']['name']} ({r['transmitter']['mac']})")
        print(f"  radio (mon) : {r['radio']['name']} (monitor, tshark 캡처 중)")
        print(f"  victim      : {r['victim']['name']} ({r['victim']['mac']}, netns={self.lab.victim_ns})")
        def_tags = []
        if self.auto_join_disabled:
            def_tags.append("Open 자동연결 해제")
        if self.mac_randomization:
            def_tags.append(f"MAC 랜덤화 (고정 {self.lab.permanent_victim_mac})")
        print(f"  단말 방어   : {', '.join(def_tags) if def_tags else '미적용 (PNL 자동 연결 허용 · 고정 MAC)'}")
        print(f"  대시보드    : {self.live_path} 실시간 연동 중")
        print("-" * 68)
        print("  [다른 터미널에서 실습 진행]")
        print("    1) KARMA AP 실행 (Ctrl+C로 공격만 중지):")
        print("       sudo python3 -m practice.karma_lab --attack")
        print("    2) 통제 Probe(가짜 SSID 3건) 능동 검증:")
        print("       sudo python3 -m practice.karma_lab --probe-test")
        print("    3) 방어 검증 모드로 재시작 (Open 자동연결 해제 + MAC 랜덤화):")
        print("       sudo python3 -m practice.karma_lab --disable-autojoin --mac-randomization")
        print("-" * 68)
        print("  종료하려면 Ctrl+C 를 누르세요. (가상 무선 장치와 네임스페이스를 자동 정리합니다)")
        print("=" * 68, flush=True)

    def run(self):
        try:
            self.setup()
            self.print_banner()
            with (self.output / "private" / "frames.jsonl").open("a", encoding="utf-8") as journal:
                last_tick = 0.0
                while not self.stopping:
                    self.drain_packets(journal)
                    now_t = time.monotonic()
                    if now_t - last_tick >= 1.0:
                        last_tick = now_t
                        self.publish(status="running", active=True, cleanup_complete=False)
                        journal.flush()
                    time.sleep(0.2)
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as exc:
            self.errors.append(str(exc))
            print(f"[!] 오류: {exc}", file=sys.stderr)
        finally:
            self.shutdown()
        return 1 if self.errors else 0

    def shutdown(self):
        self.publish(status="stopping", active=True, cleanup_complete=False)
        for name in ("capture-karma_ap", "capture-radio", *list(self.processes)):
            proc = self.processes.pop(name, None)
            if proc is not None:
                _stop_proc(proc, timeout=6)
        for reader in self.readers:
            reader.join(timeout=2)
        try:
            with (self.output / "private" / "frames.jsonl").open("a", encoding="utf-8") as journal:
                self.drain_packets(journal)
        except OSError:
            pass
        self.errors.extend(self.lab.close())
        try:
            if self.state_path.exists():
                self.state_path.unlink()
        except OSError:
            pass
        self.publish(
            status="failed" if self.errors else "finished",
            active=False,
            cleanup_complete=not self.errors,
        )


def run_cli_attack(channel_override=None):
    """Terminal 2 helper: launch karma/et_karma_attack.sh on the active virtual lab."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        print("[!] Root 권한이 필요합니다. sudo로 실행하세요.", file=sys.stderr)
        return 1
    state_path = _lab_state_path()
    if not state_path.is_file():
        print(
            "[!] 실행 중인 가상 KARMA 실습망을 찾지 못했습니다.\n"
            "    먼저 다른 터미널에서 'sudo python3 -m practice.karma_lab'을 실행하세요.",
            file=sys.stderr,
        )
        return 1
    state = json.loads(state_path.read_text(encoding="utf-8"))
    roles = state.get("roles") or {}
    tx_iface = roles.get("transmitter", {}).get("name")
    channel = int(channel_override or state.get("channel") or DEFAULT_CHANNEL)
    uplink = state.get("uplink") or ""
    nat_flag = "1" if state.get("nat") else "0"
    if not tx_iface:
        print("[!] lab_state.json에 transmitter 인터페이스 정보가 없습니다.", file=sys.stderr)
        return 1

    env = dict(
        os.environ,
        interface=tx_iface,
        KARMA_CHANNEL=str(channel),
        KARMA_NAT=nat_flag,
        KARMA_UPLINK=uplink,
        WFSAT_SESSION_ID=state.get("id", "cli_karma"),
        WFSAT_LOG_DIR=str(_log_root()),
    )
    print(f"[*] KARMA AP 시작: {tx_iface} (CH={channel}, NAT={nat_flag})")
    print("    (공격만 중지하려면 Ctrl+C — 가상 단말·캡처·대시보드는 계속 유지됩니다)", flush=True)
    proc = subprocess.Popen(
        ["bash", "karma/et_karma_attack.sh"],
        cwd=ROOT, env=env, stdin=subprocess.DEVNULL, start_new_session=True,
    )
    stopping = False

    def _handle_stop(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGINT, _handle_stop)
    signal.signal(signal.SIGTERM, _handle_stop)
    try:
        while not stopping and proc.poll() is None:
            time.sleep(0.4)
        return 0
    finally:
        print("\n[*] KARMA 공격 중지 중...", flush=True)
        _stop_proc(proc, timeout=8)
        print("[+] KARMA 공격 종료 완료. 가상 단말과 대시보드 캡처는 유지됩니다.")


def run_cli_probe_test(count=3):
    """Send non-existent random SSID probes inside the active virtual lab to verify KARMA."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        print("[!] Root 권한이 필요합니다. sudo로 실행하세요.", file=sys.stderr)
        return 1
    state_path = _lab_state_path()
    if not state_path.is_file():
        print("[!] 실행 중인 가상 KARMA 실습망(lab_state.json)이 없습니다.", file=sys.stderr)
        return 1
    state = json.loads(state_path.read_text(encoding="utf-8"))
    victim_ns = state.get("victim_ns") or DEFAULT_VICTIM_NS
    victim_iface = (state.get("roles") or {}).get("victim", {}).get("name")
    channel = int(state.get("channel") or DEFAULT_CHANNEL)
    if not victim_iface or victim_ns not in _existing_namespaces():
        print("[!] 가상 단말 인터페이스를 찾지 못했습니다.", file=sys.stderr)
        return 1
    ssids = make_probe_test_ssids(count)
    freq = CHANNEL_FREQS.get(channel, 2437)
    print(f"[*] 통제 Probe 송출 ({victim_ns}/{victim_iface}, CH {channel}): {', '.join(ssids)}")
    res = _run(["ip", "netns", "exec", victim_ns, "iw", "dev", victim_iface, "scan", "freq", str(freq), "ssid", *ssids], check=False)
    if res.returncode != 0:
        print(f"[!] 스캔 명령 반환 코드 {res.returncode}: {res.stderr.strip()}", file=sys.stderr)
        return 1
    print("[+] 송출 완료. 대시보드 실습 탭에서 KARMA AP의 거짓 응답 여부를 확인하세요.")
    return 0


def print_status():
    state_path = _lab_state_path()
    if state_path.is_file():
        print(state_path.read_text(encoding="utf-8"))
    else:
        print("실행 중인 가상 KARMA 랩 상태 파일(lab_state.json)이 없습니다.")
    radios = list_hwsim_radios()
    print(f"호스트 mac80211_hwsim 라디오: {len(radios)}개")
    for r in radios:
        print(f"  - {r['name']} ({r['phy']}, {r['mac']}, mode={r['mode']})")
    print(f"가상 단말 네임스페이스({DEFAULT_VICTIM_NS}): {'존재' if DEFAULT_VICTIM_NS in _existing_namespaces() else '없음'}")
    return 0


def run_cleanup(unload_hwsim=False):
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        print("[!] Root 권한이 필요합니다.", file=sys.stderr)
        return 1
    if DEFAULT_VICTIM_NS in _existing_namespaces():
        _run(["ip", "netns", "del", DEFAULT_VICTIM_NS], check=False)
        print(f"[+] 네임스페이스 삭제: {DEFAULT_VICTIM_NS}")
    state_path = _lab_state_path()
    if state_path.exists():
        state_path.unlink()
        print(f"[+] 상태 파일 삭제: {state_path}")
    if unload_hwsim and Path("/sys/module/mac80211_hwsim").exists():
        res = _run(["modprobe", "-r", "mac80211_hwsim"], check=False)
        if res.returncode == 0:
            print("[+] mac80211_hwsim 모듈 언로드 완료")
        else:
            print(f"[!] mac80211_hwsim 언로드 실패: {res.stderr.strip()}", file=sys.stderr)
            return 1
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="WFSAT KARMA 가상 무선 실습망 (mac80211_hwsim) 및 콘솔-대시보드 연동")
    parser.add_argument("--attack", action="store_true", help="실행 중인 가상 랩에서 KARMA AP 실행")
    parser.add_argument("--probe-test", action="store_true", help="통제 Probe(존재하지 않는 무작위 SSID 3건) 송출")
    parser.add_argument("--status", action="store_true", help="현재 가상 랩 및 hwsim 인터페이스 상태 확인")
    parser.add_argument("--cleanup", action="store_true", help="잔여 가상 단말 네임스페이스 및 상태 파일 정리")
    parser.add_argument("--unload-hwsim", action="store_true", help="--cleanup 시 mac80211_hwsim 모듈도 언로드")
    parser.add_argument("--channel", type=int, default=DEFAULT_CHANNEL, help="2.4GHz 채널 (1-11, 기본 6)")
    parser.add_argument("--pnl", default=",".join(DEFAULT_PNL_SSIDS), help="가상 단말 PNL SSID 목록(쉼표 구분)")
    parser.add_argument("--no-victim", action="store_true", help="가상 PNL 단말을 자동 시작하지 않음")
    parser.add_argument("--disable-autojoin", action="store_true", help="가상 단말 Open Wi-Fi 자동 연결 해제 및 PNL Directed Probe 중단")
    parser.add_argument("--mac-randomization", action="store_true", help="가상 단말 MAC 랜덤화 활성화 (임시 LAA MAC + preassoc_mac_addr=1)")
    parser.add_argument("--nat", action="store_true", help="업링크 NAT 활성화 (기본: 오프라인 가상 랩)")
    args = parser.parse_args(argv)

    if args.status:
        return print_status()
    if args.cleanup:
        return run_cleanup(unload_hwsim=args.unload_hwsim)
    if args.attack:
        return run_cli_attack(channel_override=args.channel if args.channel != DEFAULT_CHANNEL else None)
    if args.probe_test:
        return run_cli_probe_test()

    pnl_ssids = tuple(s.strip() for s in args.pnl.split(",") if s.strip()) or DEFAULT_PNL_SSIDS
    monitor = KarmaCliMonitor(
        channel=args.channel,
        pnl_ssids=pnl_ssids,
        start_victim=not args.no_victim,
        enable_nat=args.nat,
        auto_join_disabled=args.disable_autojoin,
        mac_randomization=args.mac_randomization,
    )

    def _stop(*_):
        monitor.stopping = True

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGHUP, _stop)
    return monitor.run()


if __name__ == "__main__":
    sys.exit(main())
