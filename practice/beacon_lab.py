"""Isolated Beacon Flood virtual wireless testbed (mac80211_hwsim + normal AP + victim netns).

Provides:
- BeaconVirtualLab: allocates 4 mac80211_hwsim virtual radios (transmitter, radio, normal_ap, victim),
  runs an isolated legitimate hostapd AP (Beacon_Lab_AP) on normal_ap, places the victim radio inside
  a dedicated network namespace (wfsat-bf-victim) to measure real normal-usage impact (ping RTT/loss
  and Wi-Fi scan clutter), and executes real defenses:
    1) Client BSSID pinning + authorized BSSID/OUI allowlist (set_client_bssid_pin)
    2) WIDS/WIPS Beacon rate-limit auto-containment (handled with BeaconEvidence)
    3) RRM clean channel switch (switch_clean_channel: hostapd_cli chan_switch / restart on CH 11)
- BeaconCliMonitor: runs the isolated virtual testbed from the console while streaming live
  TShark packet evidence to <WFSAT_LOG_DIR>/scenarios/beacon-flood/beacon_live.json for WFSAT.

Usage (Linux, root):
  Terminal 1 (isolated lab + normal AP + victim + dashboard sync):
    sudo python3 -m practice.beacon_lab
    sudo python3 -m practice.beacon_lab --defend-allowlist --defend-ratelimit
  Terminal 2 (run Beacon Flood attack; Ctrl+C stops attack only):
    sudo python3 -m practice.beacon_lab --attack
  Toggle live RRM channel switch or inspect / cleanup:
    sudo python3 -m practice.beacon_lab --status
    sudo python3 -m practice.beacon_lab --cleanup
"""
import argparse
import json
import os
from pathlib import Path
import queue
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time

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
    BEACON_DEFAULT_RATELIMIT_PPS,
    BeaconEvidence,
    FIELDS,
    REQUIRED,
    decode,
)

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_VICTIM_NS = "wfsat-bf-victim"
DEFAULT_CHANNEL = 6
DEFAULT_CLEAN_CHANNEL = 11
DEFAULT_ESSID = "Beacon_Lab_AP"
DEFAULT_PASSPHRASE = "beaconlab123"
DEFAULT_AP_IP = "192.168.70.1"
DEFAULT_VICTIM_IP = "192.168.70.50"
FREQ_TO_CHANNEL = {freq: ch for ch, freq in CHANNEL_FREQS.items()}


def now_ms():
    return int(time.time() * 1000)


def _log_root():
    return Path(os.environ.get("WFSAT_LOG_DIR", "/tmp/et_logs"))


def _live_json_path():
    return _log_root() / "scenarios" / "beacon-flood" / "beacon_live.json"


def _lab_state_path():
    return _log_root() / "scenarios" / "beacon-flood" / "lab_state.json"


class BeaconVirtualLab:
    """Manages 4 mac80211_hwsim radios + legitimate AP + isolated victim client for Beacon Flood."""

    def __init__(self, *, victim_ns=DEFAULT_VICTIM_NS, channel=DEFAULT_CHANNEL,
                 clean_channel=DEFAULT_CLEAN_CHANNEL, essid=DEFAULT_ESSID,
                 passphrase=DEFAULT_PASSPHRASE):
        self.victim_ns = victim_ns
        self.channel = int(channel)
        self.clean_channel = int(clean_channel) if int(clean_channel) != int(channel) else (1 if int(channel) == 11 else 11)
        self.current_channel = self.channel
        self.essid = essid or DEFAULT_ESSID
        self.passphrase = passphrase or DEFAULT_PASSPHRASE
        self.loaded_hwsim = False
        self.created_ns = False
        self.roles = {}  # transmitter, radio, normal_ap, victim
        self.victim_iface = ""
        self.victim_mac = ""
        self.victim_phy = ""
        self.client_bssid_pinned = False
        self._ap_workdir = None
        self._victim_workdir = None
        self._ap_ctrl_dir = None
        self._victim_ctrl_dir = None
        self._hostapd_proc = None
        self._wpa_proc = None
        self._nm_detached = []

    @property
    def normal_ap_mac(self):
        ap = self.roles.get("normal_ap")
        return (ap.get("mac") or "").lower() if ap else ""

    def _refresh_role_mac(self, role):
        info = self.roles.get(role)
        if not info or not info.get("name"):
            return
        iface = info["name"]
        if role == "normal_ap" and self._ap_ctrl_dir and shutil.which("hostapd_cli"):
            res = _run(["hostapd_cli", "-p", str(self._ap_ctrl_dir), "status"], check=False)
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    if line.startswith("bssid[0]="):
                        mac = line.split("=", 1)[1].strip().lower()
                        if mac:
                            info["mac"] = mac
                            return
        iw_res = _run(["iw", "dev", iface, "info"], check=False)
        if iw_res.returncode == 0:
            m = re.search(r"^\s*addr\s+([0-9a-fA-F:]{17})\b", iw_res.stdout, re.M)
            if m:
                info["mac"] = m.group(1).lower()
                return
        addr_path = Path("/sys/class/net") / iface / "address"
        try:
            if addr_path.is_file():
                mac = addr_path.read_text(encoding="utf-8").strip().lower()
                if mac:
                    info["mac"] = mac
        except OSError:
            pass

    def create(self):
        if not hasattr(os, "geteuid") or os.geteuid() != 0:
            raise RuntimeError("가상 Beacon Flood 실습은 root 권한이 필요합니다.")
        for binary in ("iw", "ip", "modprobe", "hostapd", "wpa_supplicant"):
            if not shutil.which(binary):
                raise RuntimeError(f"필수 도구 누락: {binary}")

        if self.victim_ns in _existing_namespaces():
            _run(["ip", "netns", "del", self.victim_ns], check=False)
            time.sleep(0.3)

        radios = list_hwsim_radios()
        if len(radios) < 4:
            if not Path("/sys/module/mac80211_hwsim").exists():
                _run(["modprobe", "mac80211_hwsim", "radios=4"])
                self.loaded_hwsim = True
                time.sleep(0.6)
                radios = list_hwsim_radios()
            else:
                rm = _run(["modprobe", "-r", "mac80211_hwsim"], check=False)
                if rm.returncode == 0:
                    _run(["modprobe", "mac80211_hwsim", "radios=4"])
                    self.loaded_hwsim = True
                    time.sleep(0.6)
                    radios = list_hwsim_radios()
        if len(radios) < 4:
            raise RuntimeError(
                f"mac80211_hwsim 가상 무선 라디오 4개가 필요합니다 (현재 사용 가능 {len(radios)}개). "
                "기존 hwsim 사용 프로세스를 종료한 뒤 'sudo modprobe -r mac80211_hwsim && sudo modprobe mac80211_hwsim radios=4'로 초기화하세요."
            )

        transmitter, radio, normal_ap, victim = radios[:4]
        self.roles = {
            "transmitter": transmitter,
            "radio": radio,
            "normal_ap": normal_ap,
            "victim": victim,
        }

        if shutil.which("nmcli"):
            for r in (transmitter, radio, normal_ap, victim):
                res = _run(["nmcli", "dev", "set", r["name"], "managed", "no"], check=False)
                if res.returncode == 0:
                    self._nm_detached.append(r["name"])
            for r in (transmitter, radio, normal_ap, victim):
                for _ in range(30):
                    if not (Path("/run/wpa_supplicant") / r["name"]).exists():
                        break
                    time.sleep(0.1)
        for role_name in ("transmitter", "radio", "normal_ap", "victim"):
            self._refresh_role_mac(role_name)

        _run(["ip", "netns", "add", self.victim_ns])
        self.created_ns = True
        _run(["ip", "netns", "exec", self.victim_ns, "ip", "link", "set", "lo", "up"])
        _move_phy_to_netns(victim["phy"], self.victim_ns)
        time.sleep(0.3)
        self.victim_iface, self.victim_mac = _detect_ns_wifi_iface(self.victim_ns)
        self.victim_phy = victim["phy"]
        return self.roles

    def normal_ap_role_dict(self, slot=3):
        ap = self.roles.get("normal_ap")
        if not ap:
            return None
        return {
            "slot": slot,
            "role": f"normal_ap (가상 정상 AP · CH {self.current_channel})",
            "name": ap["name"],
            "phy": ap["phy"],
            "path": ap["path"],
            "mac": ap["mac"],
        }

    def victim_role_dict(self, slot=4):
        if not self.victim_iface:
            return None
        return {
            "slot": slot,
            "role": "victim (가상 단말 · 영향 측정)",
            "name": f"{self.victim_iface} ({self.victim_ns})",
            "phy": self.victim_phy,
            "path": f"netns:{self.victim_ns}",
            "mac": self.victim_mac,
        }

    def device_info(self):
        out = {}
        for key in ("transmitter", "radio", "normal_ap"):
            r = self.roles.get(key)
            if r:
                out[key] = {
                    "iface": r["name"],
                    "phy": r["phy"],
                    "mac": r["mac"],
                    "ssid": self.essid if key == "normal_ap" else "",
                    "channel": self.current_channel if key == "normal_ap" else self.channel,
                }
        if self.victim_iface:
            out["victim"] = {
                "iface": self.victim_iface,
                "phy": self.victim_phy,
                "mac": self.victim_mac,
                "netns": self.victim_ns,
                "pinned": self.client_bssid_pinned,
            }
        return out

    def build_hostapd_conf(self, ctrl_dir, *, iface=None, channel=None):
        ap_iface = iface or (self.roles.get("normal_ap") or {}).get("name", "wlan2")
        ch = int(channel if channel is not None else self.current_channel)
        lines = [
            f"interface={ap_iface}",
            "driver=nl80211",
            f"ctrl_interface={ctrl_dir}",
            f"ssid={self.essid}",
            "hw_mode=g",
            f"channel={ch}",
            "ieee80211n=1",
            "auth_algs=1",
            "wpa=2",
            f"wpa_passphrase={self.passphrase}",
            "wpa_key_mgmt=WPA-PSK",
            "rsn_pairwise=CCMP",
            "beacon_int=100",
        ]
        return "\n".join(lines) + "\n"

    def build_victim_wpa_conf(self, ctrl_dir, *, pinned_bssid=None, scan_freq=None):
        lines = [
            f"ctrl_interface={ctrl_dir}",
            "update_config=0",
        ]
        net = [
            "network={",
            f'    ssid="{self.essid}"',
            f'    psk="{self.passphrase}"',
            "    key_mgmt=WPA-PSK",
            "    scan_ssid=1",
        ]
        if pinned_bssid:
            net.append(f"    bssid={pinned_bssid.lower()}")
            net.append('    bgscan=""')
        if scan_freq:
            net.append(f"    scan_freq={int(scan_freq)}")
        net.append("}")
        return "\n".join(lines + [""] + net) + "\n"

    def start_normal_ap(self, workdir, *, channel=None):
        if not shutil.which("hostapd"):
            raise RuntimeError("가상 정상 AP 실행에 hostapd가 필요합니다. (sudo apt install -y hostapd)")
        self._ap_workdir = Path(workdir)
        self._ap_workdir.mkdir(parents=True, exist_ok=True)
        self.stop_normal_ap()

        if channel is not None:
            self.current_channel = int(channel)
        ap_iface = self.roles["normal_ap"]["name"]
        _run(["ip", "link", "set", ap_iface, "down"], check=False)
        _run(["iw", "dev", ap_iface, "set", "type", "managed"], check=False)
        _run(["ip", "link", "set", ap_iface, "up"], check=False)

        self._ap_ctrl_dir = self._ap_workdir / "hostapd_ctrl"
        self._ap_ctrl_dir.mkdir(parents=True, exist_ok=True)
        conf_path = self._ap_workdir / "beacon_hostapd.conf"
        conf_path.write_text(
            self.build_hostapd_conf(self._ap_ctrl_dir, iface=ap_iface, channel=self.current_channel),
            encoding="utf-8",
        )
        conf_path.chmod(0o600)

        log_path = self._ap_workdir / "normal-hostapd.log"
        log_fh = log_path.open("ab")
        try:
            self._hostapd_proc = subprocess.Popen(
                ["hostapd", str(conf_path)],
                stdin=subprocess.DEVNULL,
                stdout=log_fh,
                stderr=log_fh,
                start_new_session=True,
            )
        finally:
            log_fh.close()

        time.sleep(0.8)
        if self._hostapd_proc.poll() is not None:
            tail = log_path.read_text(encoding="utf-8", errors="replace")[-600:]
            raise RuntimeError(f"가상 정상 AP(hostapd) 실행 실패: {tail}")

        _run(["ip", "addr", "flush", "dev", ap_iface], check=False)
        _run(["ip", "addr", "add", f"{DEFAULT_AP_IP}/24", "dev", ap_iface], check=False)
        _run(["ip", "link", "set", ap_iface, "up"], check=False)
        self._refresh_role_mac("normal_ap")

    def start_victim(self, workdir):
        if not self.victim_iface:
            return
        self._victim_workdir = Path(workdir)
        self._victim_workdir.mkdir(parents=True, exist_ok=True)
        self.stop_victim()

        self._victim_ctrl_dir = self._victim_workdir / "wpa_ctrl"
        self._victim_ctrl_dir.mkdir(parents=True, exist_ok=True)
        pinned = self.normal_ap_mac if self.client_bssid_pinned else None
        freq = CHANNEL_FREQS.get(self.current_channel) if (self.client_bssid_pinned or self.current_channel != self.channel) else None
        conf_path = self._victim_workdir / "victim_wpa.conf"
        conf_path.write_text(
            self.build_victim_wpa_conf(self._victim_ctrl_dir, pinned_bssid=pinned, scan_freq=freq),
            encoding="utf-8",
        )
        conf_path.chmod(0o600)

        _run(["ip", "netns", "exec", self.victim_ns, "ip", "link", "set", self.victim_iface, "up"], check=False)
        _run(["ip", "netns", "exec", self.victim_ns, "ip", "addr", "flush", "dev", self.victim_iface], check=False)
        _run(["ip", "netns", "exec", self.victim_ns, "ip", "addr", "add", f"{DEFAULT_VICTIM_IP}/24", "dev", self.victim_iface], check=False)

        log_fh = (self._victim_workdir / "victim-wpa.log").open("ab")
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

    def set_client_bssid_pin(self, pinned=True):
        """Pin or unpin the virtual victim client to the authorized AP BSSID and channel."""
        self.client_bssid_pinned = bool(pinned)
        if not self._victim_workdir or not self.victim_iface:
            return False, "가상 단말이 활성화되어 있지 않습니다."
        self.start_victim(self._victim_workdir)
        if self.client_bssid_pinned:
            return True, f"가상 단말 BSSID 고정 적용 ({self.normal_ap_mac} · CH {self.current_channel})"
        return True, "가상 단말 BSSID 고정 해제 (일반 스캔 모드)"

    def switch_clean_channel(self, target_channel):
        """Move normal AP and virtual victim to a clean channel (802.11 CSA or clean restart)."""
        if not self._ap_workdir or "normal_ap" not in self.roles:
            return False, "가상 정상 AP가 활성화되어 있지 않습니다."
        target_ch = int(target_channel)
        target_freq = CHANNEL_FREQS.get(target_ch)
        if not target_freq:
            return False, f"지원하지 않는 2.4GHz 채널입니다: {target_ch}"

        switched_via_csa = False
        if shutil.which("hostapd_cli") and self._ap_ctrl_dir and self._ap_ctrl_dir.exists():
            res = _run(
                ["hostapd_cli", "-p", str(self._ap_ctrl_dir), "chan_switch", "5", str(target_freq)],
                check=False,
            )
            if res.returncode == 0 and "OK" in (res.stdout or ""):
                time.sleep(0.8)
                ap_info = _run(["iw", "dev", self.roles["normal_ap"]["name"], "info"], check=False).stdout
                if f"channel {target_ch} " in ap_info:
                    self.current_channel = target_ch
                    switched_via_csa = True

        if not switched_via_csa:
            self.start_normal_ap(self._ap_workdir, channel=target_ch)

        if self._victim_workdir and self.victim_iface:
            self.start_victim(self._victim_workdir)

        method = "802.11 CSA" if switched_via_csa else "hostapd 채널 재구성"
        return True, f"정상 AP·단말 채널 전환 완료 → CH {target_ch} ({target_freq} MHz · {method})"

    def measure_impact(self):
        """Sample live victim association, scan clutter, and ping RTT/loss to normal AP."""
        if not self.victim_iface or not self._victim_ctrl_dir:
            return None
        out = {
            "client_connected": False,
            "client_bssid": "",
            "client_channel": None,
            "ping_rtt_ms": None,
            "ping_loss_pct": None,
            "scan_total_bss": 0,
            "scan_authorized_bss": 0,
            "scan_fake_bss": 0,
        }
        if shutil.which("wpa_cli"):
            st = _run(
                ["ip", "netns", "exec", self.victim_ns, "wpa_cli", "-p", str(self._victim_ctrl_dir),
                 "-i", self.victim_iface, "status"],
                check=False,
            )
            if st.returncode == 0:
                kv = {}
                for line in st.stdout.splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        kv[k.strip()] = v.strip()
                out["client_connected"] = kv.get("wpa_state") == "COMPLETED"
                out["client_bssid"] = kv.get("bssid", "").lower()
                try:
                    freq = int(kv.get("freq", "0"))
                    out["client_channel"] = FREQ_TO_CHANNEL.get(freq)
                except ValueError:
                    pass

            sr = _run(
                ["ip", "netns", "exec", self.victim_ns, "wpa_cli", "-p", str(self._victim_ctrl_dir),
                 "-i", self.victim_iface, "scan_results"],
                check=False,
            )
            if sr.returncode == 0:
                bssids = set()
                for line in sr.stdout.splitlines()[1:]:
                    cols = line.split("\t")
                    if cols and ":" in cols[0]:
                        bssids.add(cols[0].strip().lower())
                out["scan_total_bss"] = len(bssids)
                auth = sum(1 for b in bssids if b == self.normal_ap_mac)
                out["scan_authorized_bss"] = auth
                out["scan_fake_bss"] = max(0, len(bssids) - auth)

        if out["client_connected"] and shutil.which("ping"):
            pg = _run(
                ["ip", "netns", "exec", self.victim_ns, "ping", "-c", "2", "-W", "1", "-i", "0.2", DEFAULT_AP_IP],
                check=False,
            )
            loss_m = re.search(r"(\d+(?:\.\d+)?)%\s+packet loss", pg.stdout)
            if loss_m:
                out["ping_loss_pct"] = round(float(loss_m.group(1)), 1)
            rtt_m = re.search(r"=\s*[\d.]+/([\d.]+)/", pg.stdout)
            if rtt_m:
                out["ping_rtt_ms"] = round(float(rtt_m.group(1)), 2)

        return out

    def stop_victim(self):
        _stop_proc(self._wpa_proc, timeout=4)
        self._wpa_proc = None

    def stop_normal_ap(self):
        _stop_proc(self._hostapd_proc, timeout=5)
        self._hostapd_proc = None

    def close(self):
        errors = []
        self.stop_victim()
        self.stop_normal_ap()
        if self.created_ns and self.victim_ns in _existing_namespaces():
            res = _run(["ip", "netns", "del", self.victim_ns], check=False)
            if res.returncode != 0:
                errors.append(f"네임스페이스 {self.victim_ns} 삭제 실패: {res.stderr.strip()}")
        self.created_ns = False
        if self.loaded_hwsim and Path("/sys/module/mac80211_hwsim").exists():
            res = _run(["modprobe", "-r", "mac80211_hwsim"], check=False)
            if res.returncode != 0:
                errors.append(f"mac80211_hwsim 언로드 실패: {res.stderr.strip()}")
        self.loaded_hwsim = False
        return errors


class BeaconCliMonitor:
    """Console Beacon Flood virtual testbed runner with live Dashboard JSON sync."""

    def __init__(self, *, channel=DEFAULT_CHANNEL, clean_channel=DEFAULT_CLEAN_CHANNEL,
                 essid=DEFAULT_ESSID, allowlist=False, ratelimit=False, channel_hop=False):
        self.channel = int(channel)
        self.clean_channel = int(clean_channel)
        self.essid = essid
        self.session_id = f"cli_beacon_{int(time.time())}"
        self.output = _log_root() / "practice" / self.session_id
        self.live_path = _live_json_path()
        self.state_path = _lab_state_path()
        self.lab = BeaconVirtualLab(channel=self.channel, clean_channel=self.clean_channel, essid=self.essid)
        self.evidence = BeaconEvidence(
            started=now_ms(),
            attack_channel=self.channel,
            clean_channel=self.clean_channel,
            require_normal_ap=True,
        )
        self.init_allowlist = bool(allowlist)
        self.init_ratelimit = bool(ratelimit)
        self.init_channel_hop = bool(channel_hop)
        self.fields = list(FIELDS)
        self.packet_queue = queue.Queue(maxsize=12000)
        self.processes = {}
        self.readers = []
        self.commands = []
        self.capture_started = {}
        self.files = []
        self.warnings = []
        self.errors = []
        self.stopping = False

    def _prepare_radio_monitor(self, iface):
        _run(["ip", "link", "set", iface, "down"])
        _run(["iw", "dev", iface, "set", "type", "monitor"])
        _run(["ip", "link", "set", iface, "up"])
        _run(["iw", "dev", iface, "set", "channel", str(self.channel)])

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
        filename = f"{source}.pcapng"
        pcap_path = self.output / "private" / filename
        argv = [
            "tshark", "-n", "-l", "-i", iface,
            "-w", str(pcap_path),
            "-P", "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f",
        ]
        for field in self.fields:
            argv.extend(["-e", field])
        log_path = self.output / "private" / f"capture-{source}.log"
        log_fh = log_path.open("ab")
        try:
            proc = subprocess.Popen(
                argv, cwd=ROOT, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=log_fh, start_new_session=True,
            )
        finally:
            log_fh.close()
        self.processes[f"capture-{source}"] = proc
        self.capture_started[source] = now_ms()
        self.files.append(filename)
        self.commands.append({"name": f"capture-{source}", "time": now_ms(), "command": shlex.join(argv)})
        t = threading.Thread(target=self._read_capture, args=(proc, source, filename), daemon=True)
        self.readers.append(t)
        t.start()

    def publish(self, *, status="running", active=True, cleanup_complete=False):
        roles = [
            {"slot": 1, "role": "transmitter", "name": self.lab.roles["transmitter"]["name"],
             "phy": self.lab.roles["transmitter"]["phy"], "path": self.lab.roles["transmitter"]["path"]},
            {"slot": 2, "role": "radio", "name": self.lab.roles["radio"]["name"],
             "phy": self.lab.roles["radio"]["phy"], "path": self.lab.roles["radio"]["path"]},
        ]
        ap_role = self.lab.normal_ap_role_dict(slot=3)
        if ap_role:
            roles.append(ap_role)
        vic_role = self.lab.victim_role_dict(slot=4)
        if vic_role:
            roles.append(vic_role)
        snap = self.evidence.snapshot()
        active_flood = bool(snap["metrics"]["current_pps"] >= BEACON_DEFAULT_RATELIMIT_PPS and snap["findings"])
        payload = {
            "id": self.session_id,
            "scenario": "beacon-flood",
            "source": "cli",
            "virtual": True,
            "active": active,
            "status": status,
            "cleanup_complete": cleanup_complete,
            "updated": now_ms(),
            "started": self.evidence.started,
            "pid": os.getpid(),
            "roles": roles,
            "commands": self.commands[-30:],
            "attack_status": "running" if (active and active_flood) else ("stopped" if not active else "idle"),
            "errors": self.errors[-20:],
            "warnings": self.warnings[-20:],
            "evidence": snap,
            "files": list(self.files),
            "capture": {
                src: {
                    "started": started,
                    "status": "stopped" if not active else (
                        "receiving" if now_ms() - self.evidence.sources.get(src, {}).get("last", 0) < 10000 else "no-recent-packets"
                    ),
                    "count": self.evidence.sources.get(src, {}).get("count", 0),
                }
                for src, started in self.capture_started.items()
            },
        }
        self.live_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.live_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        tmp.chmod(0o644)
        tmp.replace(self.live_path)

    def run(self):
        self.output.mkdir(parents=True, exist_ok=True)
        (self.output / "private").mkdir(mode=0o700, exist_ok=True)
        raw_fields = _run(["tshark", "-G", "fields"]).stdout
        available = {line.split("\t")[2] for line in raw_fields.splitlines() if line.startswith("F\t") and len(line.split("\t")) > 2}
        if not REQUIRED <= available:
            raise RuntimeError(f"TShark 필수 필드 미지원: {sorted(REQUIRED - available)}")
        self.fields = [f for f in FIELDS if f in available]

        self.lab.create()
        self.evidence.normal_bssid = self.lab.normal_ap_mac
        self.evidence.authorized_bssids.add(self.lab.normal_ap_mac)
        self.evidence.devices = self.lab.device_info()

        self._prepare_radio_monitor(self.lab.roles["radio"]["name"])
        self.start_capture("radio", self.lab.roles["radio"]["name"])
        self.lab.start_normal_ap(self.output / "private" / "normal_ap", channel=self.channel)
        self.evidence.normal_bssid = self.lab.normal_ap_mac
        self.evidence.authorized_bssids.add(self.lab.normal_ap_mac)
        self.evidence.devices = self.lab.device_info()
        self.start_capture("normal", self.lab.roles["normal_ap"]["name"])
        self.lab.start_victim(self.output / "private" / "victim")

        if self.init_allowlist:
            self.lab.set_client_bssid_pin(True)
            self.evidence.set_defense(allowlist_enabled=True, client_bssid_pinned=True)
        if self.init_ratelimit:
            self.evidence.set_defense(ratelimit_enabled=True)
        if self.init_channel_hop:
            self.lab.switch_clean_channel(self.clean_channel)
            self.evidence.set_defense(channel_hop_enabled=True, normal_channel=self.clean_channel)

        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.state_path.write_text(json.dumps({
            "pid": os.getpid(),
            "session_id": self.session_id,
            "transmitter": self.lab.roles["transmitter"]["name"],
            "radio": self.lab.roles["radio"]["name"],
            "normal_ap": self.lab.roles["normal_ap"]["name"],
            "normal_bssid": self.lab.normal_ap_mac,
            "channel": self.channel,
            "clean_channel": self.clean_channel,
        }, ensure_ascii=False, indent=2), encoding="utf-8")

        self.publish(status="running", active=True)
        print(f"[+] Beacon Flood 가상 랩 시작됨 (정상 AP={self.essid} {self.lab.normal_ap_mac}, CH {self.channel})")
        print(f"    송출기={self.lab.roles['transmitter']['name']} · 센서={self.lab.roles['radio']['name']} · 피해자={self.lab.victim_iface} ({self.lab.victim_ns})")
        print("    다른 터미널에서 공격 실행: sudo python3 -m practice.beacon_lab --attack")

        last_pub = 0.0
        last_impact = 0.0
        try:
            while not self.stopping:
                try:
                    pkt = self.packet_queue.get(timeout=0.2)
                    self.evidence.ingest(pkt)
                except queue.Empty:
                    pass
                now_m = time.monotonic()
                if now_m - last_impact >= 3.0:
                    last_impact = now_m
                    impact = self.lab.measure_impact()
                    if impact:
                        self.evidence.update_impact(impact)
                if now_m - last_pub >= 1.0:
                    last_pub = now_m
                    self.publish(status="running", active=True)
        finally:
            for name, proc in list(self.processes.items()):
                _stop_proc(proc, timeout=5)
            for r in self.readers:
                r.join(timeout=2)
            self.errors.extend(self.lab.close())
            try:
                self.state_path.unlink(missing_ok=True)
            except OSError:
                pass
            self.publish(status="failed" if self.errors else "finished", active=False, cleanup_complete=not self.errors)
        return 1 if self.errors else 0


def _run_cli_attack():
    state_path = _lab_state_path()
    if not state_path.is_file():
        print("[!] 실행 중인 가상 Beacon Flood 랩이 없습니다. 먼저 'sudo python3 -m practice.beacon_lab'을 실행하세요.", file=sys.stderr)
        return 1
    state = json.loads(state_path.read_text(encoding="utf-8"))
    env = dict(
        os.environ,
        interface=state["transmitter"],
        BF_CHANNEL=str(state.get("channel", DEFAULT_CHANNEL)),
        WFSAT_SESSION_ID=state.get("session_id", "cli_beacon"),
    )
    proc = subprocess.Popen(["bash", "beacon_flood/et_beacon_flood.sh"], cwd=ROOT, env=env, start_new_session=True)
    try:
        return proc.wait()
    except KeyboardInterrupt:
        _stop_proc(proc, timeout=5)
        return 0


def _cli_cleanup():
    if DEFAULT_VICTIM_NS in _existing_namespaces():
        _run(["ip", "netns", "del", DEFAULT_VICTIM_NS], check=False)
    if Path("/sys/module/mac80211_hwsim").exists():
        _run(["modprobe", "-r", "mac80211_hwsim"], check=False)
    _lab_state_path().unlink(missing_ok=True)
    print("[+] Beacon Flood 가상 랩 잔여 상태 정리 완료.")
    return 0


def main():
    parser = argparse.ArgumentParser(description="WFSAT Beacon Flood 가상 실습 및 방어 CLI")
    parser.add_argument("--channel", type=int, default=DEFAULT_CHANNEL)
    parser.add_argument("--clean-channel", type=int, default=DEFAULT_CLEAN_CHANNEL)
    parser.add_argument("--essid", default=DEFAULT_ESSID)
    parser.add_argument("--defend-allowlist", action="store_true", help="인가 BSSID/OUI 허용 목록 및 단말 고정 적용")
    parser.add_argument("--defend-ratelimit", action="store_true", help="WIDS/WIPS Beacon Rate-Limit 방어 적용")
    parser.add_argument("--defend-channel", action="store_true", help="RRM 회피 채널 전환(CH 11) 적용")
    parser.add_argument("--attack", action="store_true", help="실행 중인 가상 랩에 Beacon Flood 공격 시작")
    parser.add_argument("--status", action="store_true", help="현재 가상 랩 상태 출력")
    parser.add_argument("--cleanup", action="store_true", help="잔여 네임스페이스/hwsim 정리")
    args = parser.parse_args()

    if args.cleanup:
        return _cli_cleanup()
    if args.status:
        p = _live_json_path()
        print(p.read_text(encoding="utf-8") if p.is_file() else "{}")
        return 0
    if args.attack:
        return _run_cli_attack()

    mon = BeaconCliMonitor(
        channel=args.channel,
        clean_channel=args.clean_channel,
        essid=args.essid,
        allowlist=args.defend_allowlist,
        ratelimit=args.defend_ratelimit,
        channel_hop=args.defend_channel,
    )
    def _stop(*_):
        mon.stopping = True
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    return mon.run()


if __name__ == "__main__":
    sys.exit(main())
