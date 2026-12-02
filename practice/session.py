"""Root session worker. Fixed actions arrive on stdin; evidence survives cleanup.

Run via bridge.py. No shell evaluation, driver reload, unbind, or global kills.
"""
import argparse
try:
    import fcntl
except ImportError:  # importable by hardware-free tests on Windows
    fcntl = None
import json
import os
from pathlib import Path
import queue
import shutil
import shlex
import signal
import subprocess
import sys
import threading
import time

from practice.arp_network import ARP_BPF_FILTER, ArpNetwork, CLIENT_GATEWAY, CLIENT_IP, SERVER_IP
from practice.beacon_lab import (
    BeaconVirtualLab,
    DEFAULT_CLEAN_CHANNEL as DEFAULT_BEACON_CLEAN_CHANNEL,
    DEFAULT_ESSID as DEFAULT_BEACON_ESSID,
)
from practice.devices import DevicePool
from practice.evil_lab import EvilVirtualLab, hwsim_available
from practice.karma_lab import DEFAULT_PNL_SSIDS, KarmaVirtualLab, make_probe_test_ssids, send_scapy_probe_requests
from practice.wps_lab import DEFAULT_ESSID as DEFAULT_WPS_ESSID, DEFAULT_LAB_PIN as DEFAULT_WPS_PIN, WpsVirtualLab
from practice.packets import ARP_FIELDS, ARP_REQUIRED, ArpEvidence, BeaconEvidence, Evidence, FIELDS, KarmaEvidence, REQUIRED, WpsEvidence, decode

ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = {
    "evil-twin": ("normal_ap", "fake_ap", "radio"),
    "beacon-flood": ("transmitter", "radio"),
    "karma": ("transmitter", "radio"),
    "wps": ("transmitter", "radio"),
}
SCRIPTS = {"beacon-flood": "beacon_flood/et_beacon_flood.sh",
           "karma": "karma/et_karma_attack.sh", "wps": "wps/et_wps_attack.sh",
           "arp-spoofing": "arp_spoofing/et_arp_spoof.sh"}


def now():
    return int(time.time() * 1000)


class Session:
    def __init__(self, scenario, output, pool=None):
        self.scenario, self.output = scenario, Path(output)
        self.pool = pool or DevicePool()
        self.queue = queue.Queue(maxsize=20000)
        if scenario == "arp-spoofing":
            self.evidence = ArpEvidence(started=now())
        elif scenario == "beacon-flood":
            self.evidence = BeaconEvidence(started=now())
        elif scenario == "karma":
            self.evidence = KarmaEvidence(started=now())
        elif scenario == "wps":
            self.evidence = WpsEvidence(started=now())
        else:
            self.evidence = Evidence(started=now())
        self.arp_net = None
        self.beacon_lab = None
        self.evil_lab = None
        self.karma_lab = None
        self.wps_lab = None
        self._last_beacon_impact = 0.0
        self.beacon_clean_channel = int(os.environ.get("BF_CLEAN_CHANNEL", str(DEFAULT_BEACON_CLEAN_CHANNEL)))
        self.virtual = False
        self.nat_enabled = True
        self.processes, self.logs, self.ready = {}, {}, {}
        self.commands = []
        self.readers = []
        self.capture_started = {}
        self.stopping = False
        self.errors, self.warnings = [], []
        self.status, self.attack_status = "preparing", "idle"
        self.attack_deadline = None
        self.roles = {}
        self.fields = []
        self.available_fields = set()
        self.saved_forward = None
        self.cleanup_complete = False
        self._capture_seq = {}
        self._pending_wpa3_fallback = False
        self._logged_events = set()
        self._logged_warnings = 0
        self._logged_errors = 0
        self._logged_baseline = False
        raw_pmf = os.environ.get("LAB_PMF", "0").strip()
        raw_wpa3 = os.environ.get("LAB_WPA3", "0").strip().lower()
        self.evil_wpa3_mode = raw_wpa3 if raw_wpa3 in ("0", "1", "transition") else "0"
        self.evil_pmf_mode = 2 if self.evil_wpa3_mode == "1" else (int(raw_pmf) if raw_pmf in ("0", "1", "2") else 0)
        self.evil_allow_open_roam = os.environ.get("LAB_ALLOW_OPEN_ROAM", "1").strip().lower() not in ("0", "false", "no", "off")
        if scenario == "evil-twin":
            self._sync_evil_defense_state()

    def log(self, message, level="INFO"):
        ts = time.strftime("%H:%M:%S")
        try:
            print(f"[{ts}] [{level}] {message}", flush=True)
        except OSError:
            pass

    def _flush_console_logs(self):
        while self._logged_warnings < len(self.warnings):
            self.log(self.warnings[self._logged_warnings], "WARN")
            self._logged_warnings += 1
        while self._logged_errors < len(self.errors):
            self.log(self.errors[self._logged_errors], "ERROR")
            self._logged_errors += 1
        if not self._logged_baseline and getattr(self.evidence, "baseline", None):
            self._logged_baseline = True
            self.log("정상 패킷 기준 자동 확보 완료 (이제 공격/방어 단계를 진행할 수 있습니다)", "OK")
        for ev in list(getattr(self.evidence, "events", ())):
            key = (ev.get("time"), ev.get("ref"), ev.get("text"))
            if key in self._logged_events:
                continue
            self._logged_events.add(key)
            if len(self._logged_events) > 600:
                self._logged_events = set(list(self._logged_events)[-300:])
            text = ev.get("text") or ""
            if text:
                ref = f" ({ev['ref']})" if ev.get("ref") else ""
                lvl = "DEFENSE" if any(k in text for k in ("방어", "PMF", "WPA3", "로밍 차단")) else "EVENT"
                self.log(f"{text}{ref}", lvl)

    def _sync_evil_defense_state(self):
        if self.scenario != "evil-twin":
            return
        eff_pmf = 2 if self.evil_wpa3_mode == "1" else self.evil_pmf_mode
        self.evidence.set_defense(
            timestamp=now(),
            pmf_mode=eff_pmf,
            pmf_required=eff_pmf == 2,
            wpa3_enabled=self.evil_wpa3_mode == "1",
            wpa3_mode=self.evil_wpa3_mode,
            allow_open_roam=self.evil_allow_open_roam,
            open_roam_blocked=not self.evil_allow_open_roam,
        )

    def put(self, item):
        try:
            self.queue.put(item, timeout=2)
        except queue.Full:
            self.errors.append("분석 큐 포화: 관측 누락 가능. 세션을 중단합니다.")
            self.stopping = True

    def launch(self, name, argv, env=None, stream=False):
        self.logs[name] = self.output / "private" / f"{name}.log"
        log = self.logs[name].open("ab")
        try:
            proc = subprocess.Popen(argv, cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE if stream else log, stderr=log,
                                    start_new_session=True)
        finally:
            log.close()
        self.processes[name] = proc
        self.commands.append({"name": name, "time": now(), "command": shlex.join([str(arg) for arg in argv])})
        self.log(f"프로세스 시작: {name} (PID {proc.pid})")
        return proc

    def _read_capture(self, proc, name, filename):
        try:
            for line in iter(proc.stdout.readline, b""):
                packet = decode(self.fields, line.decode("utf-8", "replace"), name, filename)
                if packet:
                    self.put(("packet", packet))
        finally:
            proc.stdout.close()

    def capture(self, source, interface, *, netns=None, bpf_filter=None, allow_rotate=False):
        filename = f"{source}.pcapng"
        if (self.output / "private" / filename).exists():
            if not allow_rotate:
                raise RuntimeError(f"기존 증거 파일을 덮어쓰지 않습니다: {filename}")
            seq = self._capture_seq.get(source, 1) + 1
            while (self.output / "private" / f"{source}-{seq}.pcapng").exists():
                seq += 1
            self._capture_seq[source] = seq
            filename = f"{source}-{seq}.pcapng"
        argv = ["ip", "netns", "exec", netns] if netns else []
        argv.extend(["tshark", "-n", "-l", "-i", interface])
        if bpf_filter:
            argv.extend(["-f", bpf_filter])
        argv.extend(["-w", str(self.output / "private" / filename),
                     "-P", "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f"])
        for field in self.fields:
            argv.extend(["-e", field])
        proc = self.launch(f"capture-{source}", argv, stream=True)
        self.capture_started[source] = now()
        reader = threading.Thread(target=self._read_capture, args=(proc, source, filename), daemon=True)
        self.readers.append(reader)
        reader.start()

    def _read_ap(self, proc, role):
        with self.logs[role].open("ab") as logfile:
            for line in iter(proc.stdout.readline, b""):
                logfile.write(line)
                logfile.flush()
                values = line.decode("utf-8", "replace").rstrip().split("\t")
                if len(values) >= 6 and values[:2] == ["WFSAT-AP", "ready"]:
                    self.put(("ap-ready", (role, values[3])))
        proc.stdout.close()

    def ap(self, role, fake=False):
        device = self.roles[role]
        prefix = "192.168.60" if fake else "192.168.50"
        eff_pmf = 2 if self.evil_wpa3_mode == "1" else self.evil_pmf_mode
        env = dict(os.environ, LAB_IFACE=device.name, LAB_CHANNEL=str(self.channel), LAB_UPLINK=self.uplink,
                   LAB_NAT="1" if self.nat_enabled else "0",
                   LAB_WORKDIR=str(self.output / "private" / role),
                   LAB_LOCK_FILE=f"/run/lock/wfsat-ap-{device.name}.lock",
                   LAB_ESSID=os.environ.get("LAB_ESSID", "test_lab"), LAB_OPEN="1" if fake else "0",
                   LAB_PMF="0" if fake else str(eff_pmf),
                   LAB_WPA3="0" if fake else str(self.evil_wpa3_mode),
                   LAB_AP_IP=f"{prefix}.1", LAB_NET=f"{prefix}.0", LAB_DHCP_START=f"{prefix}.50",
                   LAB_DHCP_END=f"{prefix}.150", LAB_WRITE_CONFIG="0")
        proc = self.launch(role, ["bash", "evil_twin/lab_victim_ap.sh", "--session", device.name], env, stream=True)
        reader = threading.Thread(target=self._read_ap, args=(proc, role), daemon=True)
        self.readers.append(reader)
        reader.start()

    def _setup_arp_lab(self):
        for binary in ("ip", "sysctl", "tshark", "ping"):
            if not shutil.which(binary):
                raise RuntimeError(f"필수 도구 누락: {binary}")
        raw_fields = self.pool.hw.run("tshark", "-G", "fields")
        self.available_fields = {line.split("\t")[2] for line in raw_fields.splitlines() if line.startswith("F\t") and len(line.split("\t")) > 2}
        if not ARP_REQUIRED <= self.available_fields:
            raise RuntimeError(f"TShark 필수 필드 미지원: {sorted(ARP_REQUIRED - self.available_fields)}")
        self.fields = [field for field in ARP_FIELDS if field in self.available_fields]
        self.roles = {}
        self.arp_net = ArpNetwork()
        self.arp_net.create()
        self.evidence.devices = self.arp_net.device_info()
        for source, ns, iface in self.arp_net.capture_targets():
            self.capture(source, iface, netns=ns, bpf_filter=ARP_BPF_FILTER)
        self.launch("arp-ping", ["ip", "netns", "exec", self.arp_net.client, "ping", "-i", "2", "-W", "1", SERVER_IP])
        self.evidence.update_neighbors(self.arp_net.neighbor_snapshot(), timestamp=now())
        self.status = "running"
        self.log("ARP 격리 가상망(netns 4개) 및 tshark 캡처 준비 완료", "OK")

    def setup(self):
        self.log(f"세션 초기화 시작 · 시나리오={self.scenario} · 경로={self.output}")
        if not hasattr(os, "geteuid") or os.geteuid() != 0:
            raise RuntimeError("실습 세션은 root 권한이 필요합니다.")
        self.output.mkdir(parents=True, exist_ok=True)
        (self.output / "private").mkdir(mode=0o700, exist_ok=True)
        if self.scenario == "arp-spoofing":
            self._setup_arp_lab()
            return
        for binary in ("iw", "ip", "tshark"):
            if not shutil.which(binary):
                raise RuntimeError(f"필수 도구 누락: {binary}")
        raw_fields = self.pool.hw.run("tshark", "-G", "fields")
        self.available_fields = {line.split("\t")[2] for line in raw_fields.splitlines() if line.startswith("F\t") and len(line.split("\t")) > 2}
        if not REQUIRED <= self.available_fields:
            raise RuntimeError(f"TShark 필수 필드 미지원: {sorted(REQUIRED - self.available_fields)}")
        self.fields = [field for field in FIELDS if field in self.available_fields]
        self.warnings.extend(f"TShark 필드 미지원: {field}" for field in FIELDS if field not in self.available_fields)
        self.channel = int(os.environ.get("LAB_CHANNEL", "6"))
        if self.channel not in range(1, 12):
            raise RuntimeError("현재 실습은 2.4GHz 채널 1–11을 사용합니다.")
        uplinks = self.pool.hw.uplinks()
        self.uplink = os.environ.get("LAB_UPLINK") or next(iter(sorted(uplinks)), "")
        use_virtual_evil = False
        use_virtual_beacon = False
        use_virtual_karma = False
        use_virtual_wps = False
        if self.scenario == "evil-twin":
            mode = os.environ.get("WFSAT_EVIL_VIRTUAL", "auto").strip().lower()
            if mode in ("1", "true", "yes", "on"):
                use_virtual_evil = True
            elif mode == "auto":
                try:
                    existing = self.pool.hw.devices()
                    excluded_phy = {d.phy for d in existing if d.name in uplinks}
                    counts = {d.phy: sum(x.phy == d.phy for x in existing) for d in existing}
                    idle_count = sum(
                        1 for d in existing
                        if d.phy not in excluded_phy and d.mode in ("managed", "monitor")
                        and counts[d.phy] == 1 and not any(a.get("scope") == "global" for a in d.addresses or [])
                    )
                    if idle_count < len(SCENARIOS["evil-twin"]) and hwsim_available():
                        use_virtual_evil = True
                except (RuntimeError, OSError, ValueError):
                    pass
        elif self.scenario == "beacon-flood":
            mode = os.environ.get("WFSAT_BEACON_VIRTUAL", "auto").strip().lower()
            if mode in ("1", "true", "yes", "on"):
                use_virtual_beacon = True
            elif mode == "auto":
                try:
                    existing = self.pool.hw.devices()
                    excluded_phy = {d.phy for d in existing if d.name in uplinks}
                    counts = {d.phy: sum(x.phy == d.phy for x in existing) for d in existing}
                    idle_count = sum(
                        1 for d in existing
                        if d.phy not in excluded_phy and d.mode in ("managed", "monitor")
                        and counts[d.phy] == 1 and not any(a.get("scope") == "global" for a in d.addresses or [])
                    )
                    if idle_count < len(SCENARIOS["beacon-flood"]) and hwsim_available():
                        use_virtual_beacon = True
                except (RuntimeError, OSError, ValueError):
                    pass
        elif self.scenario == "karma":
            mode = os.environ.get("WFSAT_KARMA_VIRTUAL", "auto").strip().lower()
            if mode in ("1", "true", "yes", "on"):
                use_virtual_karma = True
            elif mode == "auto":
                try:
                    existing = self.pool.hw.devices()
                    excluded_phy = {d.phy for d in existing if d.name in uplinks}
                    counts = {d.phy: sum(x.phy == d.phy for x in existing) for d in existing}
                    idle_count = sum(
                        1 for d in existing
                        if d.phy not in excluded_phy and d.mode in ("managed", "monitor")
                        and counts[d.phy] == 1 and not any(a.get("scope") == "global" for a in d.addresses or [])
                    )
                    if idle_count < len(SCENARIOS["karma"]) and hwsim_available():
                        use_virtual_karma = True
                except (RuntimeError, OSError, ValueError):
                    pass
        elif self.scenario == "wps":
            mode = os.environ.get("WFSAT_WPS_VIRTUAL", "auto").strip().lower()
            if mode in ("1", "true", "yes", "on"):
                use_virtual_wps = True
            elif mode == "auto":
                try:
                    existing = self.pool.hw.devices()
                    excluded_phy = {d.phy for d in existing if d.name in uplinks}
                    counts = {d.phy: sum(x.phy == d.phy for x in existing) for d in existing}
                    idle_count = sum(
                        1 for d in existing
                        if d.phy not in excluded_phy and d.mode in ("managed", "monitor")
                        and counts[d.phy] == 1 and not any(a.get("scope") == "global" for a in d.addresses or [])
                    )
                    if idle_count < len(SCENARIOS["wps"]) and hwsim_available():
                        use_virtual_wps = True
                except (RuntimeError, OSError, ValueError):
                    pass
        if use_virtual_evil:
            self.virtual = True
            if self.uplink not in uplinks or not shutil.which("iptables"):
                self.uplink = ""
                self.nat_enabled = False
                self.warnings.append("기본 인터넷 업링크 또는 iptables가 없어 NAT 없이(오프라인 가상 랩) 실행합니다.")
            self.evil_lab = EvilVirtualLab(
                channel=self.channel,
                essid=os.environ.get("LAB_ESSID", "test_lab"),
                passphrase=os.environ.get("LAB_PASS", "labpass123"),
                allow_open_roam=self.evil_allow_open_roam,
                pmf_mode=self.evil_pmf_mode,
                wpa3_mode=self.evil_wpa3_mode,
            )
            self.evil_lab.create()
        elif use_virtual_beacon:
            self.virtual = True
            self.nat_enabled = False
            self.beacon_lab = BeaconVirtualLab(
                channel=self.channel,
                clean_channel=self.beacon_clean_channel,
                essid=os.environ.get("BF_NORMAL_ESSID", DEFAULT_BEACON_ESSID),
            )
            self.beacon_lab.create()
        elif use_virtual_karma:
            self.virtual = True
            if self.uplink not in uplinks or not shutil.which("iptables"):
                self.uplink = ""
                self.nat_enabled = False
                self.warnings.append("기본 인터넷 업링크 또는 iptables가 없어 NAT 없이(오프라인 가상 랩) 실행합니다.")
            pnl_raw = os.environ.get("KARMA_PNL_SSIDS", "")
            pnl_ssids = tuple(s.strip() for s in pnl_raw.split(",") if s.strip()) or DEFAULT_PNL_SSIDS
            self.karma_lab = KarmaVirtualLab(channel=self.channel, pnl_ssids=pnl_ssids)
            self.karma_lab.create()
        elif use_virtual_wps:
            self.virtual = True
            self.nat_enabled = False
            self.wps_lab = WpsVirtualLab(
                channel=self.channel,
                essid=os.environ.get("WPS_ESSID", DEFAULT_WPS_ESSID),
                ap_pin=os.environ.get("WPS_LAB_PIN", DEFAULT_WPS_PIN),
            )
            self.wps_lab.create()
        elif self.scenario == "evil-twin" and self.uplink not in uplinks:
            raise RuntimeError("기본 라우트가 있는 별도 인터넷 업링크가 필요합니다.")
        elif self.scenario == "karma" and (self.uplink not in uplinks or not shutil.which("iptables")):
            self.uplink = ""
            self.nat_enabled = False
            self.warnings.append("기본 인터넷 업링크 또는 iptables가 없어 NAT 없이(KARMA_NAT=0) 실행합니다.")
        self.saved_forward = Path("/proc/sys/net/ipv4/ip_forward").read_text().strip()
        only_names = (
            [self.evil_lab.roles[r]["name"] for r in SCENARIOS["evil-twin"]]
            if self.evil_lab is not None else
            [self.beacon_lab.roles[r]["name"] for r in SCENARIOS["beacon-flood"]]
            if self.beacon_lab is not None else
            [self.karma_lab.roles[r]["name"] for r in SCENARIOS["karma"]]
            if self.karma_lab is not None else
            [self.wps_lab.roles[r]["name"] for r in SCENARIOS["wps"]]
            if self.wps_lab is not None else None
        )
        self.roles = self.pool.allocate(SCENARIOS[self.scenario], only_names=only_names)
        role_summary = ", ".join(f"{r}={d.name}({d.mac})" for r, d in self.roles.items())
        mode_txt = "가상 랩(mac80211_hwsim)" if self.virtual else "물리 어댑터"
        self.log(f"장치 배정 완료 [{mode_txt} · CH {self.channel}]: {role_summary}", "OK")
        for role in self.roles:
            self.pool.prepare(role, "monitor" if role == "radio" else "managed", self.channel)
        self.capture("radio", self.roles["radio"].name)
        if self.scenario == "evil-twin":
            req_bins = ("hostapd", "dnsmasq", "aireplay-ng") + (("iptables",) if self.nat_enabled else ())
            for binary in req_bins:
                if not shutil.which(binary):
                    raise RuntimeError(f"필수 도구 누락: {binary}")
            self.evidence.normal = self.roles["normal_ap"].mac.lower()
            self.ap("normal_ap")
            if self.evil_lab is not None:
                self.evil_lab.start_victim(self.output / "private" / "victim")
                self.commands.append({
                    "name": "virtual-victim",
                    "time": now(),
                    "command": f"ip netns exec {self.evil_lab.victim_ns} wpa_supplicant -i {self.evil_lab.victim_iface} (auto DHCP + ping)",
                })
            self.ready_deadline = time.monotonic() + 20
        elif self.scenario == "beacon-flood":
            clean_ch = self.beacon_clean_channel if self.beacon_clean_channel != self.channel else (1 if self.channel == 11 else 11)
            self.evidence.attack_channel = self.channel
            self.evidence.clean_channel = clean_ch
            self.evidence.defense["attack_channel"] = self.channel
            self.evidence.defense["clean_channel"] = clean_ch
            self.evidence.defense["normal_channel"] = self.channel
            if self.beacon_lab is not None:
                self.beacon_lab.start_normal_ap(self.output / "private" / "normal_ap", channel=self.channel)
                self.evidence.normal_bssid = self.beacon_lab.normal_ap_mac
                self.evidence.authorized_bssids.add(self.beacon_lab.normal_ap_mac)
                self.evidence.require_normal_ap = True
                self.evidence.devices = self.beacon_lab.device_info()
                self.capture("normal", self.beacon_lab.roles["normal_ap"]["name"], allow_rotate=True)
                self.beacon_lab.start_victim(self.output / "private" / "victim")
                self.commands.append({
                    "name": "virtual-normal-ap",
                    "time": now(),
                    "command": f"hostapd {self.beacon_lab.roles['normal_ap']['name']} (SSID={self.beacon_lab.essid}, CH={self.channel})",
                })
                self.commands.append({
                    "name": "virtual-victim",
                    "time": now(),
                    "command": f"ip netns exec {self.beacon_lab.victim_ns} wpa_supplicant -i {self.beacon_lab.victim_iface} (RTT + scan clutter monitor)",
                })
            else:
                self.evidence.require_normal_ap = False
                self.evidence.devices = {
                    role: {"iface": dev.name, "phy": dev.phy, "mac": dev.mac.lower()}
                    for role, dev in self.roles.items()
                }
        elif self.scenario == "karma":
            for binary in ("airbase-ng", "dnsmasq"):
                if not shutil.which(binary):
                    raise RuntimeError(f"필수 도구 누락: {binary}")
            if self.karma_lab is not None:
                self.evidence.devices = self.karma_lab.device_info()
                self.evidence.require_directed_probe = True
                self.karma_lab.start_victim(self.output / "private" / "victim")
                self.evidence.set_defense(
                    permanent_victim_mac=self.karma_lab.permanent_victim_mac,
                    current_victim_mac=self.karma_lab.victim_mac,
                    timestamp=now(),
                )
                self.commands.append({
                    "name": "virtual-victim",
                    "time": now(),
                    "command": f"ip netns exec {self.karma_lab.victim_ns} wpa_supplicant -i {self.karma_lab.victim_iface} (PNL: {', '.join(self.karma_lab.pnl_ssids)})",
                })
            else:
                self.evidence.require_directed_probe = False
                self.evidence.devices = {
                    role: {"iface": dev.name, "phy": dev.phy, "mac": dev.mac.lower(), "netns": "root", "pnl": []}
                    for role, dev in self.roles.items()
                }
        elif self.scenario == "wps":
            if self.wps_lab is not None:
                self.evidence.require_wps_ap = True
                self.wps_lab.start_target_ap(self.output / "private" / "target_ap", locked=False)
                self.evidence.target_bssid = self.wps_lab.roles["target_ap"]["mac"].lower()
                self.evidence.devices = self.wps_lab.device_info()
                self.commands.append({
                    "name": "virtual-wps-ap",
                    "time": now(),
                    "command": f"hostapd {self.wps_lab.roles['target_ap']['name']} (SSID={self.wps_lab.essid}, CH={self.channel}, WPS=2.0)",
                })
            else:
                self.evidence.target_bssid = os.environ.get("WPS_BSSID", "").lower()
                self.evidence.require_wps_ap = False
                self.evidence.devices = {
                    role: {"iface": dev.name, "phy": dev.phy, "mac": dev.mac.lower()}
                    for role, dev in self.roles.items()
                }
        else:
            self.start_other()
        self.status = "running"

    def start_other(self):
        if self.scenario == "arp-spoofing":
            env = dict(os.environ, ARP_IFACE=self.lan_interface)
        else:
            env = dict(os.environ, interface=self.roles["transmitter"].name)
        env.update(WFSAT_SESSION_ID=self.output.name, WFSAT_LOG_DIR=str(self.output / "private" / "legacy"),
                   KARMA_CHANNEL=str(self.channel), KARMA_UPLINK=self.uplink, BF_CHANNEL=str(self.channel), WPS_CHANNEL=str(self.channel))
        self.launch("other-attack", ["bash", SCRIPTS[self.scenario]], env)
        self.attack_status = "running"

    def stop_process(self, name):
        proc = self.processes.pop(name, None)
        if proc is None:
            return
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=12)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=3)
            self.errors.append(f"{name}: 정상 종료 시간 초과. 강제 종료 후 정리 상태 확인 필요")
        except ProcessLookupError:
            pass
        allowed = (0, 1, -signal.SIGTERM, -signal.SIGINT) if name == "arp-ping" else (0, -signal.SIGTERM, -signal.SIGINT)
        if proc.returncode not in allowed:
            self.errors.append(f"{name}: 종료 코드 {proc.returncode} · {self.logs[name].name}")

    def stop_attack(self):
        self.stop_process("deauth")
        self.stop_process("capture-fake")
        self.stop_process("capture-karma_ap")
        self.stop_process("fake_ap")
        self.stop_process("other-attack")
        self.ready.pop("fake_ap", None)
        self.attack_status = "stopped"
        self.attack_deadline = None

    def start_karma_lab_exercise(self):
        env = dict(
            os.environ,
            interface=self.roles["transmitter"].name,
            WFSAT_SESSION_ID=self.output.name,
            WFSAT_LOG_DIR=str(self.output / "private" / "legacy"),
            KARMA_CHANNEL=str(self.channel),
            KARMA_NAT="1" if self.nat_enabled else "0",
            KARMA_UPLINK=self.uplink,
        )
        self.launch("other-attack", ["bash", SCRIPTS["karma"]], env)
        self.attack_status = "running"

    def start_wps_lab_exercise(self, *, pin_override=None):
        target_bssid = (
            self.evidence.target_bssid
            or (self.evidence.baseline or {}).get("target_bssid")
            or os.environ.get("WPS_BSSID", "")
        )
        env = dict(
            os.environ,
            interface=self.roles["transmitter"].name,
            WFSAT_SESSION_ID=self.output.name,
            WFSAT_LOG_DIR=str(self.output / "private" / "legacy"),
            WPS_CHANNEL=str(self.channel),
            WPS_BSSID=target_bssid,
            WPS_PIXIE="0" if (self.wps_lab is not None or pin_override) else os.environ.get("WPS_PIXIE", "1"),
        )
        if pin_override:
            env["WPS_PIN"] = str(pin_override)
        if self.wps_lab is not None and not pin_override and shutil.which("wpa_supplicant") and shutil.which("wpa_cli"):
            script = (
                "import sys; from pathlib import Path; "
                "from practice.wps_lab import WpsVirtualLab; "
                "lab = WpsVirtualLab({'target_ap': {'name': sys.argv[1], 'mac': sys.argv[2]}}, channel=int(sys.argv[3])); "
                "pins = ['00000000', '11111110', '22222220', '33333330', '44444440']; "
                "[lab.run_pin_enrollment(sys.argv[4], Path(sys.argv[5]) / f'try_{i}', target_bssid=sys.argv[2], pin=p, timeout=8) for i, p in enumerate(pins)]"
            )
            self.launch(
                "other-attack",
                [
                    sys.executable, "-c", script,
                    self.wps_lab.roles["target_ap"]["name"],
                    target_bssid,
                    str(self.channel),
                    self.roles["transmitter"].name,
                    str(self.output / "private" / "wps_attack"),
                ],
                env,
            )
            self.attack_status = "running"
            return
        self.launch("other-attack", ["bash", SCRIPTS["wps"]], env)
        self.attack_status = "running"

    def _sync_wps_legacy_events(self):
        """Sync session-scoped JSONL event logs from private/legacy into WpsEvidence."""
        legacy_dir = self.output / "private" / "legacy" / "scenarios" / "wps"
        if not legacy_dir.is_dir():
            return
        for path in sorted(legacy_dir.glob("*.jsonl")):
            try:
                for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                    if not line.strip():
                        continue
                    ev = json.loads(line)
                    if isinstance(ev, dict) and ev.get("type") == "credential_captured":
                        data = ev.get("data") or {}
                        ctype = data.get("credential_type")
                        val = data.get("value")
                        if ctype and val:
                            self.evidence.record_credential(
                                ctype, val, bssid=data.get("username_context", ""), timestamp=now(),
                            )
            except (OSError, ValueError):
                continue

    def _run_wps_pin_test(self):
        if self.attack_status in ("starting", "running"):
            self.stop_attack()
        target_bssid = self.evidence.target_bssid or (self.evidence.baseline or {}).get("target_bssid") or ""
        pin = (self.wps_lab.ap_pin if self.wps_lab is not None else "") or os.environ.get("WPS_TEST_PIN", "")
        self.commands.append({
            "name": "pin-test",
            "time": now(),
            "command": f"wps-enrollment-check (target={target_bssid or 'scan'})",
        })
        if self.evidence.baseline and not self.evidence.attack_at:
            self.evidence.attack_at = now()
        if self.wps_lab is not None and pin and target_bssid and shutil.which("wpa_supplicant") and shutil.which("wpa_cli"):
            self.wps_lab.run_pin_enrollment(
                self.roles["transmitter"].name,
                self.output / "private" / "pin_test",
                target_bssid=target_bssid,
                pin=pin,
            )
            return
        self.start_wps_lab_exercise(pin_override=pin or None)

    def _run_wps_lock(self):
        if self.wps_lab is None:
            self.warnings.append("실기 AP의 WPS 잠금은 공유기 관리 페이지에서 직접 적용하세요.")
            return
        new_locked = not self.wps_lab.ap_locked
        ok, detail = self.wps_lab.set_wps_locked(locked=new_locked)
        self.evidence.devices = self.wps_lab.device_info()
        self.commands.append({
            "name": "lock-wps",
            "time": now(),
            "command": f"wps-ap-lock ({'locked' if new_locked else 'unlocked'})",
        })
        if not ok:
            self.warnings.append(detail)

    def _reconfigure_evil_ap_defense(self, *, pmf_mode=None, wpa3_mode=None, action_name="defend-pmf"):
        if pmf_mode is not None:
            self.evil_pmf_mode = int(pmf_mode) if int(pmf_mode) in (0, 1, 2) else 0
        if wpa3_mode is not None:
            self.evil_wpa3_mode = str(wpa3_mode) if str(wpa3_mode) in ("0", "1", "transition") else "0"
        if self.evil_wpa3_mode == "1":
            self.evil_pmf_mode = 2
        self._pending_wpa3_fallback = (self.evil_wpa3_mode == "1")
        self._sync_evil_defense_state()

        label = (
            "WPA3-SAE + PMF(802.11w) Required"
            if self.evil_wpa3_mode == "1"
            else ("WPA2-PSK-SHA256 + PMF(802.11w) Required" if self.evil_pmf_mode == 2 else "WPA2-PSK (PMF 해제)")
        )
        self.log(f"Evil Twin AP 방어 재구성 적용: {label}", "DEFENSE")
        self.stop_process("capture-normal")
        self.stop_process("normal_ap")
        self.ready.pop("normal_ap", None)
        if "normal_ap" in self.roles:
            self.pool.prepare("normal_ap", "managed", self.channel)
            self.ap("normal_ap", fake=False)
            self.ready_deadline = time.monotonic() + 25
        if self.evil_lab is not None:
            ok, detail = self.evil_lab.reconfigure_victim(
                pmf_mode=self.evil_pmf_mode,
                wpa3_mode=self.evil_wpa3_mode,
            )
            if ok:
                self.log(detail, "DEFENSE")
            else:
                self.warnings.append(detail)
        self.commands.append({
            "name": action_name,
            "time": now(),
            "command": f"normal_ap + victim reconfigure → {label}",
        })

    def _run_evil_defend_pmf(self):
        currently_pmf = self.evil_pmf_mode == 2 or self.evil_wpa3_mode == "1"
        if currently_pmf:
            self._reconfigure_evil_ap_defense(pmf_mode=0, wpa3_mode="0", action_name="defend-pmf")
        else:
            self._reconfigure_evil_ap_defense(pmf_mode=2, wpa3_mode="0", action_name="defend-pmf")

    def _run_evil_defend_wpa3(self):
        if self.evil_wpa3_mode == "1":
            self._reconfigure_evil_ap_defense(pmf_mode=0, wpa3_mode="0", action_name="defend-wpa3")
        else:
            self._reconfigure_evil_ap_defense(pmf_mode=2, wpa3_mode="1", action_name="defend-wpa3")

    def _run_evil_block_open(self):
        if self.evil_lab is None:
            self.warnings.append("실기 단말의 개방형(OPEN) 자동 연결 차단은 기기 Wi-Fi 설정에서 '자동 연결 해제'로 적용하세요.")
            return
        self.evil_allow_open_roam = not self.evil_allow_open_roam
        ok, detail = self.evil_lab.reconfigure_victim(allow_open_roam=self.evil_allow_open_roam)
        self._sync_evil_defense_state()
        self.commands.append({
            "name": "block-open",
            "time": now(),
            "command": f"victim-open-roam ({'blocked' if not self.evil_allow_open_roam else 'allowed'})",
        })
        if ok:
            self.log(f"Evil Twin 단말 Open 로밍 정책 변경: {'차단됨 (WPA 프로필만 유지)' if not self.evil_allow_open_roam else '허용됨 (OPEN 폴백 가능)'} · {detail}", "DEFENSE")
        else:
            self.warnings.append(detail)

    def _run_karma_probe_test(self):
        ssids = make_probe_test_ssids(3)
        self.commands.append({
            "name": "probe-test",
            "time": now(),
            "command": f"controlled-probe ({', '.join(ssids)})",
        })
        def _worker():
            if self.karma_lab is not None:
                ok, detail = self.karma_lab.send_controlled_probes(ssids)
            else:
                ok, detail = send_scapy_probe_requests(self.roles["radio"].name, ssids)
            if not ok:
                self.warnings.append(f"통제 Probe 송출 주의: {detail}")
        threading.Thread(target=_worker, daemon=True).start()

    def _run_karma_defend_autojoin(self):
        new_disabled = not bool(self.evidence.defense.get("auto_join_disabled"))
        perm_mac = None
        curr_mac = None
        if self.karma_lab is not None:
            ok, detail = self.karma_lab.reconfigure_victim(auto_join_disabled=new_disabled)
            self.evidence.devices = self.karma_lab.device_info()
            perm_mac = self.karma_lab.permanent_victim_mac
            curr_mac = self.karma_lab.victim_mac
            if not ok:
                self.warnings.append(detail)
        else:
            self.warnings.append(
                "실기 단말의 Open Wi-Fi 자동 연결 해제는 기기 Wi-Fi 설정에서 저장된 개방형 네트워크의 '자동 연결 끄기/삭제'로 직접 적용하세요."
            )
        self.evidence.set_defense(
            auto_join_disabled=new_disabled,
            permanent_victim_mac=perm_mac,
            current_victim_mac=curr_mac,
            timestamp=now(),
        )
        self.commands.append({
            "name": "defend-autojoin",
            "time": now(),
            "command": f"karma-victim-autojoin ({'disabled · wildcard-only' if new_disabled else 'enabled · pnl-directed'})",
        })

    def _run_karma_defend_macrand(self):
        new_enabled = not bool(self.evidence.defense.get("mac_randomization"))
        perm_mac = None
        curr_mac = None
        if self.karma_lab is not None:
            ok, detail = self.karma_lab.reconfigure_victim(mac_randomization=new_enabled)
            self.evidence.devices = self.karma_lab.device_info()
            perm_mac = self.karma_lab.permanent_victim_mac
            curr_mac = self.karma_lab.victim_mac
            if not ok:
                self.warnings.append(detail)
        else:
            self.warnings.append(
                "실기 단말의 MAC 랜덤화는 기기 Wi-Fi 설정에서 '비공개 Wi-Fi 주소 / 무작위 MAC 사용'을 켜서 직접 적용하세요."
            )
        self.evidence.set_defense(
            mac_randomization=new_enabled,
            permanent_victim_mac=perm_mac,
            current_victim_mac=curr_mac,
            timestamp=now(),
        )
        self.commands.append({
            "name": "defend-macrand",
            "time": now(),
            "command": (
                f"karma-victim-macrand (enabled · preassoc_mac_addr=1 · {curr_mac or 'LAA'})"
                if new_enabled
                else f"karma-victim-macrand (disabled · {curr_mac or 'permanent'})"
            ),
        })

    def start_beacon_lab_exercise(self):
        env = dict(
            os.environ,
            interface=self.roles["transmitter"].name,
            WFSAT_SESSION_ID=self.output.name,
            WFSAT_LOG_DIR=str(self.output / "private" / "legacy"),
            BF_CHANNEL=str(self.channel),
        )
        self.launch("other-attack", ["bash", SCRIPTS["beacon-flood"]], env)
        self.attack_status = "running"

    def _execute_beacon_wips_containment(self, ref=None, reason=""):
        if self.attack_status in ("starting", "running"):
            self.stop_process("other-attack")
            self.attack_status = "stopped"
        self.evidence.record_wips_mitigation(now(), reason=reason, ref=ref)
        self.commands.append({
            "name": "wips-mitigate",
            "time": now(),
            "command": f"wips-auto-contain → {reason or 'Beacon Rate-Limit / S4 임계 초과'} (송출 억제 완료)",
        })

    def _run_beacon_defend_allowlist(self):
        new_enabled = not bool(self.evidence.defense.get("allowlist_enabled"))
        pinned = False
        if self.beacon_lab is not None:
            ok, detail = self.beacon_lab.set_client_bssid_pin(new_enabled)
            pinned = new_enabled and ok
            self.evidence.devices = self.beacon_lab.device_info()
            if not ok:
                self.warnings.append(detail)
        self.evidence.set_defense(allowlist_enabled=new_enabled, client_bssid_pinned=pinned)
        self.commands.append({
            "name": "defend-allowlist",
            "time": now(),
            "command": f"wids-allowlist + client-bssid-pin ({'enabled' if new_enabled else 'disabled'})",
        })

    def _run_beacon_defend_ratelimit(self):
        new_enabled = not bool(self.evidence.defense.get("ratelimit_enabled"))
        self.evidence.set_defense(ratelimit_enabled=new_enabled)
        self.commands.append({
            "name": "defend-ratelimit",
            "time": now(),
            "command": f"wips-beacon-ratelimit ({'enabled' if new_enabled else 'disabled'} · max {self.evidence.defense.get('ratelimit_pps', 30)} PPS)",
        })
        should, ref, reason = self.evidence.wips_should_contain()
        if should and self.attack_status in ("starting", "running"):
            self._execute_beacon_wips_containment(ref=ref, reason=reason)

    def _run_beacon_defend_channel(self):
        new_enabled = not bool(self.evidence.defense.get("channel_hop_enabled"))
        attack_ch = int(self.evidence.defense.get("attack_channel", getattr(self, "channel", 6)))
        clean_ch = int(self.evidence.defense.get("clean_channel", self.beacon_clean_channel))
        target_ch = clean_ch if new_enabled else attack_ch
        if self.beacon_lab is None:
            self.evidence.set_defense(channel_hop_enabled=new_enabled, normal_channel=target_ch)
            self.warnings.append(
                f"실기 환경에서는 공유기/AP 관리 페이지 또는 'hostapd_cli chan_switch'로 정상 AP 채널을 CH {target_ch}로 전환하세요."
            )
            self.commands.append({
                "name": "defend-channel",
                "time": now(),
                "command": f"rrm-channel-policy (CH {target_ch} · 실기 AP 수동 전환 안내)",
            })
            return
        self.evidence.set_defense(channel_hop_enabled=new_enabled, normal_channel=target_ch)
        ok, detail = self.beacon_lab.switch_clean_channel(target_ch)
        self.evidence.devices = self.beacon_lab.device_info()
        if ok:
            self.stop_process("capture-normal")
            try:
                self.capture("normal", self.beacon_lab.roles["normal_ap"]["name"], allow_rotate=True)
            except RuntimeError:
                pass
        else:
            self.warnings.append(detail)
        self.commands.append({
            "name": "defend-channel",
            "time": now(),
            "command": f"rrm-channel-switch → CH {target_ch} ({detail})",
        })

    def _iface_has_ipv4(self, iface):
        if not Path(f"/sys/class/net/{iface}").exists():
            return False
        try:
            out = self.pool.hw.run("ip", "-j", "-4", "addr", "show", "dev", iface)
            rows = json.loads(out) if out.strip() else []
            return bool(rows and rows[0].get("addr_info"))
        except (RuntimeError, ValueError, IndexError, KeyError):
            return False

    def start_arp_lab_exercise(self):
        if not self.arp_net:
            raise RuntimeError("가상 실습망이 준비되지 않았습니다.")
        if not shutil.which("arpspoof"):
            raise RuntimeError("필수 도구 누락: arpspoof (sudo apt install -y dsniff)")
        env = dict(
            os.environ,
            ARP_IFACE="atk0",
            ARP_GATEWAY=CLIENT_GATEWAY,
            ARP_TARGET=CLIENT_IP,
            ARP_CAPTURE="0",
            WFSAT_SESSION_ID=self.output.name,
            WFSAT_LOG_DIR=str(self.output / "private" / "legacy"),
        )
        self.launch("other-attack", ["ip", "netns", "exec", self.arp_net.attacker, "bash", SCRIPTS["arp-spoofing"]], env)
        self.attack_status = "running"

    def _run_arp_defend_static(self):
        if not self.arp_net:
            raise RuntimeError("가상 실습망이 준비되지 않았습니다.")
        new_enabled = not bool(self.evidence.defense.get("static_arp_enabled"))
        ok, detail = self.arp_net.set_static_arp(new_enabled)
        ts = now()
        if ok:
            self.evidence.set_defense(static_arp_enabled=new_enabled, timestamp=ts)
            try:
                self.evidence.update_neighbors(self.arp_net.neighbor_snapshot(), timestamp=ts)
            except (OSError, RuntimeError, subprocess.SubprocessError):
                pass
        else:
            self.warnings.append(detail)
        self.commands.append({
            "name": "defend-static",
            "time": ts,
            "command": f"arp-static ({'PERMANENT' if new_enabled else 'REACHABLE'}) · {detail}",
        })

    def _run_arp_defend_dai(self):
        if not self.arp_net:
            raise RuntimeError("가상 실습망이 준비되지 않았습니다.")
        new_enabled = not bool(self.evidence.defense.get("dai_enabled"))
        ok, detail = self.arp_net.set_dai(new_enabled)
        ts = now()
        if ok:
            stats = self.arp_net.dai_stats()
            self.evidence.set_defense(
                dai_enabled=new_enabled,
                dai_backend=stats.get("backend", ""),
                dai_dropped_packets=stats.get("dropped", 0),
                bindings=stats.get("bindings"),
                timestamp=ts,
            )
            try:
                self.evidence.update_neighbors(self.arp_net.neighbor_snapshot(), timestamp=ts)
            except (OSError, RuntimeError, subprocess.SubprocessError):
                pass
        else:
            self.warnings.append(detail)
        self.commands.append({
            "name": "defend-dai",
            "time": ts,
            "command": f"arp-bridge-dai ({'enabled' if new_enabled else 'disabled'}) · {detail}",
        })

    def action(self, action):
        if self.scenario != "arp-spoofing":
            self.pool.verify()
        if action == "stop":
            self.stopping = True
        elif action == "stop-attack":
            self.stop_attack()
        elif action == "probe-test":
            if self.scenario != "karma":
                raise RuntimeError("통제 Probe 검증은 KARMA 시나리오에서만 지원합니다.")
            self._run_karma_probe_test()
        elif action == "defend-autojoin":
            if self.scenario != "karma":
                raise RuntimeError("Open Wi-Fi 자동 연결 해제 방어는 KARMA 시나리오에서만 지원합니다.")
            self._run_karma_defend_autojoin()
        elif action == "defend-macrand":
            if self.scenario != "karma":
                raise RuntimeError("단말 MAC 랜덤화 방어는 KARMA 시나리오에서만 지원합니다.")
            self._run_karma_defend_macrand()
        elif action == "pin-test":
            if self.scenario != "wps":
                raise RuntimeError("유효 PIN 검증은 WPS 시나리오에서만 지원합니다.")
            self._run_wps_pin_test()
        elif action == "lock-wps":
            if self.scenario != "wps":
                raise RuntimeError("WPS 잠금 방어 적용은 WPS 시나리오에서만 지원합니다.")
            self._run_wps_lock()
        elif action == "defend-pmf":
            if self.scenario != "evil-twin":
                raise RuntimeError("PMF(802.11w) 방어 적용은 Evil Twin 시나리오에서만 지원합니다.")
            self._run_evil_defend_pmf()
        elif action == "defend-wpa3":
            if self.scenario != "evil-twin":
                raise RuntimeError("WPA3-SAE 방어 적용은 Evil Twin 시나리오에서만 지원합니다.")
            self._run_evil_defend_wpa3()
        elif action == "block-open":
            if self.scenario != "evil-twin":
                raise RuntimeError("Open 로밍 차단 방어는 Evil Twin 시나리오에서만 지원합니다.")
            self._run_evil_block_open()
        elif action == "defend-allowlist":
            if self.scenario != "beacon-flood":
                raise RuntimeError("인가 BSSID/OUI 허용 목록 방어는 Beacon Flood 시나리오에서만 지원합니다.")
            self._run_beacon_defend_allowlist()
        elif action == "defend-ratelimit":
            if self.scenario != "beacon-flood":
                raise RuntimeError("WIDS/WIPS Beacon Rate-Limit 방어는 Beacon Flood 시나리오에서만 지원합니다.")
            self._run_beacon_defend_ratelimit()
        elif action == "defend-channel":
            if self.scenario != "beacon-flood":
                raise RuntimeError("RRM 회피 채널 전환 방어는 Beacon Flood 시나리오에서만 지원합니다.")
            self._run_beacon_defend_channel()
        elif action == "defend-static":
            if self.scenario != "arp-spoofing":
                raise RuntimeError("정적 ARP(PERMANENT) 방어는 ARP 스푸핑 시나리오에서만 지원합니다.")
            self._run_arp_defend_static()
        elif action == "defend-dai":
            if self.scenario != "arp-spoofing":
                raise RuntimeError("브리지 DAI(Dynamic ARP Inspection) 방어는 ARP 스푸핑 시나리오에서만 지원합니다.")
            self._run_arp_defend_dai()
        elif action == "attack":
            if self.scenario == "arp-spoofing":
                if self.attack_status in ("starting", "running"):
                    raise RuntimeError("이미 실습 작업이 실행 중입니다.")
                self.evidence.begin_attack(now())
                self.start_arp_lab_exercise()
                return
            if self.scenario == "beacon-flood":
                if self.attack_status in ("starting", "running"):
                    raise RuntimeError("이미 Beacon Flood 송출이 실행 중입니다.")
                self.evidence.begin_attack(now())
                self.start_beacon_lab_exercise()
                return
            if self.scenario == "karma":
                if self.attack_status in ("starting", "running"):
                    raise RuntimeError("이미 KARMA 실습이 실행 중입니다.")
                self.evidence.begin_attack(now())
                self.start_karma_lab_exercise()
                return
            if self.scenario == "wps":
                if self.attack_status in ("starting", "running"):
                    raise RuntimeError("이미 WPS 실습이 실행 중입니다.")
                self.evidence.begin_attack(now())
                self.start_wps_lab_exercise()
                return
            if self.scenario != "evil-twin" or self.attack_status in ("starting", "running"):
                raise RuntimeError("이 세션에서 공격을 시작할 수 없는 상태입니다.")
            radio = self.evidence.sources.get("radio", {})
            if now() - radio.get("last", 0) > 10000:
                raise RuntimeError("무선 캡처 수신이 없거나 오래됐습니다. 공격을 시작하지 않습니다.")
            self.evidence.begin_attack(now())
            self.log(f"Evil Twin 공격 시작: 가짜 OPEN AP 생성 중 (iface={self.roles['fake_ap'].name}, CH={self.channel})", "ATTACK")
            self.ap("fake_ap", fake=True)
            self.attack_status = "starting"
            self.attack_deadline = time.monotonic() + 20

    def handle(self, kind, value, journal):
        if kind == "packet":
            self.evidence.ingest(value)
            journal.write(json.dumps(value, ensure_ascii=False) + "\n")
        elif kind == "command":
            self.log(f"대시보드 명령 수신: session {value}", "CMD")
            try:
                self.action(value)
            except RuntimeError as exc:
                self.warnings.append(str(exc))
        elif kind == "ap-ready":
            role, bssid = value
            if role not in self.processes or self.processes[role].poll() is not None:
                return
            bssid = bssid.lower()
            self.ready[role] = bssid
            if role == "normal_ap":
                sec_lbl = "WPA3-SAE+PMF필수" if self.evil_wpa3_mode == "1" else ("WPA2-PSK-SHA256+PMF필수" if self.evil_pmf_mode == 2 else "WPA2-PSK(PMF미사용)")
                self.log(f"AP 준비 완료: normal_ap (BSSID={bssid}, CH={self.channel}, 보안={sec_lbl})", "OK")
                self._pending_wpa3_fallback = False
                self.evidence.normal = bssid
                self.capture("normal", self.roles[role].name, allow_rotate=True)
            elif role == "fake_ap":
                self.log(f"AP 준비 완료: fake_ap (BSSID={bssid}, CH={self.channel}, 보안=OPEN) — Beacon 관측 후 Deauth 송출 예정", "ATTACK")
                self.capture("fake", self.roles[role].name, allow_rotate=True)
                # Wait for the fake AP's actual Beacon before any deauth transmission.
            else:
                self.log(f"AP 준비 완료: {role} (BSSID={bssid})", "OK")

    def publish(self):
        roles = list(self.evidence.devices.values()) if self.scenario == "arp-spoofing" else self.pool.describe()
        if self.evil_lab is not None:
            victim_role = self.evil_lab.victim_role_dict(slot=len(roles) + 1)
            if victim_role:
                roles = [*roles, victim_role]
        elif self.beacon_lab is not None:
            ap_role = self.beacon_lab.normal_ap_role_dict(slot=len(roles) + 1)
            if ap_role:
                roles = [*roles, ap_role]
            victim_role = self.beacon_lab.victim_role_dict(slot=len(roles) + 1)
            if victim_role:
                roles = [*roles, victim_role]
        elif self.karma_lab is not None:
            victim_role = self.karma_lab.victim_role_dict(slot=len(roles) + 1)
            if victim_role:
                roles = [*roles, victim_role]
        elif self.wps_lab is not None:
            ap_role = self.wps_lab.target_ap_role_dict(slot=len(roles) + 1)
            if ap_role:
                roles = [*roles, ap_role]
        data = {"id": self.output.name, "scenario": self.scenario, "source": "session", "virtual": self.virtual,
                "status": self.status,
                "cleanup_complete": self.cleanup_complete,
                "updated": now(), "started": self.evidence.started, "pid": os.getpid(),
                "roles": roles, "uplink": getattr(self, "uplink", None),
                "host_ready": self.ready, "commands": self.commands[-30:],
                "attack_status": self.attack_status, "errors": self.errors[-20:], "warnings": self.warnings[-40:],
                "evidence": self.evidence.snapshot(), "files": [p.name for p in (self.output / "private").glob("*.pcapng")],
                "capture": {source: {"started": started, "status": "stopped" if self.status in ("finished", "failed") else
                    "receiving" if now() - self.evidence.sources.get(source, {}).get("last", 0) < 10000 else "no-recent-packets",
                    "count": self.evidence.sources.get(source, {}).get("count", 0)} for source, started in self.capture_started.items()}}
        temp = self.output / "session.json.tmp"
        temp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        temp.chmod(0o644)
        temp.replace(self.output / "session.json")
        self._flush_console_logs()

    def run(self):
        try:
            self.setup()
            self.log(f"실습 세션 실행 중 ({self.scenario}) — 대시보드에서 공격·방어·종료를 제어하세요.", "OK")
            self.publish()
            def controls():
                for line in sys.stdin:
                    action = line.strip()
                    if action in ("attack", "stop-attack", "probe-test", "defend-autojoin", "defend-macrand", "pin-test", "lock-wps", "defend-pmf", "defend-wpa3", "block-open", "defend-allowlist", "defend-ratelimit", "defend-channel", "defend-static", "defend-dai", "stop"):
                        self.put(("command", action))
                self.put(("command", "stop"))  # bridge exit / broken control pipe
            threading.Thread(target=controls, daemon=True).start()
            with (self.output / "private" / "frames.jsonl").open("a", encoding="utf-8") as journal:
                last = 0
                while not self.stopping:
                    try:
                        self.handle(*self.queue.get(timeout=.2), journal)
                    except queue.Empty:
                        pass
                    if time.monotonic() - last < 1:
                        continue
                    last = time.monotonic()
                    if self.scenario == "arp-spoofing" and self.arp_net:
                        ts = now()
                        self.evidence.update_neighbors(self.arp_net.neighbor_snapshot(), timestamp=ts)
                        self.evidence.update_dai_stats(self.arp_net.dai_stats(), timestamp=ts)
                    else:
                        self.pool.verify()
                    if self.scenario == "wps":
                        self._sync_wps_legacy_events()
                    if self.scenario == "beacon-flood":
                        if self.beacon_lab is not None and (last - self._last_beacon_impact) >= 3.0:
                            self._last_beacon_impact = last
                            impact = self.beacon_lab.measure_impact()
                            if impact:
                                self.evidence.update_impact(impact)
                        should_wips, wips_ref, wips_reason = self.evidence.wips_should_contain()
                        if should_wips and self.attack_status in ("starting", "running"):
                            self._execute_beacon_wips_containment(ref=wips_ref, reason=wips_reason)
                    if (self.scenario == "karma" and self.attack_status == "running"
                            and "karma_ap" not in self.capture_started and self._iface_has_ipv4("at0")):
                        try:
                            self.capture("karma_ap", "at0")
                        except RuntimeError:
                            pass
                    for name, proc in list(self.processes.items()):
                        if proc.poll() is not None:
                            if name == "normal_ap" and self._pending_wpa3_fallback:
                                self._pending_wpa3_fallback = False
                                self.processes.pop(name, None)
                                self.warnings.append(
                                    "현재 hostapd/드라이버가 WPA3-SAE를 지원하지 않아 WPA2-PSK-SHA256 + PMF(802.11w) Required로 자동 전환했습니다."
                                )
                                self._reconfigure_evil_ap_defense(pmf_mode=2, wpa3_mode="0", action_name="defend-pmf")
                                continue
                            if name == "other-attack" and proc.returncode == 0:
                                if self.scenario in ("arp-spoofing", "beacon-flood", "karma", "wps"):
                                    self.processes.pop(name, None)
                                    self.attack_status = "stopped"
                                    continue
                                self.stopping = True
                                self.attack_status = "finished"
                                continue
                            tail = self.logs[name].read_text(encoding="utf-8", errors="replace")[-1000:]
                            raise RuntimeError(f"{name} 작업 종료 ({proc.returncode}): {tail}")
                    if self.scenario == "evil-twin" and "normal_ap" not in self.ready and last > self.ready_deadline:
                        raise RuntimeError("정상 AP 준비 로그 대기 시간 초과")
                    if self.attack_status == "starting" and self.ready.get("fake_ap") in self.evidence.aps:
                        try:
                            self.pool.hw.run("iw", "dev", self.roles["radio"].name, "set", "channel", str(self.channel), check=False)
                        except (RuntimeError, OSError):
                            pass
                        self.log(f"가짜 AP Beacon 관측 완료 → 비보호 Deauth 송출 시작 (대상 정상 AP={self.evidence.normal}, radio={self.roles['radio'].name})", "ATTACK")
                        self.launch("deauth", ["aireplay-ng", "--deauth", "0", "-a", self.evidence.normal,
                                               "-D", "--ignore-negative-one", self.roles["radio"].name])
                        self.attack_status = "running"
                        self.attack_deadline = None
                    if self.attack_deadline and last > self.attack_deadline:
                        self.stop_attack()
                        self.warnings.append("가짜 AP 준비 시간 초과. 정상 AP와 캡처는 유지합니다.")
                    if self.scenario == "evil-twin" and "normal_ap" in self.ready and self.evidence.normal not in self.evidence.aps and now() - self.evidence.started > 20000:
                        warning = "hostapd 준비 로그는 있으나 정상 AP Beacon은 미관측입니다. 채널·드라이버 로그를 확인하세요."
                        if warning not in self.warnings:
                            self.warnings.append(warning)
                    self.publish()
                    journal.flush()
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as exc:
            self.errors.append(str(exc))
        finally:
            self.shutdown()
        return 1 if self.errors else 0


    def safe_publish(self):
        try:
            self.publish()
        except OSError as exc:
            self.errors.append(f"상태 저장 실패: {exc}")

    def _auto_analyze_offline(self):
        if self.scenario == "arp-spoofing":
            pcap = None
            for name in ("gateway.pcapng", "client.pcapng"):
                cand = self.output / "private" / name
                if cand.is_file():
                    try:
                        if cand.stat().st_size > 0:
                            pcap = cand
                            break
                    except OSError:
                        continue
            if pcap is None:
                return
        else:
            pcap = self.output / "private" / "radio.pcapng"
            if self.scenario not in ("beacon-flood", "karma", "wps") or not pcap.is_file():
                return
            try:
                if pcap.stat().st_size == 0:
                    return
            except OSError:
                return
        log_root = self.output.parents[1] if len(self.output.parents) >= 2 else self.output.parent
        env = dict(os.environ, WFSAT_LOG_DIR=str(log_root))
        label = {
            "beacon-flood": "Beacon Flood",
            "karma": "KARMA",
            "wps": "WPS",
            "arp-spoofing": "ARP 스푸핑",
        }.get(self.scenario, self.scenario)
        try:
            res = subprocess.run(
                [sys.executable, str(ROOT / "detector" / "et_detector.py"), str(pcap),
                 "--scenario", self.scenario, "--log-dir", str(log_root), "--quiet"],
                cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
            )
            if res.returncode not in (0, 1):
                detail = (res.stderr or res.stdout or "").strip()[-300:]
                self.warnings.append(f"{label} 자동 분석 실패 ({res.returncode}): {detail}")
        except (OSError, subprocess.SubprocessError) as exc:
            self.warnings.append(f"{label} 자동 분석 실패: {exc}")

    def shutdown(self):
        self.log("세션 종료 및 장치/가상망 복원 시작...")
        self.status = "stopping"
        self.safe_publish()
        for name in ("deauth", "capture-fake", "capture-karma_ap", "fake_ap", "other-attack", "arp-ping", *list(self.processes)):
            try:
                self.stop_process(name)
            except (OSError, subprocess.SubprocessError) as exc:
                self.errors.append(f"{name} 정리 실패: {exc}")
        for reader in self.readers:
            reader.join(timeout=3)
        try:
            with (self.output / "private" / "frames.jsonl").open("a", encoding="utf-8") as journal:
                while not self.queue.empty():
                    kind, value = self.queue.get_nowait()
                    if kind == "packet":
                        self.handle(kind, value, journal)
        except OSError as exc:
            self.errors.append(f"마지막 패킷 기록 실패: {exc}")
        self._auto_analyze_offline()
        before_cleanup = len(self.errors)
        if self.evil_lab is not None:
            self.evil_lab.stop_victim()
        if self.beacon_lab is not None:
            self.beacon_lab.stop_victim()
            self.beacon_lab.stop_normal_ap()
        if self.karma_lab is not None:
            self.karma_lab.stop_victim()
        if self.wps_lab is not None:
            self.wps_lab.stop_target_ap()
        if self.arp_net is not None:
            self.errors.extend(self.arp_net.close())
        self.errors.extend(self.pool.restore())
        if self.evil_lab is not None:
            self.errors.extend(self.evil_lab.close())
        if self.beacon_lab is not None:
            self.errors.extend(self.beacon_lab.close())
        if self.karma_lab is not None:
            self.errors.extend(self.karma_lab.close())
        if self.wps_lab is not None:
            self.errors.extend(self.wps_lab.close())
        if self.saved_forward is not None:
            try:
                Path("/proc/sys/net/ipv4/ip_forward").write_text(self.saved_forward)
            except OSError as exc:
                self.errors.append(f"IP forwarding 복원 실패: {exc}")
        self.cleanup_complete = len(self.errors) == before_cleanup and not any(
            text in error for error in self.errors for text in ("강제 종료", "종료 코드", "정리 실패"))
        self.attack_status = "stopped"
        self.status = "failed" if self.errors else "finished"
        self.log(
            f"세션 종료 완료 · status={self.status} · cleanup_complete={self.cleanup_complete} · 보존 PCAP={[p.name for p in (self.output / 'private').glob('*.pcapng')]}",
            "ERROR" if self.errors else "OK",
        )
        self.safe_publish()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("scenario", choices=(*SCENARIOS, "arp-spoofing"))
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if fcntl is None:
        print("Live sessions require Linux.", file=sys.stderr)
        return 1
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "private").mkdir(mode=0o700, exist_ok=True)
    # One session per host, even across multiple bridge processes.
    with open("/run/lock/wfsat-session.lock", "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            session = Session(args.scenario, args.output)
            session.status = "failed"
            session.cleanup_complete = True  # lock failed before any device mutation
            session.errors.append("다른 브리지의 실습 세션이 실행 중입니다.")
            session.publish()
            return 1
        session = Session(args.scenario, args.output)
        def stop(*_):
            session.stopping = True
        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        signal.signal(signal.SIGHUP, stop)
        session.publish()  # record ownership before any device mutation
        return session.run()


if __name__ == "__main__":
    sys.exit(main())
