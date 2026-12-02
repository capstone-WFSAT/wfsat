"""Isolated WPS virtual wireless testbed (mac80211_hwsim + hostapd WPS AP) and dashboard sync.

Provides:
- WpsVirtualLab: allocates 3 mac80211_hwsim virtual radios (transmitter, radio, target_ap),
  starts a local isolated hostapd instance with WPS 2.0 enabled on target_ap, and supports
  toggling AP Setup Lockout defense so real 802.11 Beacon WPS IE and EAP-WSC (M1-M8, WSC_NACK,
  WSC_Done) frames can be captured and analyzed without external hardware.
- WpsCliMonitor: runs the isolated virtual testbed from the console while streaming live
  TShark packet evidence to <WFSAT_LOG_DIR>/scenarios/wps/wps_live.json for the WFSAT
  web dashboard.

Usage (Linux, root):
  Terminal 1 (isolated WPS AP + monitor + dashboard sync):
    sudo python3 -m practice.wps_lab
  Terminal 2 (run configured WPS lab exercise against virtual AP; Ctrl+C stops exercise only):
    sudo python3 -m practice.wps_lab --attack
  Controlled valid-PIN enrollment check (observe M1-M8 / WSC_DONE):
    sudo python3 -m practice.wps_lab --pin-test
  Toggle WPS Lockout defense on the virtual AP:
    sudo python3 -m practice.wps_lab --lock
  Inspect / cleanup:
    sudo python3 -m practice.wps_lab --status
    sudo python3 -m practice.wps_lab --cleanup
"""
import argparse
import json
import os
from pathlib import Path
import queue
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time

from practice.evil_lab import (
    _run,
    _stop_proc,
    hwsim_available,
    list_hwsim_radios,
)
from practice.packets import (
    FIELDS,
    REQUIRED,
    WpsEvidence,
    decode,
)

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CHANNEL = 6
DEFAULT_ESSID = "WPS_Lab_AP"
DEFAULT_PASSPHRASE = "wpslabpass123"
DEFAULT_LAB_PIN = "12345670"  # Valid 8-digit WPS checksum PIN for isolated virtual lab


def now_ms():
    return int(time.time() * 1000)


def _log_root():
    return Path(os.environ.get("WFSAT_LOG_DIR", "/tmp/et_logs"))


def _live_json_path():
    return _log_root() / "scenarios" / "wps" / "wps_live.json"


def _lab_state_path():
    return _log_root() / "scenarios" / "wps" / "lab_state.json"


class WpsVirtualLab:
    """Manages 3 mac80211_hwsim radios + an isolated hostapd WPS 2.0 AP."""

    def __init__(self, *, channel=DEFAULT_CHANNEL, essid=DEFAULT_ESSID,
                 passphrase=DEFAULT_PASSPHRASE, ap_pin=DEFAULT_LAB_PIN):
        self.channel = int(channel)
        self.essid = essid or DEFAULT_ESSID
        self.passphrase = passphrase or DEFAULT_PASSPHRASE
        self.ap_pin = ap_pin or DEFAULT_LAB_PIN
        self.loaded_hwsim = False
        self.roles = {}  # transmitter, radio, target_ap
        self.ap_locked = False
        self._workdir = None
        self._ctrl_dir = None
        self._hostapd_proc = None
        self._nm_detached = []

    def create(self):
        if not hasattr(os, "geteuid") or os.geteuid() != 0:
            raise RuntimeError("가상 WPS 실습은 root 권한이 필요합니다.")
        for binary in ("iw", "ip", "modprobe", "hostapd"):
            if not shutil.which(binary):
                raise RuntimeError(f"필수 도구 누락: {binary}")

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

        transmitter, radio, target_ap = radios[:3]
        self.roles = {
            "transmitter": transmitter,
            "radio": radio,
            "target_ap": target_ap,
        }

        if shutil.which("nmcli"):
            for r in (transmitter, radio, target_ap):
                res = _run(["nmcli", "dev", "set", r["name"], "managed", "no"], check=False)
                if res.returncode == 0:
                    self._nm_detached.append(r["name"])

        return self.roles

    def target_ap_role_dict(self, slot=3):
        ap = self.roles.get("target_ap")
        if not ap:
            return None
        return {
            "slot": slot,
            "role": "target_ap (가상 WPS AP)",
            "name": ap["name"],
            "phy": ap["phy"],
            "path": ap["path"],
            "mac": ap["mac"],
        }

    def device_info(self):
        out = {}
        for key in ("transmitter", "radio", "target_ap"):
            r = self.roles.get(key)
            if r:
                out[key] = {
                    "iface": r["name"],
                    "phy": r["phy"],
                    "mac": r["mac"],
                    "ssid": self.essid if key == "target_ap" else "",
                    "channel": self.channel,
                    "wps_locked": self.ap_locked if key == "target_ap" else False,
                    "lab_pin": self.ap_pin if key == "target_ap" else "",
                }
        return out

    def _write_hostapd_conf(self, locked=False):
        ap = self.roles["target_ap"]
        self._ctrl_dir = self._workdir / "hostapd_ctrl"
        self._ctrl_dir.mkdir(parents=True, exist_ok=True)
        lines = [
            f"interface={ap['name']}",
            "driver=nl80211",
            f"ctrl_interface={self._ctrl_dir}",
            f"ssid={self.essid}",
            "hw_mode=g",
            f"channel={self.channel}",
            "ieee80211n=1",
            "auth_algs=1",
            "wpa=2",
            f"wpa_passphrase={self.passphrase}",
            "wpa_key_mgmt=WPA-PSK",
            "rsn_pairwise=CCMP",
            "eap_server=1",
            "wps_state=2",
            f"ap_setup_locked={1 if locked else 0}",
            "device_name=WFSAT-WPS-AP",
            "manufacturer=WFSAT-Lab",
            "model_name=Virtual-WPS-Router",
            "model_number=2.0",
            "serial_number=WFSAT-0001",
            "device_type=6-0050F204-1",
            "config_methods=label display push_button keypad",
            "uuid=87654321-9abc-def0-1234-56789abcdef0",
        ]
        if not locked and self.ap_pin:
            lines.append(f"ap_pin={self.ap_pin}")
        conf_path = self._workdir / "wps_hostapd.conf"
        conf_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        conf_path.chmod(0o600)
        return conf_path

    def start_target_ap(self, workdir, *, locked=False):
        """Start isolated hostapd with WPS 2.0 on target_ap radio."""
        if not shutil.which("hostapd"):
            raise RuntimeError("가상 WPS AP 실행에 hostapd가 필요합니다. (sudo apt install -y hostapd)")
        self._workdir = Path(workdir)
        self._workdir.mkdir(parents=True, exist_ok=True)
        self.stop_target_ap()

        ap_iface = self.roles["target_ap"]["name"]
        _run(["ip", "link", "set", ap_iface, "down"], check=False)
        _run(["iw", "dev", ap_iface, "set", "type", "managed"], check=False)
        _run(["ip", "link", "set", ap_iface, "up"], check=False)

        self.ap_locked = bool(locked)
        conf_path = self._write_hostapd_conf(locked=self.ap_locked)
        log_path = self._workdir / "wps-hostapd.log"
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
            raise RuntimeError(f"가상 WPS hostapd 실행 실패: {tail}")
        # Refresh actual BSSID after hostapd brings up the interface (e.g. if NM randomized MAC earlier).
        try:
            actual_mac = Path(f"/sys/class/net/{ap_iface}/address").read_text(encoding="utf-8").strip().lower()
            if actual_mac:
                self.roles["target_ap"]["mac"] = actual_mac
        except OSError:
            pass

    def set_wps_locked(self, locked=True):
        """Toggle WPS AP Setup Lockout defense so Beacons reflect Locked state immediately."""
        if not self._workdir or "target_ap" not in self.roles:
            return False, "가상 WPS AP가 활성화되어 있지 않습니다."
        if locked and shutil.which("hostapd_cli") and self._ctrl_dir and self._ctrl_dir.exists():
            _run(["hostapd_cli", "-p", str(self._ctrl_dir), "wps_ap_pin", "disable"], check=False)
        self.start_target_ap(self._workdir, locked=locked)
        state_txt = "WPS 잠금(AP Setup Locked = 1)" if locked else "WPS 잠금 해제(Unlocked)"
        return True, f"{self.essid} → {state_txt} 적용 완료"

    def run_pin_enrollment(self, client_iface, workdir, *, target_bssid, pin, blocking=False):
        """Run a controlled Wi-Fi Alliance WPS registrar/enrollee check via wpa_supplicant + wpa_cli.

        Generates genuine 802.11 EAP-WSC M1-M8 / WSC_DONE frames against the isolated virtual AP
        (or triggers WSC_NACK / Config Error 15 if the AP is currently locked).
        """
        wd = Path(workdir)
        wd.mkdir(parents=True, exist_ok=True)
        ctrl = wd / "wpa_ctrl"
        ctrl.mkdir(parents=True, exist_ok=True)
        conf = wd / "wps_client.conf"
        conf.write_text(f"ctrl_interface={ctrl}\nupdate_config=0\n", encoding="utf-8")
        conf.chmod(0o600)

        def _worker():
            _run(["ip", "link", "set", client_iface, "down"], check=False)
            _run(["iw", "dev", client_iface, "set", "type", "managed"], check=False)
            _run(["ip", "link", "set", client_iface, "up"], check=False)
            log_fh = (wd / "wps-client.log").open("ab")
            proc = None
            try:
                proc = subprocess.Popen(
                    ["wpa_supplicant", "-D", "nl80211", "-i", client_iface, "-c", str(conf)],
                    stdin=subprocess.DEVNULL, stdout=log_fh, stderr=log_fh, start_new_session=True,
                )
            finally:
                log_fh.close()
            try:
                time.sleep(1.0)
                _run(["wpa_cli", "-p", str(ctrl), "-i", client_iface, "wps_reg", target_bssid, str(pin)], check=False)
                time.sleep(6.0)
            finally:
                _stop_proc(proc, timeout=3)

        t = threading.Thread(target=_worker, daemon=not blocking)
        t.start()
        if blocking:
            t.join()
        return t

    def stop_target_ap(self):
        _stop_proc(self._hostapd_proc, timeout=5)
        self._hostapd_proc = None

    def close(self):
        errors = []
        self.stop_target_ap()
        if self.loaded_hwsim and Path("/sys/module/mac80211_hwsim").exists():
            res = _run(["modprobe", "-r", "mac80211_hwsim"], check=False)
            if res.returncode != 0:
                errors.append(f"mac80211_hwsim 언로드 실패: {res.stderr.strip()}")
        self.loaded_hwsim = False
        return errors


class WpsCliMonitor:
    """Console WPS virtual testbed runner with live Dashboard JSON sync."""

    def __init__(self, *, channel=DEFAULT_CHANNEL, essid=DEFAULT_ESSID,
                 passphrase=DEFAULT_PASSPHRASE, ap_pin=DEFAULT_LAB_PIN):
        self.channel = int(channel)
        self.essid = essid
        self.passphrase = passphrase
        self.ap_pin = ap_pin

        self.session_id = f"cli_wps_{int(time.time())}"
        self.output = _log_root() / "practice" / self.session_id
        self.live_path = _live_json_path()
        self.state_path = _lab_state_path()
        self.lab = WpsVirtualLab(
            channel=self.channel,
            essid=self.essid,
            passphrase=self.passphrase,
            ap_pin=self.ap_pin,
        )
        self.evidence = WpsEvidence(started=now_ms(), require_wps_ap=True)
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

    def _prepare_managed(self, iface):
        _run(["ip", "link", "set", iface, "down"])
        _run(["iw", "dev", iface, "set", "type", "managed"])
        _run(["ip", "link", "set", iface, "up"])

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
            "essid": self.essid,
            "lab_pin": self.ap_pin,
            "wps_locked": self.lab.ap_locked,
            "workdir": str(self.output / "private" / "target_ap"),
            "ctrl_dir": str(self.lab._ctrl_dir) if self.lab._ctrl_dir else "",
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
        ap_desc = self.lab.target_ap_role_dict(slot=3)
        if ap_desc:
            out.append(ap_desc)
        return out

    def _infer_attack_state(self, snap):
        now = now_ms()
        actors = snap.get("actors") or []
        recent = any(now - a.get("last", 0) < 12000 for a in actors)
        if self.evidence.baseline and not self.evidence.attack_at and recent:
            self.evidence.attack_at = now
        if recent:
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
            "scenario": "wps",
            "source": "cli",
            "virtual": True,
            "status": status,
            "active": active,
            "cleanup_complete": cleanup_complete,
            "pid": os.getpid(),
            "started": self.evidence.started,
            "updated": now,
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
        for binary in ("iw", "ip", "tshark", "modprobe", "hostapd"):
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

        self.lab.create()
        self.evidence.target_bssid = self.lab.roles["target_ap"]["mac"].lower()
        self.evidence.devices = self.lab.device_info()
        self._prepare_managed(self.lab.roles["transmitter"]["name"])
        self._prepare_radio_monitor(self.lab.roles["radio"]["name"])
        self.start_capture("radio", self.lab.roles["radio"]["name"])

        self.lab.start_target_ap(self.output / "private" / "target_ap", locked=False)
        self.commands.append({
            "name": "virtual-wps-ap",
            "time": now_ms(),
            "command": f"hostapd {self.lab.roles['target_ap']['name']} (SSID={self.essid}, CH={self.channel}, WPS=2.0)",
        })

        self._write_lab_state()
        self.publish(status="running", active=True, cleanup_complete=False)

    def print_banner(self):
        r = self.lab.roles
        print("=" * 68)
        print("  WFSAT WPS 가상 무선 실습망 (mac80211_hwsim + hostapd WPS) 실행 중")
        print("=" * 68)
        print(f"  세션 ID     : {self.session_id}")
        print(f"  대상 WPS AP : {self.essid} ({r['target_ap']['mac']}, CH {self.channel}, PIN={self.ap_pin})")
        print(f"  transmitter : {r['transmitter']['name']} ({r['transmitter']['mac']})")
        print(f"  radio (mon) : {r['radio']['name']} (monitor, tshark 캡처 중)")
        print(f"  대시보드    : {self.live_path} 실시간 연동 중")
        print("-" * 68)
        print("  [다른 터미널에서 실습 진행]")
        print("    1) WPS PIN 실습 실행 (Ctrl+C로 중지):")
        print("       sudo python3 -m practice.wps_lab --attack")
        print("    2) 유효 PIN 등록 흐름(M1-M8 / WSC_DONE) 검증:")
        print("       sudo python3 -m practice.wps_lab --pin-test")
        print("    3) WPS 잠금(Lockout) 방어 적용:")
        print("       sudo python3 -m practice.wps_lab --lock")
        print("-" * 68)
        print("  종료하려면 Ctrl+C 를 누르세요. (가상 AP와 무선 장치를 자동 정리합니다)")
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
        for name in ("capture-radio", *list(self.processes)):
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


def run_cli_exercise(*, pixie=False, pin=None):
    """Terminal 2 helper: launch wps/et_wps_attack.sh against the active virtual WPS AP."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        print("[!] Root 권한이 필요합니다. sudo로 실행하세요.", file=sys.stderr)
        return 1
    state_path = _lab_state_path()
    if not state_path.is_file():
        print(
            "[!] 실행 중인 가상 WPS 실습망을 찾지 못했습니다.\n"
            "    먼저 다른 터미널에서 'sudo python3 -m practice.wps_lab'을 실행하세요.",
            file=sys.stderr,
        )
        return 1
    state = json.loads(state_path.read_text(encoding="utf-8"))
    roles = state.get("roles") or {}
    tx_iface = roles.get("transmitter", {}).get("name")
    target_bssid = roles.get("target_ap", {}).get("mac")
    channel = int(state.get("channel") or DEFAULT_CHANNEL)
    essid = state.get("essid") or DEFAULT_ESSID
    if not tx_iface or not target_bssid:
        print("[!] lab_state.json에 transmitter 또는 target_ap 정보가 없습니다.", file=sys.stderr)
        return 1

    env = dict(
        os.environ,
        interface=tx_iface,
        WPS_BSSID=target_bssid,
        WPS_CHANNEL=str(channel),
        WPS_PIXIE="1" if pixie else "0",
        WPS_DELAY="0",
        essid=essid,
        WFSAT_SESSION_ID=state.get("id", "cli_wps"),
        WFSAT_LOG_DIR=str(_log_root()),
    )
    if pin:
        env["WPS_PIN"] = str(pin)
    mode_txt = f"유효 PIN 검증 ({pin})" if pin else ("Pixie Dust" if pixie else "온라인 PIN 반복 시도")
    print(f"[*] WPS 실습 실행 ({mode_txt}): {tx_iface} → {essid} ({target_bssid}, CH={channel})")
    print("    (실습만 중지하려면 Ctrl+C — 가상 WPS AP·캡처·대시보드는 계속 유지됩니다)", flush=True)
    proc = subprocess.Popen(
        ["bash", "wps/et_wps_attack.sh"],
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
        print("\n[*] WPS 실습 프로세스 중지 중...", flush=True)
        _stop_proc(proc, timeout=8)
        print("[+] 중지 완료. 가상 WPS AP와 대시보드 캡처는 유지됩니다.")


def run_cli_lock():
    """Apply WPS AP Setup Lockout defense on the running CLI virtual WPS AP via hostapd_cli."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        print("[!] Root 권한이 필요합니다. sudo로 실행하세요.", file=sys.stderr)
        return 1
    state_path = _lab_state_path()
    if not state_path.is_file():
        print("[!] 실행 중인 가상 WPS 실습망(lab_state.json)이 없습니다.", file=sys.stderr)
        return 1
    state = json.loads(state_path.read_text(encoding="utf-8"))
    ctrl_dir = state.get("ctrl_dir")
    if not ctrl_dir or not shutil.which("hostapd_cli"):
        print("[!] hostapd_cli 또는 제어 소켓을 찾을 수 없습니다.", file=sys.stderr)
        return 1
    res = _run(["hostapd_cli", "-p", ctrl_dir, "wps_ap_pin", "disable"], check=False)
    if res.returncode != 0:
        print(f"[!] WPS 잠금 명령 실패: {res.stderr.strip() or res.stdout.strip()}", file=sys.stderr)
        return 1
    state["wps_locked"] = True
    try:
        tmp = state_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.chmod(0o644)
        tmp.replace(state_path)
    except OSError:
        pass
    print("[+] 가상 WPS AP에 WPS PIN 비활성화/잠금을 적용했습니다.")
    return 0


def print_status():
    state_path = _lab_state_path()
    if state_path.is_file():
        print(state_path.read_text(encoding="utf-8"))
    else:
        print("실행 중인 가상 WPS 랩 상태 파일(lab_state.json)이 없습니다.")
    radios = list_hwsim_radios()
    print(f"호스트 mac80211_hwsim 라디오: {len(radios)}개")
    for r in radios:
        print(f"  - {r['name']} ({r['phy']}, {r['mac']}, mode={r['mode']})")


def cleanup_lab(*, unload_hwsim=False):
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        print("[!] Root 권한이 필요합니다.", file=sys.stderr)
        return 1
    state_path = _lab_state_path()
    if state_path.exists():
        try:
            state_path.unlink()
        except OSError:
            pass
    if unload_hwsim and Path("/sys/module/mac80211_hwsim").exists():
        res = _run(["modprobe", "-r", "mac80211_hwsim"], check=False)
        if res.returncode != 0:
            print(f"[!] mac80211_hwsim 언로드 실패: {res.stderr.strip()}", file=sys.stderr)
            return 1
        print("[+] mac80211_hwsim 언로드 완료")
    print("[+] 가상 WPS 실습 상태 정리 완료")
    return 0


def main():
    parser = argparse.ArgumentParser(description="WFSAT isolated WPS virtual wireless lab")
    parser.add_argument("--channel", type=int, default=DEFAULT_CHANNEL, help="2.4GHz channel (1-11)")
    parser.add_argument("--essid", default=DEFAULT_ESSID, help="Virtual WPS AP SSID")
    parser.add_argument("--pin", default=DEFAULT_LAB_PIN, help="Virtual WPS AP 8-digit PIN")
    parser.add_argument("--attack", action="store_true", help="Run WPS PIN lab exercise against active virtual AP")
    parser.add_argument("--pixie", action="store_true", help="Use Pixie Dust mode (-K 1) with --attack")
    parser.add_argument("--pin-test", action="store_true", help="Run controlled valid PIN check to observe M1-M8 / WSC_DONE")
    parser.add_argument("--lock", action="store_true", help="Disable/lock WPS PIN on the active virtual AP")
    parser.add_argument("--status", action="store_true", help="Show active virtual WPS lab status")
    parser.add_argument("--cleanup", action="store_true", help="Clean up stale lab state")
    parser.add_argument("--unload-hwsim", action="store_true", help="Unload mac80211_hwsim with --cleanup")
    args = parser.parse_args()

    if args.status:
        print_status()
        return 0
    if args.cleanup:
        return cleanup_lab(unload_hwsim=args.unload_hwsim)
    if args.lock:
        return run_cli_lock()
    if args.pin_test:
        state_path = _lab_state_path()
        if not state_path.is_file():
            print("[!] 실행 중인 가상 WPS 실습망(lab_state.json)이 없습니다.", file=sys.stderr)
            return 1
        state = json.loads(state_path.read_text(encoding="utf-8"))
        roles = state.get("roles") or {}
        tx_iface = roles.get("transmitter", {}).get("name")
        target_bssid = roles.get("target_ap", {}).get("mac")
        pin = state.get("lab_pin") or args.pin
        if not tx_iface or not target_bssid:
            print("[!] lab_state.json에 transmitter 또는 target_ap 정보가 없습니다.", file=sys.stderr)
            return 1
        if shutil.which("wpa_supplicant") and shutil.which("wpa_cli"):
            print(f"[*] 표준 WPS PIN 등록 검증 실행 (wpa_cli wps_reg): {tx_iface} → {target_bssid} (PIN={pin})")
            lab = WpsVirtualLab(channel=int(state.get("channel") or args.channel), ap_pin=pin)
            wd = _log_root() / "practice" / state.get("id", "cli_wps") / "private" / "cli_pin_test"
            lab.run_pin_enrollment(tx_iface, wd, target_bssid=target_bssid, pin=pin)
            time.sleep(8.0)
            print("[+] 검증 완료. 대시보드 실습 탭에서 M1–M8 / WSC_DONE 또는 잠금 차단 여부를 확인하세요.")
            return 0
        return run_cli_exercise(pixie=False, pin=pin)
    if args.attack:
        return run_cli_exercise(pixie=args.pixie)

    monitor = WpsCliMonitor(channel=args.channel, essid=args.essid, ap_pin=args.pin)

    def _stop(*_):
        monitor.stopping = True

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGHUP, _stop)
    return monitor.run()


if __name__ == "__main__":
    sys.exit(main())
