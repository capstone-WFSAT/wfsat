"""Per-session role allocation; no renaming, global service kills or module reloads."""
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import shutil
import subprocess


def natural(value):
    return [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", value)]


@dataclass
class Device:
    name: str
    phy: str
    path: str
    ifindex: int
    mac: str
    mode: str
    managed: str = ""
    up: bool = False
    addresses: list = None
    frequency: int | None = None
    supported: tuple = ()


class Linux:
    def run(self, *args, check=True):
        result = subprocess.run(args, capture_output=True, text=True, timeout=15)
        if check and result.returncode:
            raise RuntimeError(f"{' '.join(args)}: {result.stderr.strip() or result.stdout.strip()}")
        return result.stdout.strip()

    def uplinks(self):
        return {r["dev"] for r in json.loads(self.run("ip", "-j", "route", "show", "default")) if "dev" in r}

    def devices(self):
        phy, current, items = "", None, []
        for line in self.run("iw", "dev").splitlines():
            line = line.strip()
            if line.startswith("phy#"):
                phy = "phy" + line[4:]
            elif line.startswith("Interface "):
                current = {"name": line.split()[1], "phy": phy}
                items.append(current)
            elif current is not None and line.startswith("type "):
                current["mode"] = line.split()[1]
            elif current is not None and line.startswith("channel "):
                match = re.search(r"\((\d+) MHz\)", line)
                if match:
                    current["frequency"] = int(match.group(1))
        devices = []
        capabilities = {}
        for item in items:
            name = item["name"]
            base = Path("/sys/class/net") / name
            link = json.loads(self.run("ip", "-j", "addr", "show", "dev", name))[0]
            managed = self.run("nmcli", "-g", "GENERAL.NM-MANAGED", "dev", "show", name, check=False) if shutil.which("nmcli") else ""
            if item["phy"] not in capabilities:
                info = self.run("iw", "phy", item["phy"], "info")
                capabilities[item["phy"]] = tuple(re.findall(r"^\s+\* (AP|monitor|managed)$", info, re.M))
            devices.append(Device(name, item["phy"], str((base / "device").resolve()),
                                  int((base / "ifindex").read_text()), (base / "address").read_text().strip(),
                                  item.get("mode", "unknown"), managed, "UP" in link.get("flags", []),
                                  link.get("addr_info", []), item.get("frequency"), capabilities[item["phy"]]))
        return devices

    def same_device(self, device):
        base = Path("/sys/class/net") / device.name
        try:
            return (base / "device").resolve().as_posix() == Path(device.path).as_posix() and int((base / "ifindex").read_text()) == device.ifindex
        except (OSError, ValueError):
            return False


class DevicePool:
    def __init__(self, hardware=None):
        self.hw = hardware or Linux()
        self.roles = {}
        self.changed = []

    def allocate(self, roles, only_names=None):
        devices = sorted(self.hw.devices(), key=lambda d: natural(d.name))
        uplinks = self.hw.uplinks()
        excluded_phy = {d.phy for d in devices if d.name in uplinks}
        counts = {d.phy: sum(x.phy == d.phy for x in devices) for d in devices}
        candidates = [d for d in devices if d.phy not in excluded_phy and d.mode in ("managed", "monitor") and counts[d.phy] == 1
                      and not any(a.get("scope") == "global" for a in d.addresses or [])]
        if only_names is not None:
            by_name = {d.name: d for d in candidates}
            candidates = [by_name[name] for name in only_names if name in by_name]
        if len(candidates) < len(roles):
            raise RuntimeError(f"독립된 유휴 무선 장치 {len(roles)}개가 필요합니다. 사용 가능 {len(candidates)}개. 실행 중 AP·연결된 장치·가상 인터페이스·업링크는 제외됩니다. 기존 실습을 먼저 종료하세요.")
        self.roles = dict(zip(roles, candidates))
        for role, device in self.roles.items():
            needed = "AP" if role in ("normal_ap", "fake_ap") else "monitor" if role in ("radio", "transmitter") else None
            if needed and device.supported and needed not in device.supported:
                raise RuntimeError(f"{device.name}: {role}에 필요한 {needed} 모드 미지원")
        return self.roles

    def verify(self):
        for role, device in self.roles.items():
            if not self.hw.same_device(device):
                raise RuntimeError(f"장치 분리/교체 감지: {role} ({device.name}). 자동 재배정하지 않습니다.")

    def prepare(self, role, mode="managed", channel=6):
        self.verify()
        device = self.roles[role]
        if device not in self.changed:
            self.changed.append(device)  # includes partial preparation failures
        if shutil.which("nmcli"):
            self.hw.run("nmcli", "dev", "set", device.name, "managed", "no")
        # Let NM release only this device's supplicant interface, not the process.
        import time
        for _ in range(50):
            if not (Path("/run/wpa_supplicant") / device.name).exists():
                break
            time.sleep(.1)
        else:
            raise RuntimeError(f"{device.name}: supplicant 인터페이스 해제 대기 시간 초과")
        self.hw.run("ip", "link", "set", device.name, "down")
        self.hw.run("iw", "dev", device.name, "set", "type", mode)
        self.hw.run("ip", "link", "set", device.name, "up")
        if mode == "monitor":
            self.hw.run("iw", "dev", device.name, "set", "channel", str(channel))

    def restore(self):
        failures = []
        for device in reversed(self.changed):
            try:
                if not self.hw.same_device(device):
                    raise RuntimeError("장치가 사라졌거나 교체됨")
                self.hw.run("ip", "link", "set", device.name, "down")
                self.hw.run("ip", "addr", "flush", "dev", device.name)
                self.hw.run("iw", "dev", device.name, "set", "type", device.mode)
                # Only allocated idle devices; restore their original addresses.
                for addr in device.addresses or []:
                    self.hw.run("ip", "addr", "add", f"{addr['local']}/{addr['prefixlen']}", "dev", device.name)
                if device.up:
                    self.hw.run("ip", "link", "set", device.name, "up")
                if device.up and device.mode == "monitor" and device.frequency:
                    self.hw.run("iw", "dev", device.name, "set", "freq", str(device.frequency))
                if device.managed and shutil.which("nmcli"):
                    self.hw.run("nmcli", "dev", "set", device.name, "managed", device.managed)
            except (RuntimeError, OSError) as exc:
                failures.append(f"{device.name}: {exc}")
        return failures

    def describe(self):
        return [{"slot": index, "role": role, **asdict(device)}
                for index, (role, device) in enumerate(self.roles.items())]
