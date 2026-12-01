"""Create a standalone, isolated IPv4 lab on Linux."""

import argparse
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time


DEFAULT_PREFIX = "wfsat"
PREFIX_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
CLIENT_IP = "192.0.2.2"
ATTACKER_IP = "192.0.2.3"
CLIENT_GATEWAY = "192.0.2.1"
CLIENT_SUBNET = "192.0.2.0/24"
SERVER_IP = "198.51.100.2"
SERVER_GATEWAY = "198.51.100.1"
SERVER_SUBNET = "198.51.100.0/24"


def run(*args):
    # Let each configuration command finish even if the terminal sends Ctrl+C.
    try:
        result = subprocess.run(
            args, check=True, capture_output=True, text=True,
            timeout=10, start_new_session=True,
        )
    except subprocess.CalledProcessError as exc:
        detail = exc.stderr.strip() or f"종료 코드 {exc.returncode}"
        raise RuntimeError(f"{' '.join(args)}: {detail}") from exc
    return result.stdout


def existing_namespaces():
    output = run("ip", "netns", "list")
    return {line.split()[0] for line in output.splitlines() if line.strip()}


class ArpNetwork:
    def __init__(self, prefix=DEFAULT_PREFIX):
        if not PREFIX_RE.fullmatch(prefix):
            raise ValueError("접두사는 영문·숫자·'-'·'_'만 사용해 1~32자로 지정하세요.")
        self.prefix = prefix
        self.client = f"{prefix}-client"
        self.attacker = f"{prefix}-attacker"
        self.gateway = f"{prefix}-gateway"
        self.server = f"{prefix}-server"
        self.roles = {
            "client": self.client,
            "attacker": self.attacker,
            "gateway": self.gateway,
            "server": self.server,
        }
        self.created = []

    @property
    def names(self):
        return (self.client, self.attacker, self.gateway, self.server)

    @property
    def prefix_arg(self):
        return "" if self.prefix == DEFAULT_PREFIX else f" --prefix {self.prefix}"

    def create(self):
        existing = existing_namespaces()
        conflicts = [name for name in self.names if name in existing]
        if conflicts:
            raise RuntimeError(
                f"이미 존재하는 네임스페이스가 있습니다: {', '.join(conflicts)}\n"
                "실행 중인 실습망이 없다면 "
                f"'sudo python3 -m practice.arp_network{self.prefix_arg} --cleanup'"
                "으로 정리 후 다시 실행하세요."
            )

        for name in self.names:
            run("ip", "netns", "add", name)
            self.created.append(name)
            run("ip", "-n", name, "link", "set", "lo", "up")

        # Bridge client and attacker onto one shared L2 segment inside the gateway netns.
        run("ip", "-n", self.gateway, "link", "add", "br-lan", "type", "bridge", "stp_state", "0")

        # Both ends are created inside the lab; neither is attached to the uplink.
        run("ip", "link", "add", "client0", "netns", self.client,
            "type", "veth", "peer", "name", "cl-br", "netns", self.gateway)
        run("ip", "link", "add", "atk0", "netns", self.attacker,
            "type", "veth", "peer", "name", "atk-br", "netns", self.gateway)
        run("ip", "link", "add", "server0", "netns", self.server,
            "type", "veth", "peer", "name", "server-lan0", "netns", self.gateway)

        for port in ("cl-br", "atk-br"):
            run("ip", "-n", self.gateway, "link", "set", port, "master", "br-lan")
            run("ip", "-n", self.gateway, "link", "set", port, "up")

        for namespace, interface, address in (
            (self.client, "client0", CLIENT_IP),
            (self.attacker, "atk0", ATTACKER_IP),
            (self.gateway, "br-lan", CLIENT_GATEWAY),
            (self.gateway, "server-lan0", SERVER_GATEWAY),
            (self.server, "server0", SERVER_IP),
        ):
            run("ip", "-n", namespace, "-4", "addr", "add", f"{address}/24", "dev", interface)
            run("ip", "-n", namespace, "link", "set", interface, "up")

        run("ip", "-n", self.client, "-4", "route", "add", SERVER_SUBNET,
            "via", CLIENT_GATEWAY, "dev", "client0")
        run("ip", "-n", self.attacker, "-4", "route", "add", SERVER_SUBNET,
            "via", CLIENT_GATEWAY, "dev", "atk0")
        run("ip", "-n", self.server, "-4", "route", "add", CLIENT_SUBNET,
            "via", SERVER_GATEWAY, "dev", "server0")
        run("ip", "netns", "exec", self.gateway, "sysctl", "-q", "-w", "net.ipv4.ip_forward=1")
        # Prevent one-arm MITM forwarding on atk0 from emitting spurious ICMP Redirects.
        run("ip", "netns", "exec", self.attacker, "sysctl", "-q", "-w",
            "net.ipv4.conf.all.send_redirects=0")
        run("ip", "netns", "exec", self.attacker, "sysctl", "-q", "-w",
            "net.ipv4.conf.atk0.send_redirects=0")

    def close(self):
        errors = []
        for name in reversed(self.created.copy()):
            try:
                run("ip", "netns", "delete", name)
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                errors.append(f"{name} 정리 실패: {exc}")
            else:
                self.created.remove(name)
        return errors

    def cleanup_existing(self):
        existing = existing_namespaces()
        removed = []
        errors = []
        for name in reversed(self.names):
            if name not in existing:
                continue
            try:
                run("ip", "netns", "delete", name)
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                errors.append(f"{name} 정리 실패: {exc}")
            else:
                removed.append(name)
        return removed, errors


def run_attack(network):
    if network.attacker not in existing_namespaces():
        print(
            f"공격자 네임스페이스({network.attacker})가 없습니다.\n"
            f"먼저 다른 터미널에서 'sudo python3 -m practice.arp_network{network.prefix_arg}'를 실행하세요.",
            file=sys.stderr,
        )
        return 1
    script = Path(__file__).resolve().parents[1] / "arp_spoofing" / "et_arp_spoof.sh"
    if not script.is_file():
        print(f"공격 스크립트를 찾을 수 없습니다: {script}", file=sys.stderr)
        return 1
    env = dict(
        os.environ,
        ARP_IFACE=os.environ.get("ARP_IFACE") or "atk0",
        ARP_GATEWAY=os.environ.get("ARP_GATEWAY") or CLIENT_GATEWAY,
        ARP_TARGET=os.environ.get("ARP_TARGET") or CLIENT_IP,
    )
    os.execvpe("ip", ["ip", "netns", "exec", network.attacker, "bash", str(script)], env)


def show_status(network):
    existing = existing_namespaces()
    missing = [name for name in network.names if name not in existing]
    if missing:
        print(
            f"실습망 네임스페이스가 없습니다: {', '.join(missing)}\n"
            f"먼저 다른 터미널에서 'sudo python3 -m practice.arp_network{network.prefix_arg}'를 실행하세요.",
            file=sys.stderr,
        )
        return 1
    print("[인터페이스 MAC]")
    for label, ns, iface in (
        ("단말      ", network.client, "client0"),
        ("공격자    ", network.attacker, "atk0"),
        ("게이트웨이", network.gateway, "br-lan"),
    ):
        line = run("ip", "-n", ns, "-br", "link", "show", "dev", iface).strip()
        print(f"  {label}  {line}")
    print("\n[단말 ARP 캐시 (client0)]")
    client_arp = run("ip", "-n", network.client, "-4", "neigh", "show", "dev", "client0").strip()
    for line in (client_arp.splitlines() or ["(비어 있음)"]):
        print(f"  {line}")
    print("\n[게이트웨이 ARP 캐시 (br-lan)]")
    gw_arp = run("ip", "-n", network.gateway, "-4", "neigh", "show", "dev", "br-lan").strip()
    for line in (gw_arp.splitlines() or ["(비어 있음)"]):
        print(f"  {line}")
    return 0


def open_shell(network, role):
    target = network.roles[role]
    if target not in existing_namespaces():
        print(
            f"네임스페이스({target})가 없습니다.\n"
            f"먼저 다른 터미널에서 'sudo python3 -m practice.arp_network{network.prefix_arg}'를 실행하세요.",
            file=sys.stderr,
        )
        return 1
    shell = os.environ.get("SHELL") or shutil.which("bash") or "/bin/sh"
    os.execvp("ip", ["ip", "netns", "exec", target, shell])


def main():
    parser = argparse.ArgumentParser(description="Kali VM 내부에 격리된 IPv4 실습망을 준비합니다.")
    parser.add_argument(
        "--prefix",
        default=DEFAULT_PREFIX,
        help=f"네임스페이스 접두사 (기본값: {DEFAULT_PREFIX})",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--attack", action="store_true", help="공격자 네임스페이스에서 et_arp_spoof.sh 실행")
    mode.add_argument("--status", action="store_true", help="단말·공격자·게이트웨이 MAC과 ARP 캐시 출력")
    mode.add_argument(
        "--shell",
        choices=("client", "attacker", "gateway", "server"),
        help="지정한 역할의 네임스페이스 셸 진입",
    )
    mode.add_argument("--cleanup", action="store_true", help="남아 있는 실습망 네임스페이스 정리")
    args = parser.parse_args()

    if sys.platform != "linux" or os.geteuid() != 0:
        parser.exit(1, "Linux에서 root 권한으로 실행하세요.\n")
    for binary in ("ip", "sysctl"):
        if not shutil.which(binary):
            parser.exit(1, f"필수 명령을 찾을 수 없습니다: {binary}\n")

    try:
        network = ArpNetwork(prefix=args.prefix)
    except ValueError as exc:
        parser.exit(2, f"{exc}\n")

    if args.cleanup or args.attack or args.status or args.shell:
        try:
            if args.cleanup:
                removed, errors = network.cleanup_existing()
                for error in errors:
                    print(error, file=sys.stderr)
                if errors:
                    return 1
                if removed:
                    print(f"실습망 정리 완료 ({', '.join(removed)})")
                else:
                    print("정리할 네임스페이스가 없습니다.")
                return 0
            if args.attack:
                return run_attack(network)
            if args.status:
                return show_status(network)
            return open_shell(network, args.shell)
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            print(exc, file=sys.stderr)
            return 1

    stopping = False

    def request_stop(*_):
        nonlocal stopping
        stopping = True

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, request_stop)

    errors = []
    try:
        network.create()
        if not stopping:
            print(
                "격리 실습망 준비 완료\n"
                f"  단말       {network.client}  client0 {CLIENT_IP}/24\n"
                f"  공격자     {network.attacker}  atk0 {ATTACKER_IP}/24\n"
                f"  게이트웨이 {network.gateway}  br-lan {CLIENT_GATEWAY}/24 (cl-br, atk-br)"
                f"  server-lan0 {SERVER_GATEWAY}/24\n"
                f"  서버       {network.server}  server0 {SERVER_IP}/24\n"
                "\n자주 쓰는 명령:\n"
                f"  공격 실행  sudo python3 -m practice.arp_network{network.prefix_arg} --attack\n"
                f"  ARP 확인   sudo python3 -m practice.arp_network{network.prefix_arg} --status\n"
                f"  셸 진입    sudo python3 -m practice.arp_network{network.prefix_arg} --shell client\n"
                "이 터미널에서 Ctrl+C를 누르면 실습망을 정리합니다.",
                flush=True,
            )
        while not stopping:
            time.sleep(0.25)
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        errors.append(str(exc))
    finally:
        errors.extend(network.close())

    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        return 1
    print("실습망 정리 완료")
    return 0


if __name__ == "__main__":
    sys.exit(main())
