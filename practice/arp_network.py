"""Create a standalone, isolated IPv4 lab on Linux."""

import argparse
import os
import shutil
import signal
import subprocess
import sys
import time
from uuid import uuid4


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
        subprocess.run(args, check=True, capture_output=True, text=True,
                       timeout=10, start_new_session=True)
    except subprocess.CalledProcessError as exc:
        detail = exc.stderr.strip() or f"종료 코드 {exc.returncode}"
        raise RuntimeError(f"{' '.join(args)}: {detail}") from exc


class ArpNetwork:
    def __init__(self):
        prefix = f"wfsat-{uuid4().hex[:12]}"
        self.client = f"{prefix}-client"
        self.attacker = f"{prefix}-attacker"
        self.gateway = f"{prefix}-gateway"
        self.server = f"{prefix}-server"
        self.created = []

    def create(self):
        for name in (self.client, self.attacker, self.gateway, self.server):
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


def main():
    parser = argparse.ArgumentParser(description="Kali VM 내부에 격리된 IPv4 실습망을 준비합니다.")
    parser.parse_args()
    if sys.platform != "linux" or os.geteuid() != 0:
        parser.exit(1, "Linux에서 root 권한으로 실행하세요.\n")
    for binary in ("ip", "sysctl"):
        if not shutil.which(binary):
            parser.exit(1, f"필수 명령을 찾을 수 없습니다: {binary}\n")

    stopping = False

    def request_stop(*_):
        nonlocal stopping
        stopping = True

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, request_stop)

    network = ArpNetwork()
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
                "\nARP 스푸핑 실행 예:\n"
                f"  sudo ip netns exec {network.attacker} env"
                f" ARP_IFACE=atk0 ARP_GATEWAY={CLIENT_GATEWAY} ARP_TARGET={CLIENT_IP}"
                " bash arp_spoofing/et_arp_spoof.sh\n"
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
