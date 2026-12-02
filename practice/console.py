"""Dedicated live console window for WFSAT practice sessions.

Launched automatically in a new terminal window when `session start` runs from
the dashboard (separate from bridge.py's HTTP access log terminal), or invoked
manually in any Kali terminal:

    python3 -m practice.console                     # attach to latest session
    python3 -m practice.console <session_dir>       # attach to a specific session

Closing the console window never stops the running practice session.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

try:
    import pwd
except ImportError:  # Windows unit tests
    pwd = None

ROOT = Path(__file__).resolve().parents[1]

TERMINAL_ORDER_DESKTOP = (
    "qterminal",
    "xfce4-terminal",
    "gnome-terminal",
    "konsole",
    "mate-terminal",
    "lxterminal",
    "kitty",
    "alacritty",
    "x-terminal-emulator",
)
TERMINAL_ORDER_ROOT = (
    "qterminal",
    "xfce4-terminal",
    "gnome-terminal",
    "konsole",
    "mate-terminal",
    "lxterminal",
    "x-terminal-emulator",
)


def _pid_alive(pid):
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _is_root():
    geteuid = getattr(os, "geteuid", None)
    return geteuid is not None and geteuid() == 0


def resolve_gui_env(base_env=None):
    """Build GUI environment variables for spawning a terminal window on Linux."""
    env = dict(os.environ if base_env is None else base_env)
    sudo_user = env.get("SUDO_USER", "").strip()

    if not env.get("DISPLAY") and not env.get("WAYLAND_DISPLAY"):
        if Path("/tmp/.X11-unix/X0").exists():
            env["DISPLAY"] = ":0"

    if sudo_user and sudo_user != "root" and pwd is not None:
        try:
            pw = pwd.getpwnam(sudo_user)
            if not env.get("XAUTHORITY"):
                cand = Path(pw.pw_dir) / ".Xauthority"
                if cand.is_file():
                    env["XAUTHORITY"] = str(cand)
            if not env.get("XDG_RUNTIME_DIR"):
                runtime_dir = Path(f"/run/user/{pw.pw_uid}")
                if runtime_dir.is_dir():
                    env["XDG_RUNTIME_DIR"] = str(runtime_dir)
            if not env.get("DBUS_SESSION_BUS_ADDRESS") and env.get("XDG_RUNTIME_DIR"):
                bus = Path(env["XDG_RUNTIME_DIR"]) / "bus"
                if bus.exists():
                    env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus}"
        except KeyError:
            pass

    has_gui = bool(env.get("DISPLAY") or env.get("WAYLAND_DISPLAY"))
    return env, has_gui


def build_terminal_argv(session_dir, *, scenario="", worker_pid=None,
                        terminal_override=None, which=shutil.which,
                        python_exe=None, as_root=None, sudo_user=""):
    """Return (terminal_name, argv) for opening a new terminal window, or (None, None)."""
    py = python_exe or sys.executable or "python3"
    title = f"WFSAT Session - {scenario}" if scenario else "WFSAT Session Console"
    script_path = str(Path(__file__).resolve())
    viewer = [py, "-u", script_path, str(Path(session_dir).resolve())]
    if scenario:
        viewer.extend(["--scenario", str(scenario)])
    if worker_pid:
        viewer.extend(["--worker-pid", str(worker_pid)])

    root_now = _is_root() if as_root is None else bool(as_root)
    drop_to_user = bool(root_now and sudo_user and sudo_user != "root" and which("sudo"))

    candidates = []
    if terminal_override:
        ov = terminal_override.strip()
        if Path(ov).name != "xterm":
            candidates.append(ov)
    order = TERMINAL_ORDER_DESKTOP if (not root_now or drop_to_user) else TERMINAL_ORDER_ROOT
    for term in order:
        if term not in candidates:
            candidates.append(term)

    chosen = None
    for term in candidates:
        if not term:
            continue
        resolved = which(term)
        if not resolved:
            continue
        # xterm은 사용하지 않는다 (x-terminal-emulator 심볼릭 링크가 xterm을 가리키는 경우도 제외).
        try:
            real_name = Path(resolved).resolve().name
        except OSError:
            real_name = Path(resolved).name
        if real_name == "xterm" or Path(term).name == "xterm":
            continue
        chosen = term
        break
    if not chosen:
        return None, None

    name = Path(chosen).name
    if name == "xfce4-terminal":
        cmd = [chosen, "--disable-server", "--window", "--title", title, "--geometry=112x32+80+60", "-x", *viewer]
    elif name == "gnome-terminal":
        cmd = [chosen, "--window", f"--title={title}", "--", *viewer]
    elif name == "konsole":
        cmd = [chosen, "-e", *viewer]
    elif name == "mate-terminal":
        cmd = [chosen, "--disable-factory", "--window", "--title", title, "-x", *viewer]
    elif name == "lxterminal":
        cmd = [chosen, "-t", title, "-e", *viewer]
    elif name == "kitty":
        cmd = [chosen, "--title", title, *viewer]
    elif name == "alacritty":
        cmd = [chosen, "-t", title, "-e", *viewer]
    elif name == "qterminal":
        cmd = [chosen, "-e", *viewer]
    else:
        cmd = [chosen, "-e", *viewer]

    if drop_to_user:
        preserve = "DISPLAY,XAUTHORITY,WAYLAND_DISPLAY,XDG_RUNTIME_DIR,DBUS_SESSION_BUS_ADDRESS,WFSAT_LOG_DIR"
        cmd = ["sudo", "-u", sudo_user, f"--preserve-env={preserve}", "--", *cmd]

    return name, cmd


def open_session_terminal(session_dir, *, scenario="", worker_pid=None, cwd=ROOT):
    """Launch a new desktop terminal window following session progress.

    Returns (terminal_name, proc, note). Never raises on headless environments.
    """
    enabled = os.environ.get("WFSAT_SESSION_CONSOLE", "1").strip().lower()
    if enabled in ("0", "false", "no", "off"):
        return None, None, "WFSAT_SESSION_CONSOLE=0 으로 새 콘솔 창 비활성화됨"

    env, has_gui = resolve_gui_env()
    if not has_gui:
        return None, None, "GUI DISPLAY 없음 (헤드리스/SSH 환경)"

    sudo_user = env.get("SUDO_USER", "").strip()
    term_override = os.environ.get("WFSAT_TERMINAL", "").strip() or None
    term_name, argv = build_terminal_argv(
        session_dir,
        scenario=scenario,
        worker_pid=worker_pid,
        terminal_override=term_override,
        sudo_user=sudo_user,
    )
    if not argv:
        return None, None, "사용 가능한 터미널 에뮬레이터 없음 (qterminal/xfce4-terminal/gnome-terminal/konsole 설치 필요 · xterm 미사용)"

    err_log = Path(session_dir) / "console-window.log"
    try:
        with err_log.open("ab") as fh:
            proc = subprocess.Popen(
                argv,
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=fh,
                stderr=fh,
                start_new_session=True,
            )
        try:
            err_log.chmod(0o644)
        except OSError:
            pass
        return term_name, proc, f"{term_name} 새 창 실행 (PID {proc.pid})"
    except OSError as exc:
        return None, None, f"터미널 창 실행 실패 ({term_name}): {exc}"


def _read_session_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None


def _colorize(line, use_color):
    if not use_color:
        return line
    if "[ERROR]" in line or "[ATTACK]" in line:
        return f"\033[91m{line}\033[0m"
    if "[WARN]" in line:
        return f"\033[93m{line}\033[0m"
    if "[OK]" in line or "[DEFENSE]" in line:
        return f"\033[92m{line}\033[0m"
    if "[CMD]" in line or "[STATUS]" in line:
        return f"\033[96m{line}\033[0m"
    return line


def _format_evil_defense_line(data):
    if data.get("scenario") != "evil-twin":
        return None
    ev = data.get("evidence") or {}
    d = ev.get("defense") or {}
    pmf_cfg = bool(d.get("pmf_required"))
    obs_pmf = d.get("observed_pmf_required")
    wpa3_cfg = bool(d.get("wpa3_enabled"))
    obs_wpa3 = bool(d.get("observed_wpa3_sae"))
    akm = d.get("observed_akm_label") or "—"
    open_blk = bool(d.get("open_roam_blocked"))
    deauth_res = bool(d.get("deauth_resisted"))
    roam_res = bool(d.get("open_roam_resisted"))
    post_deauth = int(d.get("post_defense_unprotected_deauth_count") or 0)
    total_deauth = int(d.get("unprotected_deauth_count") or 0)
    post_data = int(d.get("post_defense_normal_data_count") or 0)
    cur_bssid = d.get("victim_current_bssid") or ""
    on_normal = bool(d.get("victim_on_normal_ap"))
    on_fake = bool(d.get("victim_on_fake_ap"))

    if obs_pmf is True:
        pmf_txt = "MFPR=1(패킷확인)"
    elif pmf_cfg:
        pmf_txt = "적용중(Beacon대기)"
    else:
        pmf_txt = "미적용(MFPR=0)"

    if obs_wpa3 or wpa3_cfg:
        pmf_txt = f"WPA3-SAE+{pmf_txt}"

    roam_txt = "차단" if open_blk else "허용"
    if on_fake:
        path_txt = f"가짜AP이동!({cur_bssid})"
    elif on_normal:
        path_txt = f"정상AP유지({cur_bssid})"
    elif ev.get("victim"):
        path_txt = "재연결/데이터대기"
    else:
        path_txt = "단말대기"

    if deauth_res and roam_res:
        verdict = "방어 정상 작동 (Deauth+Open로밍 차단 확인)"
    elif deauth_res:
        verdict = "방어 정상 작동 (Deauth 차단 확인)"
    elif roam_res:
        verdict = "방어 정상 작동 (Open 로밍 차단 확인)"
    elif on_fake:
        verdict = "위험 (피해자가 가짜 AP로 이동함)"
    elif (obs_pmf is True or open_blk) and data.get("attack_status") in ("starting", "running"):
        verdict = "방어 동작 중 (차단 패킷 검증 대기)"
    elif obs_pmf is True or pmf_cfg or open_blk:
        verdict = "방어 적용됨 (공격 실행 시 효과 검증)"
    elif total_deauth > 0:
        verdict = "취약 (방어 미적용 · 비보호 Deauth 노출)"
    else:
        verdict = "방어 미적용 (기본 WPA2-PSK)"

    deauth_stat = f"방어후Deauth={post_deauth}건/정상Data={post_data}건" if (pmf_cfg or obs_pmf is True) else f"비보호Deauth={total_deauth}건"
    return f"판정={verdict} | PMF={pmf_txt} | AKM={akm} | Open로밍={roam_txt} | 단말경로={path_txt} | {deauth_stat}"


def _format_status_line(data):
    status = data.get("status") or "preparing"
    attack = data.get("attack_status") or "idle"
    mode = "가상랩" if data.get("virtual") else ("격리netns" if data.get("scenario") == "arp-spoofing" else "실기")
    ev = data.get("evidence") or {}
    base = "확보" if ev.get("baseline") else "대기"
    cap = data.get("capture") or {}
    cap_parts = [f"{k}:{v.get('status', '?')}({v.get('count', 0)})" for k, v in cap.items()]
    cap_txt = ", ".join(cap_parts) if cap_parts else "대기"
    return f"status={status} | attack={attack} | mode={mode} | baseline={base} | capture=[{cap_txt}]"


def _find_latest_session_dir():
    log_root = Path(os.environ.get("WFSAT_LOG_DIR", "/tmp/et_logs"))
    practice_dir = log_root / "practice"
    if not practice_dir.is_dir():
        return None
    dirs = sorted(
        (p for p in practice_dir.glob("session_*") if p.is_dir()),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    return dirs[0] if dirs else None


def follow_session(session_dir, *, scenario="", worker_pid=None, wait_on_exit=True):
    session_path = Path(session_dir)
    worker_log = session_path / "worker.log"
    session_json = session_path / "session.json"
    use_color = bool(getattr(sys.stdout, "isatty", lambda: False)())

    print("=" * 72)
    print("  WFSAT 실습 세션 실시간 콘솔")
    print("=" * 72)
    print(f"  세션 ID  : {session_path.name}")
    if scenario:
        print(f"  시나리오 : {scenario}")
    print(f"  경로     : {session_path}")
    print("  안내     : 이 창을 닫아도 실습 세션은 계속 실행됩니다.")
    print("             공격·방어·종료 제어는 대시보드에서 진행하세요.")
    print("-" * 72, flush=True)

    offset = 0
    last_state_sig = None
    last_status_emit = 0.0
    final_data = None
    missing_ticks = 0

    def drain_worker_log():
        nonlocal offset
        if not worker_log.is_file():
            return
        try:
            with worker_log.open("rb") as fh:
                fh.seek(offset)
                chunk = fh.read()
                offset = fh.tell()
            if chunk:
                text = chunk.decode("utf-8", "replace")
                for line in text.splitlines():
                    print(_colorize(line, use_color), flush=True)
        except OSError:
            pass

    try:
        while True:
            drain_worker_log()
            data = _read_session_json(session_json)
            now_mono = time.monotonic()

            if isinstance(data, dict):
                final_data = data
                ev = data.get("evidence") or {}
                d = ev.get("defense") or {}
                sig = (
                    data.get("status"),
                    data.get("attack_status"),
                    bool(ev.get("baseline")),
                    len(data.get("roles") or []),
                    tuple(sorted((k, v.get("status")) for k, v in (data.get("capture") or {}).items())),
                    bool(d.get("pmf_required")),
                    d.get("observed_pmf_required"),
                    bool(d.get("wpa3_enabled")),
                    bool(d.get("observed_wpa3_sae")),
                    bool(d.get("open_roam_blocked")),
                    bool(d.get("deauth_resisted")),
                    bool(d.get("open_roam_resisted")),
                    bool(d.get("victim_on_normal_ap")),
                    bool(d.get("victim_on_fake_ap")),
                    int(d.get("post_defense_unprotected_deauth_count") or 0) > 0,
                )
                if sig != last_state_sig or (now_mono - last_status_emit) >= 10.0:
                    last_state_sig = sig
                    last_status_emit = now_mono
                    ts = time.strftime("%H:%M:%S")
                    print(_colorize(f"[{ts}] [STATUS] {_format_status_line(data)}", use_color), flush=True)
                    def_line = _format_evil_defense_line(data)
                    if def_line:
                        print(_colorize(f"[{ts}] [DEFENSE] {def_line}", use_color), flush=True)

                if data.get("status") in ("finished", "failed"):
                    break

                pid_to_check = data.get("pid") or worker_pid
                if pid_to_check and not _pid_alive(int(pid_to_check)):
                    missing_ticks += 1
                    if missing_ticks >= 4:
                        ts = time.strftime("%H:%M:%S")
                        print(_colorize(f"[{ts}] [WARN] 세션 워커 프로세스(PID {pid_to_check})가 종료되었습니다.", use_color), flush=True)
                        break
                else:
                    missing_ticks = 0
            elif worker_pid and not _pid_alive(worker_pid):
                missing_ticks += 1
                if missing_ticks >= 4:
                    ts = time.strftime("%H:%M:%S")
                    print(_colorize(f"[{ts}] [ERROR] 세션 워커(PID {worker_pid})가 session.json 생성 전에 종료되었습니다. 위 worker.log 출력(sudo 권한/오류)을 확인하세요.", use_color), flush=True)
                    break

            time.sleep(0.35)
    except KeyboardInterrupt:
        print("\n[*] 콘솔 뷰어를 닫습니다. (실행 중인 실습 세션에는 영향을 주지 않습니다.)", flush=True)
        return 0

    time.sleep(0.3)
    drain_worker_log()

    print("-" * 72)
    if isinstance(final_data, dict):
        status = final_data.get("status", "unknown")
        cleanup = final_data.get("cleanup_complete")
        files = final_data.get("files") or []
        print(f"  최종 상태 : {status} (정리 완료: {cleanup})")
        print(f"  보존 PCAP : {', '.join(files) if files else '없음'}")
        for err in final_data.get("errors") or []:
            print(_colorize(f"  [ERROR] {err}", use_color))
    else:
        print("  세션 상태 파일(session.json)이 생성되지 않았습니다.")
    print("=" * 72, flush=True)

    if wait_on_exit and sys.stdin is not None and getattr(sys.stdin, "isatty", lambda: False)():
        try:
            input("Enter 키를 누르면 이 창을 닫습니다...")
        except (EOFError, KeyboardInterrupt):
            pass
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="WFSAT 실습 세션 실시간 콘솔 뷰어")
    parser.add_argument("session_dir", nargs="?", help="세션 디렉터리 경로 (생략 시 최신 세션 자동 연결)")
    parser.add_argument("--scenario", default="", help="시나리오 이름 (창 제목/헤더 표시용)")
    parser.add_argument("--worker-pid", type=int, default=None, help="감시할 세션 워커 PID")
    parser.add_argument("--no-wait", action="store_true", help="세션 종료 후 Enter 대기 없이 바로 종료")
    args = parser.parse_args(argv)

    target = Path(args.session_dir) if args.session_dir else _find_latest_session_dir()
    if target is None or not target.exists():
        print("[!] 확인할 실습 세션 디렉터리를 찾지 못했습니다.", file=sys.stderr)
        print("    먼저 대시보드에서 'session start'를 실행하거나 경로를 지정하세요.", file=sys.stderr)
        return 1
    return follow_session(
        target,
        scenario=args.scenario,
        worker_pid=args.worker_pid,
        wait_on_exit=not args.no_wait,
    )


if __name__ == "__main__":
    sys.exit(main())
