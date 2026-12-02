#!/usr/bin/env python3
"""bridge.py - WFSAT 대시보드 실습(라이브) 연동 브리지 서버.

표준 라이브러리만 사용한다(칼리에서 pip 설치 불필요).

역할:
  1) 정적 대시보드(dashboard_html/) 서빙
  2) POST /api/events        - et_logger.sh 의 dashboard_url 웹훅 수신(실시간 이벤트)
  3) GET  /api/state         - 공격 요약 + 이벤트 + 탐지 결과를 하나의 JSON 으로 제공
  4) GET  /api/exec/commands - 심화 탭 콘솔에서 실행 가능한 허용 명령 목록
  5) POST /api/exec          - 화이트리스트에 있는 명령만 서버에서 실행하고 결과 반환

데이터가 하나도 없어도(공격 실행 전) 항상 유효한 JSON 을 200 으로 돌려준다.

환경변수로 경로 조정 가능:
  WFSAT_LOG_DIR      기본 /tmp/et_logs          (et_config.conf 의 log_dir 과 맞출 것)
  WFSAT_DETECT_JSON  시나리오를 생략한 기존 조회용 파일 (기본 <LOG_DIR>/detect.json)
  WFSAT_STATIC_DIR   기본 <스크립트 폴더>/dashboard_html
  WFSAT_HOST         기본 127.0.0.1
  WFSAT_PORT         기본 5000
  WFSAT_ENABLE_EXEC  기본 1  (0 으로 두면 /api/exec 비활성화)
  WFSAT_REPORT_ONLY  기본 0  (1 이면 루프백에서 저장된 탐지 결과만 조회)
  WFSAT_EXEC_TIMEOUT 기본 60 (초, 포그라운드 명령의 최대 대기 시간)

보안 주의:
  /api/exec 는 아래 ALLOWED_COMMANDS 화이트리스트에 등록된 명령만 실행한다.
  임의 셸 명령은 실행할 수 없으며, 셸 메타문자(; | & ` $ > < 등)는 거부된다.
  기본 수신 주소는 127.0.0.1 이다. 다른 인터페이스에서 열람을 제공할 때는
  WFSAT_ENABLE_EXEC=0 으로 실행 API를 끈다.

실행:
  python3 bridge.py
"""

import glob
import json
import mimetypes
import os
import re
import shlex
import signal
import subprocess
import sys
import threading
import time
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
from practice.control import Controller

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

# 프로젝트 루트 = et_config.conf 가 있는 곳(스크립트 폴더 또는 그 상위).
# bridge.py 가 루트에 있든(구 레이아웃) dashboard_html/ 안에 있든(신 레이아웃) 동작.
if os.path.isfile(os.path.join(SCRIPT_DIR, "et_config.conf")):
    PROJECT_ROOT = SCRIPT_DIR
elif os.path.isfile(os.path.join(os.path.dirname(SCRIPT_DIR), "et_config.conf")):
    PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
else:
    PROJECT_ROOT = SCRIPT_DIR

# 정적 파일 폴더: bridge.py 가 dashboard_html/ 안이면 자기 폴더, 아니면 하위 dashboard_html/.
if os.path.basename(SCRIPT_DIR) == "dashboard_html":
    _DEFAULT_STATIC = SCRIPT_DIR
else:
    _DEFAULT_STATIC = os.path.join(SCRIPT_DIR, "dashboard_html")

LOG_DIR = os.environ.get("WFSAT_LOG_DIR", "/tmp/et_logs")
DETECT_JSON = os.environ.get("WFSAT_DETECT_JSON", os.path.join(LOG_DIR, "detect.json"))
LAB_SCENARIOS = {"evil-twin", "beacon-flood", "karma", "arp-spoofing", "wps"}
STATIC_DIR = os.environ.get("WFSAT_STATIC_DIR", _DEFAULT_STATIC)
HOST = os.environ.get("WFSAT_HOST", "127.0.0.1")
PORT = int(os.environ.get("WFSAT_PORT", "5000"))

# ---------------------------------------------------------------------------
# 명령 콘솔(/api/exec) 설정
# ---------------------------------------------------------------------------
EXEC_ENABLED = os.environ.get("WFSAT_ENABLE_EXEC", "1").strip().lower() not in (
    "0", "false", "no", "off", "",
)
REPORT_ONLY = os.environ.get("WFSAT_REPORT_ONLY") == "1"
EXEC_TIMEOUT = int(os.environ.get("WFSAT_EXEC_TIMEOUT", "60"))
MAX_OUTPUT = 20000  # 응답에 담을 stdout/stderr 최대 길이(문자)

# root 권한이 필요한 명령 앞에 자동으로 붙일 sudo 커맨드.
#   - 브리지를 root 로 실행 중이면(geteuid()==0) 아예 붙이지 않는다.
#   - 기본값 "sudo -n" 은 비밀번호를 묻지 않는(non-interactive) 모드. NOPASSWD
#     sudoers 가 설정돼 있어야 통과하며, 없으면 즉시 에러(멈추지 않음).
#   - WFSAT_SUDO="" 로 두면 자동 sudo 를 완전히 끈다.
SUDO_CMD = os.environ.get("WFSAT_SUDO", "sudo -n")


def _is_root():
    geteuid = getattr(os, "geteuid", None)
    return geteuid is not None and geteuid() == 0

# 실행 허용 명령 화이트리스트.
#   prefix     : 명령이 이 문자열과 정확히 일치하거나(allow_args=False),
#                이 문자열 + 공백으로 시작해야(allow_args=True) 허용된다.
#   allow_args : True 면 prefix 뒤에 인자를 덧붙일 수 있다(프로그램 자체는 고정).
#   background : True 면 기다리지 않고 백그라운드로 실행하고 즉시 PID 를 돌려준다
#                (오래 도는 공격/AP 스크립트용). 출력은 로그 파일로 리다이렉트된다.
#   root       : True 면 root 권한이 필요한 명령이다. 브리지가 root 가 아니면
#                실행 시 자동으로 SUDO_CMD(기본 "sudo -n")를 앞에 붙인다.
#                → 대시보드에서 "sudo" 를 직접 칠 필요가 없다.
# 사용자가 명령 앞에 "sudo " 를 붙여도 허용되며, 중복 없이 처리된다.
#   group      : 콘솔의 help 목록에서 공격 단계별로 묶어 보여주기 위한 분류.
#   alias      : 콘솔에서 사용자가 읽고/입력하는 짧은 이름. 서버가 실행 전에
#                이 별칭을 prefix(실제 명령)로 바꿔 준다. 실제 명령을 그대로
#                입력해도 동작한다(하위 호환).
ALLOWED_COMMANDS = [
    {"label": "의존성 점검", "alias": "deps", "prefix": "bash et_check_deps.sh", "group": "준비",
     "allow_args": True, "root": True, "background": True, "desc": "필요 도구 점검/설치 (--check-only 로 점검만)"},
    {"label": "AP 스캔", "alias": "scan", "prefix": "bash evil_twin/et_scan.sh", "group": "준비",
     "allow_args": True, "root": True, "background": True, "desc": "주변 AP 스캔 → et_config.conf 저장"},
    {"label": "피해 AP 실행", "alias": "ap", "prefix": "bash evil_twin/lab_victim_ap.sh", "group": "공격",
     "allow_args": True, "root": True, "background": True, "desc": "실습용 피해 AP 생성"},
    {"label": "스니핑 공격 실행", "alias": "attack", "prefix": "bash evil_twin/et_sniffing_attack.sh", "group": "공격",
     "allow_args": True, "root": True, "background": True, "desc": "가짜 AP+deauth+스니퍼"},
    {"label": "Beacon Flood 공격", "alias": "beacon", "prefix": "bash beacon_flood/et_beacon_flood.sh", "group": "공격",
     "allow_args": True, "root": True, "background": True, "desc": "고정 이름+숫자 SSID 대량 송출 (예: beacon, BF_COUNT=50 등은 env)"},
    {"label": "KARMA 공격", "alias": "karma", "prefix": "bash karma/et_karma_attack.sh", "group": "공격",
     "allow_args": True, "root": True, "background": True, "desc": "모든 probe 에 응답하는 가짜 AP(airbase-ng -P) → 자동 연결 유도 (KARMA_ESSID/KARMA_NAT 등은 env)"},
    {"label": "ARP 스푸핑", "alias": "arp", "prefix": "bash arp_spoofing/et_arp_spoof.sh", "group": "공격",
     "allow_args": True, "root": True, "background": True, "desc": "피해자↔게이트웨이 MITM (ARP_TARGET 필수, ARP_GATEWAY/ARP_IFACE 는 env)"},
    {"label": "WPS 공격", "alias": "wps", "prefix": "bash wps/et_wps_attack.sh", "group": "공격",
     "allow_args": True, "root": True, "background": True, "desc": "reaver pixie-dust/PIN 공격 (WPS_BSSID 없으면 wash 스캔, WPS_CHANNEL/WPS_PIXIE 는 env)"},
    {"label": "패킷 캡처", "alias": "capture", "prefix": "bash beacon_flood/et_capture.sh", "group": "탐지",
     "allow_args": True, "root": True, "background": True, "desc": "관리 프레임 몇 초 캡처 → pcap 저장 (CAP_SECS/CAP_CHANNEL env)"},
    {"label": "오프라인 PCAP 탐지", "alias": "detect", "prefix": "python3 detector/et_detector.py", "group": "탐지",
     "allow_args": True, "root": True, "desc": "pcap 분석으로 Evil Twin·Beacon Flood·KARMA(S5)·WPS(S6)·ARP 스푸핑(S7) 탐지 (최신 세션 자동 분석 지원)"},
    {"label": "공격 중지", "alias": "stop", "prefix": "bash et_stop.sh", "group": "조회",
     "allow_args": True, "root": True, "desc": "실행 중인 공격 중지 (stop all = 피해 AP까지, stop reset = 전체 초기화)"},
    {"label": "실습 전체 초기화", "alias": "reset", "prefix": "bash et_stop.sh reset", "group": "조회",
     "allow_args": False, "root": True, "desc": "활성 세션·잔여 공격 프로세스·가상망 일괄 정리 (PCAP 보존)"},
    {"label": "무선 인터페이스", "alias": "iface", "prefix": "iw dev", "group": "조회",
     "desc": "무선 인터페이스 목록"},
    {"label": "인터페이스 상태", "alias": "wifi", "prefix": "iwconfig", "group": "조회",
     "desc": "무선 어댑터 상태"},
    {"label": "현재 설정", "alias": "config", "prefix": "cat et_config.conf", "group": "조회",
     "desc": "et_config.conf 값 출력"},
]

# 별칭 → 실제 명령 문자열. (예: "scan" → "bash et_scan.sh")
ALIAS_MAP = {e["alias"]: e["prefix"] for e in ALLOWED_COMMANDS if e.get("alias")}


def _resolve_alias(cmd):
    """맨 앞 토큰이 별칭이면 실제 명령으로 바꾼다. 뒤의 인자와 sudo 접두사는 보존.
    별칭이 아니거나 이미 실제 명령이면 그대로 돌려준다(하위 호환)."""
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        return cmd
    if not tokens:
        return cmd
    # 앞에 붙은 "sudo [옵션]" 은 그대로 두고 그 다음 토큰을 별칭 후보로 본다.
    i = 0
    head = []
    while i < len(tokens) and tokens[i] == "sudo":
        head.append(tokens[i]); i += 1
        while i < len(tokens) and tokens[i].startswith("-"):
            head.append(tokens[i]); i += 1
    if i >= len(tokens):
        return cmd
    alias = tokens[i]
    if alias not in ALIAS_MAP:
        return cmd
    rest = tokens[i + 1:]
    return " ".join(head + [ALIAS_MAP[alias]] + rest)

# shell=False 로 실행하므로 아래 문자들은 어차피 특별한 의미가 없지만,
# 방어적으로(그리고 화이트리스트 우회 시도 차단을 위해) 명령 문자열에서 거부한다.
_FORBIDDEN_CHARS = [";", "|", "&", "`", "$", ">", "<", "\n", "\r", "\\",
                    "*", "?", "(", ")", "{", "}", "[", "]", "!", "~"]


def _clip_output(text):
    if not text:
        return ""
    if len(text) > MAX_OUTPUT:
        return text[:MAX_OUTPUT] + "\n... (출력이 잘렸습니다)"
    return text


def _match_allowed(cmd):
    """명령 문자열에 대응하는 화이트리스트 항목을 찾는다. 없으면 None."""
    core = cmd
    if core.startswith("sudo "):
        core = core[len("sudo "):].lstrip()
    for entry in ALLOWED_COMMANDS:
        prefix = entry["prefix"]
        if entry.get("allow_args"):
            if core == prefix or core.startswith(prefix + " "):
                return entry
        elif core == prefix:
            return entry
    return None


def _run_foreground(argv, cmd, *, ok_codes=(0,)):
    env = dict(os.environ, WFSAT_LOG_DIR=LOG_DIR)
    try:
        proc = subprocess.run(
            argv, cwd=PROJECT_ROOT, env=env, timeout=EXEC_TIMEOUT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
    except FileNotFoundError:
        return {"ok": False, "command": cmd, "returncode": None,
                "stdout": "", "stderr": "",
                "error": "명령을 찾을 수 없습니다: %s" % argv[0]}
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", "replace") if exc.stdout else ""
        err = exc.stderr.decode("utf-8", "replace") if exc.stderr else ""
        return {"ok": False, "command": cmd, "returncode": None, "timeout": True,
                "stdout": _clip_output(out), "stderr": _clip_output(err),
                "error": "%d초 안에 끝나지 않아 중단했습니다. (오래 도는 명령은 "
                         "백그라운드 항목을 쓰세요)" % EXEC_TIMEOUT}
    return {"ok": proc.returncode in ok_codes, "command": cmd,
            "returncode": proc.returncode,
            "stdout": _clip_output(proc.stdout.decode("utf-8", "replace")),
            "stderr": _clip_output(proc.stderr.decode("utf-8", "replace"))}


# 백그라운드로 도는 명령의 로그를 대시보드가 실시간으로 읽을 수 있게 등록해 둔다.
_EXEC_JOBS = {}          # job_id -> {"proc": Popen, "log": path, "cmd": str}
_EXEC_JOBS_LOCK = threading.Lock()
_EXEC_JOB_SEQ = [0]
_NORMAL_AP_LOCK = threading.Lock()
_PRACTICE = None
_PRACTICE_LOCK = threading.Lock()


def practice_controller():
    global _PRACTICE
    with _PRACTICE_LOCK:
        if _PRACTICE is None:
            sudo = shlex.split(SUDO_CMD) if SUDO_CMD and not _is_root() else []
            _PRACTICE = Controller(PROJECT_ROOT, LOG_DIR, sudo)
        return _PRACTICE


def reset_practice_environment(scenario=None):
    """활성 세션, 백그라운드 잡, 잔여 공격 프로세스·가상망 및 정체 상태 파일을 일괄 정리한다."""
    if REPORT_ONLY or not EXEC_ENABLED:
        return {"ok": False, "error": "실습 실행이 비활성화되어 있습니다."}
    notes = []
    stopped_session = practice_controller().reset()
    if stopped_session:
        notes.append(f"[*] 실습 세션 종료 및 복원: {stopped_session}")

    stopped_jobs = 0
    with _EXEC_JOBS_LOCK:
        jobs = list(_EXEC_JOBS.values())
        _EXEC_JOBS.clear()
    for job in jobs:
        proc = job.get("proc")
        if proc is not None and proc.poll() is None:
            stopped_jobs += 1
            try:
                if hasattr(os, "killpg"):
                    os.killpg(proc.pid, signal.SIGTERM)
                else:
                    proc.terminate()
                proc.wait(timeout=3)
            except (subprocess.TimeoutExpired, OSError):
                try:
                    if hasattr(os, "killpg"):
                        os.killpg(proc.pid, signal.SIGKILL)
                    else:
                        proc.kill()
                except OSError:
                    pass
    if stopped_jobs:
        notes.append(f"[*] 백그라운드 콘솔 작업 {stopped_jobs}건 종료")

    stop_tokens = ["bash", "et_stop.sh", "reset"]
    stop_argv = shlex.split(SUDO_CMD) + stop_tokens if (SUDO_CMD and not _is_root()) else stop_tokens
    stop_res = _run_foreground(stop_argv, "bash et_stop.sh reset", ok_codes=(0,))

    live_names = (
        "evil_live.json",
        "beacon_live.json",
        "karma_live.json",
        "wps_live.json",
        "arp_live.json",
        "lab_state.json",
    )
    for sc in LAB_SCENARIOS:
        sc_dir = os.path.join(LOG_DIR, "scenarios", sc)
        for fname in live_names:
            try:
                os.remove(os.path.join(sc_dir, fname))
            except OSError:
                pass
        sum_path = os.path.join(sc_dir, "et_summary.json")
        summary = _read_json_file(sum_path)
        if isinstance(summary, dict) and summary.get("status") == "running":
            summary["status"] = "stopped"
            try:
                with open(sum_path, "w", encoding="utf-8") as fh:
                    json.dump(summary, fh, ensure_ascii=False)
            except OSError:
                pass
    root_sum_path = os.path.join(LOG_DIR, "et_summary.json")
    root_sum = _read_json_file(root_sum_path)
    if isinstance(root_sum, dict) and root_sum.get("status") == "running":
        root_sum["status"] = "stopped"
        try:
            with open(root_sum_path, "w", encoding="utf-8") as fh:
                json.dump(root_sum, fh, ensure_ascii=False)
        except OSError:
            pass
    with _EVENTS_LOCK:
        if scenario in _EVENTS:
            _EVENTS[scenario].clear()
        _EVENTS[None].clear()

    if stop_res.get("stdout"):
        notes.append(stop_res["stdout"].strip())
    ok = bool(stop_res.get("ok"))
    if ok:
        notes.append("[+] 초기화 완료 (보존된 세션 PCAP 및 오프라인 탐지 결과는 유지됩니다)")
    out_text = "\n".join(n for n in notes if n)
    err_text = (stop_res.get("stderr") or stop_res.get("error") or "").strip()
    return {
        "ok": ok,
        "reset": True,
        "command": "session reset",
        "returncode": stop_res.get("returncode"),
        "stdout": _clip_output(out_text),
        "stderr": _clip_output(err_text) if not ok else "",
        **({"error": err_text} if not ok and err_text else {}),
    }


def practice_command(action, scenario):
    if REPORT_ONLY or not EXEC_ENABLED:
        return {"ok": False, "error": "실습 실행이 비활성화되어 있습니다."}
    if action == "reset":
        return reset_practice_environment(scenario)
    if scenario not in LAB_SCENARIOS:
        return {"ok": False, "error": "실습 시나리오를 선택하세요."}
    if action == "start":
        with _EXEC_JOBS_LOCK:
            if any(job["proc"].poll() is None for job in _EXEC_JOBS.values()):
                return {"ok": False, "error": "기존 콘솔 작업을 먼저 종료하세요. 다른 작업의 장치를 초기화하지 않습니다."}
    return practice_controller().command(action, scenario)


def _active_normal_ap():
    with _EXEC_JOBS_LOCK:
        for job_id, job in _EXEC_JOBS.items():
            if job.get("normal_ap") and job["proc"].poll() is None:
                return job_id, job["proc"]
    return None, None


def _new_job_id():
    _EXEC_JOB_SEQ[0] += 1
    return "job_%d_%d" % (int(time.time()), _EXEC_JOB_SEQ[0])


def _run_background(argv, cmd, *, normal_ap=False):
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
    except OSError:
        pass
    job_id = _new_job_id()
    logpath = os.path.join(LOG_DIR, job_id + ".log")
    try:
        logfh = open(logpath, "ab")
    except OSError:
        logfh = subprocess.DEVNULL
        logpath = "(로그 파일을 열 수 없음)"
    try:
        proc = subprocess.Popen(
            argv, cwd=PROJECT_ROOT,
            stdin=subprocess.DEVNULL, stdout=logfh, stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except FileNotFoundError:
        return {"ok": False, "command": cmd, "returncode": None,
                "stdout": "", "stderr": "",
                "error": "명령을 찾을 수 없습니다: %s" % argv[0]}
    finally:
        try:
            if logfh not in (subprocess.DEVNULL, None):
                logfh.close()
        except Exception:
            pass
    with _EXEC_JOBS_LOCK:
        _EXEC_JOBS[job_id] = {"proc": proc, "log": logpath, "cmd": cmd, "normal_ap": normal_ap}
    return {"ok": True, "command": cmd, "background": True, "pid": proc.pid,
            "job": job_id, "running": True, "returncode": None, "log": logpath,
            "stdout": "실행을 시작했습니다. (PID %d) — 아래에 진행 로그가 실시간으로 "
                      "표시됩니다." % proc.pid,
            "stderr": ""}


def exec_job_log(job_id, offset):
    """백그라운드 job 의 로그를 offset 이후부터 읽어 돌려준다. 대시보드가 폴링한다."""
    # job_id 형식을 엄격히 제한(슬래시/.. 불가)하므로 경로 탈출이 원천 차단된다.
    if not job_id or not re.match(r"^job_[0-9]+_[0-9]+$", job_id):
        return {"ok": False, "error": "잘못된 job 입니다."}
    logpath = os.path.join(LOG_DIR, job_id + ".log")
    with _EXEC_JOBS_LOCK:
        job = _EXEC_JOBS.get(job_id)
    running = None
    returncode = None
    if job:
        rc = job["proc"].poll()
        running = rc is None
        returncode = rc
    try:
        off = max(0, int(offset))
    except (TypeError, ValueError):
        off = 0
    text = ""
    new_offset = off
    try:
        with open(logpath, "rb") as fh:
            fh.seek(off)
            data = fh.read()
            new_offset = fh.tell()
        text = data.decode("utf-8", "replace")
    except OSError:
        # 아직 로그 파일이 안 생겼을 수 있음
        if running is None:
            running = False
    # 등록되지 않은(서버 재시작 등) job 은 파일만 있으면 종료된 것으로 본다.
    if running is None:
        running = False
    return {"ok": True, "job": job_id, "text": _clip_output(text),
            "offset": new_offset, "running": bool(running), "returncode": returncode}


def _pick_arp_pcap(private_dir):
    for name in ("gateway.pcapng", "client.pcapng", "lan.pcapng", "attacker.pcapng"):
        cand = os.path.join(private_dir, name)
        if os.path.isfile(cand):
            return cand
    return None


def _latest_scenario_capture(scenario):
    """가장 최근 해당 시나리오 세션의 PCAP/PCAPNG 경로를 반환."""
    if scenario == "arp-spoofing":
        if _PRACTICE is not None and _PRACTICE.scenario == "arp-spoofing" and _PRACTICE.path is not None:
            picked = _pick_arp_pcap(os.path.join(str(_PRACTICE.path), "private"))
            if picked:
                return picked
        practice_dir = os.path.join(LOG_DIR, "practice")
        candidates = sorted(
            glob.glob(os.path.join(practice_dir, "session_*", "session.json")),
            key=os.path.getmtime,
            reverse=True,
        )
        for meta_path in candidates:
            meta = _read_json_file(meta_path)
            if isinstance(meta, dict) and meta.get("scenario") == "arp-spoofing":
                picked = _pick_arp_pcap(os.path.join(os.path.dirname(meta_path), "private"))
                if picked:
                    return picked
        cli_live = read_cli_arp_live()
        if isinstance(cli_live, dict) and cli_live.get("id"):
            picked = _pick_arp_pcap(os.path.join(LOG_DIR, "practice", cli_live["id"], "private"))
            if picked:
                return picked
        lan_pcaps = sorted(
            glob.glob(os.path.join(LOG_DIR, "scenarios", "arp-spoofing", "arp_lan_*.pcap*")),
            key=os.path.getmtime,
            reverse=True,
        )
        if lan_pcaps:
            return lan_pcaps[0]
        return None
    if _PRACTICE is not None and _PRACTICE.scenario == scenario and _PRACTICE.path is not None:
        return os.path.join(str(_PRACTICE.path), "private", "radio.pcapng")
    practice_dir = os.path.join(LOG_DIR, "practice")
    candidates = sorted(
        glob.glob(os.path.join(practice_dir, "session_*", "session.json")),
        key=os.path.getmtime,
        reverse=True,
    )
    for meta_path in candidates:
        meta = _read_json_file(meta_path)
        if isinstance(meta, dict) and meta.get("scenario") == scenario:
            files = meta.get("files") or []
            if "radio.pcapng" in files or meta.get("status") in ("running", "finished"):
                return os.path.join(os.path.dirname(meta_path), "private", "radio.pcapng")
    if scenario == "beacon-flood":
        cli_live = read_cli_beacon_live()
        if isinstance(cli_live, dict) and cli_live.get("id"):
            cli_pcap = os.path.join(LOG_DIR, "practice", cli_live["id"], "private", "radio.pcapng")
            if os.path.isfile(cli_pcap):
                return cli_pcap
    elif scenario == "karma":
        cli_live = read_cli_karma_live()
        if isinstance(cli_live, dict) and cli_live.get("id"):
            cli_pcap = os.path.join(LOG_DIR, "practice", cli_live["id"], "private", "radio.pcapng")
            if os.path.isfile(cli_pcap):
                return cli_pcap
    elif scenario == "wps":
        cli_live = read_cli_wps_live()
        if isinstance(cli_live, dict) and cli_live.get("id"):
            cli_pcap = os.path.join(LOG_DIR, "practice", cli_live["id"], "private", "radio.pcapng")
            if os.path.isfile(cli_pcap):
                return cli_pcap
    captures = sorted(glob.glob(os.path.join(LOG_DIR, "capture_*.pcap")), key=os.path.getmtime, reverse=True)
    if captures:
        return captures[0]
    return None


def _latest_beacon_capture():
    return _latest_scenario_capture("beacon-flood")


def run_command(cmd, *, scenario=None):
    """화이트리스트 검증 후 명령을 실행하고 결과 dict 를 반환한다."""
    cmd = (cmd or "").strip()
    if REPORT_ONLY:
        if cmd != "report":
            return {"ok": False, "command": cmd, "error": "report 명령만 사용할 수 있습니다."}
        report = read_detections(scenario=scenario)
        report.pop("beacon_timeline", None)
        report = json.dumps(report, ensure_ascii=False, indent=2)
        return {"ok": True, "command": cmd, "stdout": _clip_output(report)}
    if not cmd:
        return {"ok": False, "command": cmd, "error": "빈 명령입니다."}
    if cmd.startswith("session "):
        tokens = cmd.split()
        if len(tokens) != 2 or tokens[1] not in ("start", "attack", "stop-attack", "probe-test", "defend-autojoin", "defend-macrand", "pin-test", "lock-wps", "defend-pmf", "defend-wpa3", "block-open", "defend-allowlist", "defend-ratelimit", "defend-channel", "defend-static", "defend-dai", "stop", "reset"):
            return {"ok": False, "error": "session start|attack|stop-attack|probe-test|defend-autojoin|defend-macrand|pin-test|lock-wps|defend-pmf|defend-wpa3|block-open|defend-allowlist|defend-ratelimit|defend-channel|defend-static|defend-dai|stop|reset 만 지원합니다."}
        return practice_command(tokens[1], scenario)
    cmd = _resolve_alias(cmd)  # 별칭(scan/attack/…)을 실제 명령으로 변환
    for ch in _FORBIDDEN_CHARS:
        if ch in cmd:
            return {"ok": False, "command": cmd,
                    "error": "허용되지 않은 문자가 포함되어 있습니다: %r" % ch}
    entry = _match_allowed(cmd)
    if entry is None:
        return {"ok": False, "command": cmd,
                "error": "허용되지 않은 명령입니다. 허용 목록의 명령만 실행할 수 있습니다."}
    try:
        tokens = shlex.split(cmd)
    except ValueError as exc:
        return {"ok": False, "command": cmd,
                "error": "명령을 해석할 수 없습니다: %s" % exc}
    # 사용자가 직접 붙였을 수 있는 "sudo [옵션]" 접두사를 제거한다(중복 방지).
    while tokens and tokens[0] == "sudo":
        tokens.pop(0)
        while tokens and tokens[0].startswith("-"):
            tokens.pop(0)
    starters = {("bash", "beacon_flood/et_beacon_flood.sh"): "beacon-flood",
                ("bash", "karma/et_karma_attack.sh"): "karma",
                ("bash", "wps/et_wps_attack.sh"): "wps",
                ("bash", "arp_spoofing/et_arp_spoof.sh"): "arp-spoofing"}
    if tuple(tokens) in starters:
        if scenario != starters[tuple(tokens)]:
            return {"ok": False, "error": "명령과 선택한 실습이 다릅니다."}
        if scenario in ("arp-spoofing", "beacon-flood", "karma", "wps") and _PRACTICE is not None and _PRACTICE.active() and _PRACTICE.scenario == scenario:
            return practice_command("attack", scenario)
        return practice_command("start", scenario)
    if scenario == "evil-twin" and tokens == ["bash", "evil_twin/lab_victim_ap.sh"]:
        return practice_command("start", scenario)
    if scenario == "evil-twin" and tokens == ["bash", "evil_twin/et_sniffing_attack.sh"]:
        return practice_command("attack", scenario)
    if tokens == ["bash", "et_stop.sh", "reset"]:
        return reset_practice_environment(scenario)
    if _PRACTICE is not None and _PRACTICE.active():
        if tokens == ["bash", "et_stop.sh"]:
            return practice_command("stop-attack", scenario)
        if tokens == ["bash", "et_stop.sh", "all"]:
            return practice_command("stop", scenario)
        if entry.get("root") and tokens[0] == "bash":
            return {"ok": False, "error": "실행 중인 세션의 배정/캡처를 변경할 수 없습니다. session stop 으로 전체 종료하세요."}
    is_detector = tokens[:2] == ["python3", "detector/et_detector.py"]
    if is_detector:
        if scenario in ("beacon-flood", "karma", "wps", "arp-spoofing") and (len(tokens) == 2 or tokens[2:] == ["--latest"]):
            pcap_path = _latest_scenario_capture(scenario)
            if not pcap_path:
                label = {
                    "beacon-flood": "Beacon Flood",
                    "karma": "KARMA",
                    "wps": "WPS",
                    "arp-spoofing": "ARP 스푸핑",
                }.get(scenario, scenario)
                return {"ok": False, "command": cmd,
                        "error": f"분석할 {label} 캡처 파일이 없습니다. 먼저 세션을 시작하거나 캡처를 실행하세요."}
            tokens = ["python3", "detector/et_detector.py", pcap_path, "--scenario", scenario]
        if "--log-dir" not in tokens:
            tokens.extend(["--log-dir", LOG_DIR])
    # root 가 필요한 명령이면 브리지가 root 가 아닌 한 sudo 를 자동으로 붙인다.
    if entry.get("root") and SUDO_CMD and not _is_root():
        argv = shlex.split(SUDO_CMD) + tokens
    else:
        argv = tokens
    eff_cmd = " ".join(shlex.quote(a) for a in argv)
    if tokens in (["bash", "evil_twin/lab_victim_ap.sh", option, "wlan1"]
                  for option in ("--dashboard", "--observe")):
        if scenario != "evil-twin":
            return {"ok": False, "error": "Evil Twin 실습에서만 정상 AP를 준비할 수 있습니다."}
        with _NORMAL_AP_LOCK:
            job_id, _ = _active_normal_ap()
            if job_id:
                return {"ok": True, "job": job_id, "running": True}
            return _run_background(argv, eff_cmd, normal_ap=True)
    if entry.get("background"):
        return _run_background(argv, eff_cmd)
    return _run_foreground(argv, eff_cmd, ok_codes=(0, 1) if is_detector else (0,))


def exec_commands_info():
    """콘솔 UI 가 표시할 허용 명령 목록."""
    if REPORT_ONLY:
        return {
            "enabled": EXEC_ENABLED,
            "report_only": True,
            "commands": [{"label": "저장된 탐지 결과", "prefix": "report", "alias": "report"}]
            if EXEC_ENABLED else [],
        }
    return {
        "enabled": EXEC_ENABLED,
        "practice_sessions": True,
        "normal_ap_job": _active_normal_ap()[0] if EXEC_ENABLED else None,
        "timeout": EXEC_TIMEOUT,
        "commands": [
            {"label": e["label"], "prefix": e["prefix"],
             "alias": e.get("alias", ""),
             "desc": e.get("desc", ""),
             "group": e.get("group", "기타"),
             "allow_args": bool(e.get("allow_args")),
             "background": bool(e.get("background"))}
            for e in ALLOWED_COMMANDS
        ],
    }

# 웹훅 이벤트는 시나리오별로 최근 500개를 보관한다.
_EVENTS = {scenario: deque(maxlen=500) for scenario in (*LAB_SCENARIOS, None)}
_EVENTS_LOCK = threading.Lock()

MAX_EVENTS_OUT = 100  # 응답에 포함할 최근 이벤트 개수


def _read_json_file(path):
    """파일을 읽어 파싱한다. 없거나 깨졌으면 None(예외를 던지지 않음)."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def read_summary(scenario=None):
    """et_summary.json 을 읽는다. 없으면 None."""
    directory = os.path.join(LOG_DIR, "scenarios", scenario) if scenario else LOG_DIR
    summary = _read_json_file(os.path.join(directory, "et_summary.json"))
    if scenario is not None and (not isinstance(summary, dict) or summary.get("scenario") != scenario):
        return None
    return summary


def read_detections(*, scenario=None, include_association=False):
    """et_detector.py --json 결과를 읽는다. 없으면 빈 구조."""
    if scenario is not None and scenario not in LAB_SCENARIOS:
        return {"ap_table": [], "findings": []}
    path = os.path.join(LOG_DIR, "scenarios", scenario, "detect.json") if scenario else DETECT_JSON
    data = _read_json_file(path)
    if not isinstance(data, dict) or (scenario is not None and data.get("scenario") != scenario):
        return {"ap_table": [], "findings": []}
    detections = {
        "ap_table": data.get("ap_table") or [],
        "findings": data.get("findings") or [],
        "beacon_timeline": data.get("beacon_timeline"),
        "karma_timeline": data.get("karma_timeline"),
        "wps_timeline": data.get("wps_timeline"),
        "arp_timeline": data.get("arp_timeline"),
    }
    if scenario in ("beacon-flood", "karma", "wps", "arp-spoofing") and isinstance(data.get("capture_source"), dict):
        detections["capture_source"] = data["capture_source"]
    if include_association:
        detections["association_timeline"] = data.get("association_timeline")
    return detections


def _events_from_logfile(scenario=None):
    """웹훅 버퍼가 비었을 때, 로그 디렉토리의 최신 .jsonl 에서 이벤트를 복원한다."""
    try:
        directory = os.path.join(LOG_DIR, "scenarios", scenario) if scenario else LOG_DIR
        files = glob.glob(os.path.join(directory, "*.jsonl"))
        if not files:
            return []
        newest = max(files, key=os.path.getmtime)
        events = []
        with open(newest, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                if isinstance(event, dict) and event.get("scenario") == scenario:
                    events.append(event)
        return events[-MAX_EVENTS_OUT:]
    except OSError:
        return []


def read_events(scenario=None):
    """실시간 이벤트 목록.

    로그 파일(.jsonl)을 우선 소스로 삼는다. 로거가 파일에 동기적으로 기록하므로
    브리지를 공격 도중 재시작해도 전체 이력이 보인다. 로그 파일이 없을 때
    (예: 브리지를 로그와 다른 호스트에서 실행)만 웹훅 버퍼로 폴백한다.
    """
    events = _events_from_logfile(scenario)
    if events:
        return events
    with _EVENTS_LOCK:
        return list(_EVENTS[scenario])[-MAX_EVENTS_OUT:]


def practice_live_data(session):
    """Project the current packet session; never mix it with older logger files."""
    evidence = session.get("evidence") or {}
    aps = evidence.get("aps") or []
    normal = next((ap for ap in aps if ap["bssid"] == evidence.get("normal_bssid")), {})
    normalize = lambda ssid: re.sub("[\u200b\u200c\u200d\u2060\ufeff]", "", ssid or "")
    candidates = {ap["bssid"] for ap in aps if normal and ap["bssid"] != normal["bssid"]
                  and normalize(ap.get("ssid")) == normalize(normal.get("ssid"))}
    attack_status = session.get("attack_status", "idle")
    has_deauth = any(c.get("name") == "deauth" for c in session.get("commands", [])) or (evidence.get("post_counts") or {}).get("Deauthentication", 0) > 0
    summary = {
        "status": session.get("status") if session.get("status") in ("failed", "finished", "stopping") else attack_status,
        "essid": normal.get("ssid"), "bssid": evidence.get("normal_bssid"), "channel": normal.get("channel"),
        "interface": next((role["name"] for role in session.get("roles", []) if role.get("role") == "radio"), None),
        "dos_method": "Deauth" if has_deauth else ("Evil Twin (가짜 AP)" if attack_status == "running" else "미시작"),
        "elapsed_seconds": max(0, int((session.get("updated", 0) - session.get("started", 0)) / 1000)),
        "connected_clients": None, "credentials_captured": None,
    }
    events = [{"type": "packet_observation", "timestamp": datetime.fromtimestamp(ev["time"] / 1000, timezone.utc).isoformat(),
               "data": {"text": ev["text"], "ref": ev["ref"]}} for ev in evidence.get("events", [])]
    labels = {0: "association_request", 1: "association_response", 2: "reassociation_request", 3: "reassociation_response"}
    # A separate bounded queue survives a flood advancing the recent-frame window.
    association = evidence.get("association_frames", [*(evidence.get("baseline") or {}).get("frames", []), *evidence.get("frames", [])])
    association = list({f["id"]: f for f in association}.values())
    frames = [{"timestamp_ms": f["time"], "event": labels[f["subtype"]], "bssid": f["bssid"],
               "client": f.get("tx") if f.get("tx") != f["bssid"] else f.get("rx"), "status": f.get("status"),
               "ref": f["id"]} for f in association if f.get("source") == "radio" and f.get("type") == 0 and f.get("subtype") in labels]
    detections = {
        "source": "practice", "ap_table": [{**ap, "enc": ap.get("security"), "status": "의심 후보" if ap["bssid"] in candidates else "관측",
                                                 "score": None, "signals": {"S2_twin_bssid": ap["bssid"] in candidates}} for ap in aps],
        "findings": [{"suspect_bssid": bssid, "ssid": normal.get("ssid")} for bssid in sorted(candidates)],
        "association_timeline": {"frames": frames, "omitted": evidence.get("association_omitted", 0)},
    }
    return summary, events, detections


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


def read_cli_arp_live():
    path = os.path.join(LOG_DIR, "scenarios", "arp-spoofing", "arp_live.json")
    data = _read_json_file(path)
    if not isinstance(data, dict) or data.get("scenario") != "arp-spoofing":
        return None
    if data.get("active") and not _pid_alive(data.get("pid")):
        data = dict(data)
        data["active"] = False
        data["status"] = "failed"
        errors = list(data.get("errors") or [])
        errors.append("CLI 실습망 프로세스가 정리 없이 종료됐습니다. '--cleanup'으로 네임스페이스를 확인하세요.")
        data["errors"] = errors
    return data


def read_cli_evil_live():
    path = os.path.join(LOG_DIR, "scenarios", "evil-twin", "evil_live.json")
    data = _read_json_file(path)
    if not isinstance(data, dict) or data.get("scenario") != "evil-twin":
        return None
    if data.get("active") and not _pid_alive(data.get("pid")):
        data = dict(data)
        data["active"] = False
        data["status"] = "failed"
        errors = list(data.get("errors") or [])
        errors.append("CLI 가상 Evil Twin 프로세스가 정리 없이 종료됐습니다. 'sudo python3 -m practice.evil_lab --cleanup'으로 상태를 확인하세요.")
        data["errors"] = errors
    return data


def read_cli_karma_live():
    path = os.path.join(LOG_DIR, "scenarios", "karma", "karma_live.json")
    data = _read_json_file(path)
    if not isinstance(data, dict) or data.get("scenario") != "karma":
        return None
    if data.get("active") and not _pid_alive(data.get("pid")):
        data = dict(data)
        data["active"] = False
        data["status"] = "failed"
        errors = list(data.get("errors") or [])
        errors.append("CLI 가상 KARMA 프로세스가 정리 없이 종료됐습니다. 'sudo python3 -m practice.karma_lab --cleanup'으로 상태를 확인하세요.")
        data["errors"] = errors
    return data


def read_cli_wps_live():
    path = os.path.join(LOG_DIR, "scenarios", "wps", "wps_live.json")
    data = _read_json_file(path)
    if not isinstance(data, dict) or data.get("scenario") != "wps":
        return None
    if data.get("active") and not _pid_alive(data.get("pid")):
        data = dict(data)
        data["active"] = False
        data["status"] = "failed"
        errors = list(data.get("errors") or [])
        errors.append("CLI 가상 WPS 프로세스가 정리 없이 종료됐습니다. 'sudo python3 -m practice.wps_lab --cleanup'으로 상태를 확인하세요.")
        data["errors"] = errors
    return data


def read_cli_beacon_live():
    path = os.path.join(LOG_DIR, "scenarios", "beacon-flood", "beacon_live.json")
    data = _read_json_file(path)
    if not isinstance(data, dict) or data.get("scenario") != "beacon-flood":
        return None
    if data.get("active") and not _pid_alive(data.get("pid")):
        data = dict(data)
        data["active"] = False
        data["status"] = "failed"
        errors = list(data.get("errors") or [])
        errors.append("CLI 가상 Beacon Flood 프로세스가 정리 없이 종료됐습니다. 'sudo python3 -m practice.beacon_lab --cleanup'으로 상태를 확인하세요.")
        data["errors"] = errors
    return data


def wps_practice_live_data(session):
    """Project live WPS packet session into summary, events, and S6 detections."""
    evidence = session.get("evidence") or {}
    attack_status = session.get("attack_status", "idle")
    roles = session.get("roles") or []
    tx_iface = next((role.get("name") for role in roles if role.get("role") == "transmitter"), None)
    radio_iface = next((role.get("name") for role in roles if role.get("role") == "radio"), None)
    iface_label = f"{tx_iface} / {radio_iface}" if tx_iface and radio_iface else (tx_iface or radio_iface)
    wps_aps = evidence.get("wps_aps") or []
    actors = evidence.get("actors") or []
    suspects = [a for a in actors if a.get("verdict") != "normal"]
    credentials = evidence.get("credentials") or []
    effective_attack = "running" if (attack_status == "running" or (session.get("active") and suspects)) else attack_status

    target_ssid = evidence.get("target_ssid") or (wps_aps[0].get("ssid") if wps_aps else "")
    target_bssid = evidence.get("target_bssid") or (wps_aps[0].get("bssid") if wps_aps else None)
    summary = {
        "scenario": "wps",
        "status": session.get("status") if session.get("status") in ("failed", "finished", "stopping") else effective_attack,
        "essid": f"{target_ssid} (WPS 시도 {evidence.get('total_attempts', 0)}회)" if target_ssid else "WPS 관측",
        "bssid": target_bssid or "(WPS AP 탐색 중)",
        "channel": next((ap.get("channel") for ap in wps_aps if ap.get("channel") is not None), None),
        "interface": iface_label,
        "dos_method": "WPS PIN (EAP-WSC)" if effective_attack == "running" else ("중지됨" if effective_attack == "stopped" else "미시작"),
        "elapsed_seconds": max(0, int((session.get("updated", 0) - session.get("started", 0)) / 1000)),
        "connected_clients": len(actors),
        "credentials_captured": len(credentials) if credentials else (1 if evidence.get("pin_cracked") else 0),
    }
    events = [
        {
            "type": "packet_observation",
            "timestamp": datetime.fromtimestamp(ev["time"] / 1000, timezone.utc).isoformat() if ev.get("time") else "",
            "data": {"text": ev.get("text", ""), "ref": ev.get("ref") or ""},
        }
        for ev in evidence.get("events", [])
    ]
    actor_by_bssid = {}
    for a in actors:
        b = (a.get("bssid") or "").lower()
        cur = actor_by_bssid.get(b)
        if cur is None or a.get("attempts", 0) > cur.get("attempts", 0):
            actor_by_bssid[b] = a

    ap_table = []
    for ap in evidence.get("aps") or []:
        b_low = (ap.get("bssid") or "").lower()
        act = actor_by_bssid.get(b_low)
        verdict = act.get("verdict") if act else "normal"
        status_label = "공격중" if verdict == "attack" else ("의심" if verdict == "suspect" else "정상")
        score = (
            round(min(1.0, 0.55 + 0.06 * act.get("attempts", 0) + (0.15 if act.get("pin_cracked") else 0.0)), 2)
            if act and verdict == "attack" else (0.45 if verdict == "suspect" else 0.0)
        )
        ap_table.append({
            "ssid": ap.get("ssid") or "<hidden>",
            "bssid": (ap.get("bssid") or "").upper(),
            "channel": ap.get("channel"),
            "rssi": ap.get("rssi"),
            "enc": ap.get("security") or "RSN",
            "status": status_label,
            "score": score,
            "signals": {"S6_wps": verdict != "normal"},
            "wps_enabled": bool(ap.get("wps_enabled")),
            "wps_locked": bool(ap.get("wps_locked")),
        })

    findings = [
        {
            "type": "WPS Attack",
            "severity": "HIGH" if a.get("verdict") == "attack" else "MEDIUM",
            "suspect_bssid": (a.get("bssid") or "").upper(),
            "attacker_mac": (a.get("peer") or "").upper(),
            "ssid": a.get("ssid") or target_ssid or "<hidden>",
            "count": a.get("attempts", 0),
            "attempts": a.get("attempts", 0),
            "nacks": (a.get("nack_count", 0) + a.get("eap_fail_count", 0)),
            "max_stage": a.get("max_stage") or "—",
            "lockout_seen": bool(a.get("lockout_seen")),
            "pin_cracked": bool(a.get("pin_cracked")),
        }
        for a in suspects
    ]
    detections = {
        "source": "practice",
        "ap_table": ap_table,
        "findings": findings,
        "wps_timeline": {
            "wps_aps": wps_aps,
            "actors": actors,
            "exchanges": evidence.get("exchanges") or [],
            "metrics": {
                "wps_ap_count": len(wps_aps),
                "total_attempts": evidence.get("total_attempts", 0),
                "total_nacks": evidence.get("total_nacks", 0),
                "suspect_actors": len(suspects),
                "max_stage": evidence.get("max_stage", "미관측"),
                "lockout_detected": bool(evidence.get("lockout_detected")),
                "first_half_cracked": bool(evidence.get("first_half_cracked")),
                "pin_cracked": bool(evidence.get("pin_cracked")),
            },
        },
    }
    return summary, events, detections


def karma_practice_live_data(session):
    """Project live KARMA packet session into summary, events, and S5 detections."""
    evidence = session.get("evidence") or {}
    attack_status = session.get("attack_status", "idle")
    roles = session.get("roles") or []
    tx_iface = next((role.get("name") for role in roles if role.get("role") == "transmitter"), None)
    radio_iface = next((role.get("name") for role in roles if role.get("role") == "radio"), None)
    iface_label = f"{tx_iface} / {radio_iface}" if tx_iface and radio_iface else (tx_iface or radio_iface)
    responders = evidence.get("responders") or []
    exposed = evidence.get("exposed_ssids") or []
    lured = evidence.get("lured_clients") or []
    defense = evidence.get("defense") or {}
    suspects = [r for r in responders if r.get("verdict") != "normal"]
    effective_attack = "running" if (attack_status == "running" or (session.get("active") and suspects)) else attack_status

    def_tags = []
    if defense.get("auto_join_disabled"):
        def_tags.append("자동연결 해제(검증됨)" if defense.get("auto_join_verified") else "자동연결 해제")
    if defense.get("mac_randomization"):
        def_tags.append("MAC 랜덤화(검증됨)" if defense.get("mac_rand_verified") else "MAC 랜덤화")
    base_method = "KARMA (airbase-ng -P)" if effective_attack == "running" else ("중지됨" if effective_attack == "stopped" else "미시작")
    dos_method = f"{base_method} · 방어: {', '.join(def_tags)}" if def_tags else base_method

    summary = {
        "scenario": "karma",
        "status": session.get("status") if session.get("status") in ("failed", "finished", "stopping") else effective_attack,
        "essid": f"노출 PNL {len(exposed)}개 · 최대 {evidence.get('max_ssids_per_bssid', 0)}개/BSSID" if exposed else "KARMA 관측",
        "bssid": suspects[0]["bssid"] if suspects else "(KARMA 응답 대기)",
        "channel": next((r.get("channel") for r in responders if r.get("channel") is not None), None),
        "interface": iface_label,
        "dos_method": dos_method,
        "elapsed_seconds": max(0, int((session.get("updated", 0) - session.get("started", 0)) / 1000)),
        "connected_clients": len(lured),
        "credentials_captured": None,
    }
    events = [
        {
            "type": "packet_observation",
            "timestamp": datetime.fromtimestamp(ev["time"] / 1000, timezone.utc).isoformat() if ev.get("time") else "",
            "data": {"text": ev.get("text", ""), "ref": ev.get("ref") or ""},
        }
        for ev in evidence.get("events", [])
    ]
    labels = {0: "association_request", 1: "association_response", 2: "reassociation_request", 3: "reassociation_response"}
    assoc_raw = evidence.get("association_frames") or []
    assoc_frames = [
        {
            "timestamp_ms": f["time"],
            "event": labels[f["subtype"]],
            "bssid": f["bssid"],
            "client": f.get("tx") if f.get("tx") != f["bssid"] else f.get("rx"),
            "status": f.get("status"),
            "ref": f["id"],
        }
        for f in assoc_raw
        if f.get("source") == "radio" and f.get("type") == 0 and f.get("subtype") in labels
    ]
    ap_table = []
    for r in responders:
        ssids = r.get("responded_ssids") or []
        verdict = r.get("verdict")
        status_label = "공격중" if verdict == "attack" else ("의심" if verdict == "suspect" else "정상")
        score = round(min(1.0, 0.55 + 0.1 * len(ssids) + (0.2 if r.get("controlled_hits") else 0.0)), 2) if verdict == "attack" else (0.45 if verdict == "suspect" else 0.0)
        ap_table.append({
            "ssid": f"{ssids[0]} 외 {len(ssids) - 1}개" if len(ssids) > 1 else (ssids[0] if ssids else "<hidden>"),
            "bssid": r["bssid"].upper(),
            "channel": r.get("channel"),
            "rssi": r.get("rssi"),
            "enc": r.get("security") or "OPEN",
            "status": status_label,
            "score": score,
            "signals": {"S5_karma": verdict != "normal"},
            "responded_ssids": ssids,
        })
    findings = [
        {
            "type": "KARMA",
            "severity": "HIGH" if r.get("verdict") == "attack" else "MEDIUM",
            "suspect_bssid": r["bssid"].upper(),
            "ssid": ", ".join((r.get("responded_ssids") or [])[:4]),
            "count": len(r.get("responded_ssids") or []),
            "responded_ssids": r.get("responded_ssids") or [],
            "controlled_hits": r.get("controlled_hits") or [],
        }
        for r in suspects
    ]
    detections = {
        "source": "practice",
        "ap_table": ap_table,
        "findings": findings,
        "association_timeline": {"frames": assoc_frames, "omitted": evidence.get("association_omitted", 0)},
        "karma_timeline": {
            "responders": responders,
            "pairs": evidence.get("probe_pairs") or [],
            "exposed_ssids": exposed,
            "defense": defense,
            "metrics": {
                "directed_probes": (evidence.get("counts") or {}).get("Probe Request", 0),
                "probe_responses": (evidence.get("counts") or {}).get("Probe Response", 0),
                "unique_probed_ssids": len(exposed),
                "suspect_bssids": len(suspects),
                "max_ssids_per_bssid": evidence.get("max_ssids_per_bssid", 0),
                "controlled_sent": evidence.get("controlled_sent", 0),
                "controlled_responded": evidence.get("controlled_responded", 0),
                "wildcard_probes": defense.get("wildcard_probe_count", 0),
                "auto_join_verified": bool(defense.get("auto_join_verified")),
                "mac_rand_verified": bool(defense.get("mac_rand_verified")),
            },
        },
    }
    return summary, events, detections


def arp_practice_live_data(session, cli_summary=None):
    evidence = session.get("evidence") or {}
    devices = evidence.get("devices") or {}
    defense = evidence.get("defense") or {}
    is_lan = (session.get("mode") == "lan") or (evidence.get("mode") == "lan")
    cli_running = isinstance(cli_summary, dict) and cli_summary.get("status") == "running"
    observed_active = bool(
        evidence.get("client_poisoned")
        or evidence.get("gateway_poisoned")
        or evidence.get("ttl_dropped")
        or (is_lan and (evidence.get("spoofed_arp_count") or 0) > 0)
    )
    if session.get("attack_status") == "running" or cli_running or observed_active:
        effective_attack = "running"
    else:
        effective_attack = session.get("attack_status", "idle")

    def_tags = []
    if defense.get("static_arp_enabled"):
        def_tags.append("정적 ARP(검증됨)" if defense.get("static_arp_verified") else "정적 ARP")
    if defense.get("dai_enabled"):
        def_tags.append("DAI 필터(검증됨)" if defense.get("dai_verified") else "DAI 필터")
    base_method = (
        "일반 LAN ARP 감시" if is_lan
        else ("ARP Spoofing (arpspoof)" if effective_attack == "running" else ("중지됨" if effective_attack == "stopped" else "미시작"))
    )
    dos_method = f"{base_method} · 방어: {', '.join(def_tags)}" if def_tags else base_method

    iface_label = (
        f"{(devices.get('client') or {}).get('iface') or 'LAN'} (일반 LAN 감시)"
        if is_lan else "atk0 (wfsat-attacker)"
    )
    summary = {
        "scenario": "arp-spoofing",
        "status": session.get("status") if session.get("status") in ("failed", "finished", "stopping") else effective_attack,
        "interface": iface_label,
        "dos_method": dos_method,
        "elapsed_seconds": max(0, int((session.get("updated", 0) - session.get("started", 0)) / 1000)),
        "connected_clients": None,
        "credentials_captured": None,
    }
    events = [
        {
            "type": "packet_observation",
            "timestamp": datetime.fromtimestamp(ev["time"] / 1000, timezone.utc).isoformat() if ev.get("time") else "",
            "data": {"text": ev.get("text", ""), "ref": ev.get("ref") or ""},
        }
        for ev in evidence.get("events", [])
    ]

    gw_info = devices.get("gateway") or {}
    cl_info = devices.get("client") or {}
    atk_info = devices.get("attacker") or {}
    gw_ip = gw_info.get("ip") or "192.0.2.1"
    gw_mac = (gw_info.get("mac") or "").upper()
    cl_ip = cl_info.get("ip") or "192.0.2.2"
    cl_mac = (cl_info.get("mac") or "").upper()
    atk_mac = (atk_info.get("mac") or "").upper()
    baseline = evidence.get("baseline") or {}
    spoofed_cnt = int(evidence.get("spoofed_arp_count") or 0)
    unsol_cnt = int(evidence.get("unsolicited_arp_count") or 0)
    atk_icmp_cnt = int(evidence.get("attacker_icmp_count") or 0)
    conflict_ips = list(evidence.get("conflict_ips") or [])
    multi_ip_macs = list(evidence.get("multi_ip_macs") or [])

    findings = []
    if evidence.get("client_poisoned"):
        cur_mac = (evidence.get("client_gw_mac") or "").upper()
        findings.append({
            "type": "ARP Spoofing",
            "pattern": "arp-table-poisoned-client",
            "severity": "HIGH",
            "ssid": f"{gw_ip} (단말 ARP 오염)",
            "ip": gw_ip,
            "suspect_bssid": cur_mac or atk_mac,
            "legit_bssid": [gw_mac] if gw_mac else [],
            "enc": "ARP/L2",
            "score": 0.9,
            "count": spoofed_cnt or 1,
            "ref": evidence.get("last_spoofed_ref") or "",
            "reasons": [
                f"S7: 단말 ARP 테이블에서 게이트웨이 {gw_ip} 매핑이 {cur_mac} 로 오염됨 (정상 기준 {gw_mac or '미확인'})"
            ],
        })
    if evidence.get("gateway_poisoned"):
        cur_mac = (evidence.get("gateway_client_mac") or "").upper()
        findings.append({
            "type": "ARP Spoofing",
            "pattern": "arp-table-poisoned-gateway",
            "severity": "HIGH",
            "ssid": f"{cl_ip} (게이트웨이 ARP 오염)",
            "ip": cl_ip,
            "suspect_bssid": cur_mac or atk_mac,
            "legit_bssid": [cl_mac] if cl_mac else [],
            "enc": "ARP/L2",
            "score": 0.9,
            "count": spoofed_cnt or 1,
            "ref": evidence.get("last_spoofed_ref") or "",
            "reasons": [
                f"S7: 게이트웨이 ARP 테이블에서 단말 {cl_ip} 매핑이 {cur_mac} 로 오염됨 (정상 기준 {cl_mac or '미확인'})"
            ],
        })
    if evidence.get("ttl_dropped"):
        base_ttl = baseline.get("client_reply_ttl")
        cur_ttl = evidence.get("latest_client_reply_ttl")
        findings.append({
            "type": "ARP Spoofing",
            "pattern": "mitm-ttl-drop",
            "severity": "HIGH",
            "ssid": f"{cl_ip} (MITM TTL {base_ttl}→{cur_ttl})",
            "ip": cl_ip,
            "suspect_bssid": atk_mac or (evidence.get("client_gw_mac") or "").upper(),
            "legit_bssid": [gw_mac] if gw_mac else [],
            "enc": "ICMP/L3",
            "score": 0.85,
            "count": 1,
            "ref": evidence.get("latest_client_reply_ref") or "",
            "reasons": [
                f"S7-ttl-drop: 단말 수신 ICMP Echo Reply TTL 감소 관측 ({base_ttl} → {cur_ttl}) — 중간자 중계(ip_forward) 징후"
            ],
        })
    if atk_icmp_cnt > 0:
        findings.append({
            "type": "ARP Spoofing",
            "pattern": "mitm-icmp-intercept",
            "severity": "HIGH",
            "ssid": f"{cl_ip} (공격자 ICMP 가로채기 {atk_icmp_cnt}건)",
            "ip": cl_ip,
            "suspect_bssid": atk_mac,
            "legit_bssid": [gw_mac] if gw_mac else [],
            "enc": "ICMP/MITM",
            "score": 0.95,
            "count": atk_icmp_cnt,
            "ref": evidence.get("last_attacker_icmp_ref") or "",
            "reasons": [
                f"공격자 인터페이스({atk_info.get('iface') or 'atk0'})에서 단말↔서버 ICMP {atk_icmp_cnt}건 가로채기 관측"
            ],
        })
    if spoofed_cnt > 0 or conflict_ips:
        reported_conflict = any(f.get("pattern") == "arp-ip-mac-conflict" for f in findings)
        if not reported_conflict:
            target_ip = conflict_ips[0] if conflict_ips else gw_ip
            ip_entries = (evidence.get("ip_macs") or {}).get(target_ip) or []
            macs = [str(item.get("mac") or "").upper() for item in ip_entries if item.get("mac")]
            blocked_note = ""
            if defense.get("dai_verified"):
                blocked_note = " (브리지 DAI 필터로 차단됨)"
            elif defense.get("static_arp_verified"):
                blocked_note = " (정적 ARP로 무시됨)"
            findings.append({
                "type": "ARP Spoofing",
                "pattern": "arp-ip-mac-conflict",
                "severity": "HIGH" if (spoofed_cnt >= 2 or len(conflict_ips) >= 1) else "MEDIUM",
                "ssid": f"{target_ip} (위조 ARP {spoofed_cnt}건{blocked_note})",
                "ip": target_ip,
                "suspect_bssid": atk_mac or (macs[-1] if macs else ""),
                "legit_bssid": [gw_mac] if gw_mac else [],
                "macs": macs,
                "enc": "ARP/L2",
                "score": 0.8 if spoofed_cnt >= 2 else 0.5,
                "count": spoofed_cnt,
                "unsolicited_count": unsol_cnt,
                "ref": evidence.get("last_spoofed_ref") or "",
                "reasons": [
                    f"S7: 위조 ARP Reply {spoofed_cnt}건 및 IP–MAC 충돌({', '.join(conflict_ips) or target_ip}) 관측{blocked_note}"
                ],
            })
    elif multi_ip_macs:
        top = multi_ip_macs[0]
        findings.append({
            "type": "ARP Spoofing",
            "pattern": "arp-multi-ip-mac",
            "severity": "HIGH",
            "ssid": f"{', '.join(top.get('ips', [])[:2])} (단일 MAC 다중 IP)",
            "ip": (top.get("ips") or [""])[0],
            "suspect_bssid": str(top.get("mac") or "").upper(),
            "legit_bssid": [],
            "enc": "ARP/L2",
            "score": 0.8,
            "count": len(top.get("ips") or []),
            "reasons": [
                f"S7-multi-ip: 단일 MAC({str(top.get('mac') or '').upper()})이 다중 IP({', '.join(top.get('ips') or [])})를 동시 주장함"
            ],
        })

    detections = {
        "source": "practice",
        "ap_table": [],
        "findings": findings,
        "arp_timeline": {
            "mode": evidence.get("mode") or "netns",
            "ip_macs": evidence.get("ip_macs") or {},
            "conflict_ips": conflict_ips,
            "multi_ip_macs": multi_ip_macs,
            "defense": defense,
            "metrics": {
                "arp_packets": int((evidence.get("counts") or {}).get("ARP Request", 0))
                               + int((evidence.get("counts") or {}).get("ARP Reply", 0)),
                "arp_requests": int((evidence.get("counts") or {}).get("ARP Request", 0)),
                "arp_replies": int((evidence.get("counts") or {}).get("ARP Reply", 0)),
                "unsolicited_replies": unsol_cnt,
                "spoofed_arp_count": spoofed_cnt,
                "attacker_icmp_count": atk_icmp_cnt,
                "conflict_ips": len(conflict_ips),
                "multi_ip_macs": len(multi_ip_macs),
                "ttl_drops": 1 if evidence.get("ttl_dropped") else 0,
                "dai_dropped_packets": int(defense.get("dai_dropped_packets") or 0),
                "static_arp_verified": bool(defense.get("static_arp_verified")),
                "dai_verified": bool(defense.get("dai_verified")),
                "suspect_findings": len(findings),
            },
        },
    }
    return summary, events, detections


def beacon_practice_live_data(session):
    """Project live Beacon Flood session status, streaming S4/OUI detections, and defense telemetry."""
    evidence = session.get("evidence") or {}
    attack_status = session.get("attack_status", "idle")
    roles = session.get("roles") or []
    tx_iface = next((role.get("name") for role in roles if role.get("role") == "transmitter"), None)
    radio_iface = next((role.get("name") for role in roles if role.get("role") == "radio"), None)
    iface_label = f"{tx_iface} / {radio_iface}" if tx_iface and radio_iface else (tx_iface or radio_iface)
    aps = evidence.get("aps") or []
    metrics = evidence.get("metrics") or {}
    defense = evidence.get("defense") or {}
    findings = evidence.get("findings") or []
    channel = (
        defense.get("observed_normal_channel")
        or next((ap.get("channel") for ap in aps if ap.get("channel") is not None), None)
    )
    active_defense_tags = []
    if defense.get("allowlist_enabled"):
        active_defense_tags.append("허용목록")
    if defense.get("ratelimit_enabled"):
        active_defense_tags.append("WIPS 억제" if defense.get("wips_mitigated") else "Rate-Limit")
    if defense.get("channel_hop_enabled"):
        active_defense_tags.append(f"CH {defense.get('clean_channel', 11)} 대피")
    dos_label = "Beacon Flood" if attack_status == "running" else ("WIPS 억제됨" if defense.get("wips_mitigated") else ("중지됨" if attack_status == "stopped" else "미시작"))
    if active_defense_tags:
        dos_label = f"{dos_label} · 방어({', '.join(active_defense_tags)})"

    summary = {
        "scenario": "beacon-flood",
        "status": session.get("status") if session.get("status") in ("failed", "finished", "stopping") else attack_status,
        "essid": f"관측 AP {len(aps)}개 · 최대 {metrics.get('peak_pps', 0)} PPS" if aps else "Beacon Flood 관측",
        "bssid": evidence.get("normal_bssid") or "(beacon flood · 다수)",
        "channel": channel,
        "interface": iface_label,
        "dos_method": dos_label,
        "elapsed_seconds": max(0, int((session.get("updated", 0) - session.get("started", 0)) / 1000)),
        "connected_clients": 1 if (evidence.get("impact") or {}).get("client_connected") else None,
        "credentials_captured": None,
    }
    events = [
        {
            "type": "packet_observation",
            "timestamp": datetime.fromtimestamp(ev["time"] / 1000, timezone.utc).isoformat() if ev.get("time") else "",
            "data": {"text": ev.get("text", ""), "ref": ev.get("ref") or ""},
        }
        for ev in evidence.get("events", [])
    ]

    ap_table = []
    for ap in sorted(aps, key=lambda x: (not x.get("authorized"), not x.get("s4_beacon_flood"), -(x.get("count") or 0)))[:150]:
        s4 = bool(ap.get("s4_beacon_flood"))
        quarantined = bool(ap.get("quarantined"))
        authorized = bool(ap.get("authorized"))
        if authorized:
            status_label = "정상"
            score = 0.0
        elif quarantined:
            status_label = "격리됨 (방어)"
            score = 0.85 if s4 else 0.55
        elif s4:
            status_label = "S4 패턴 관측"
            score = 0.8
        else:
            status_label = "비인가 의심" if evidence.get("attack_at") else "관측"
            score = 0.35 if evidence.get("attack_at") else 0.0
        ap_table.append({
            "ssid": ap.get("ssid") or "<hidden>",
            "bssid": (ap.get("bssid") or "").upper(),
            "channel": ap.get("channel"),
            "rssi": ap.get("rssi"),
            "enc": ap.get("security") or "OPEN",
            "status": status_label,
            "score": score,
            "signals": {"S4_beacon_flood": s4},
            "authorized": authorized,
            "quarantined": quarantined,
            "oui": (ap.get("oui") or "").upper(),
            "is_laa": bool(ap.get("is_laa")),
        })

    timeline = evidence.get("beacon_timeline")
    detections = {
        "source": "practice",
        "ap_table": ap_table,
        "findings": list(findings),
        "beacon_timeline": timeline,
    }
    if timeline:
        detections["capture_source"] = {
            "filename": "radio.pcapng (실시간 스트리밍)",
            "session_id": session.get("id"),
        }
    return summary, events, detections


def build_state(scenario=None):
    """선택한 시나리오의 실습 상태. 출처가 없는 자료는 레거시 요청에서만 읽는다."""
    show_host = not REPORT_ONLY and (scenario is None or scenario in LAB_SCENARIOS)
    practice = _PRACTICE.state(scenario) if show_host and _PRACTICE is not None else None
    if show_host and scenario == "evil-twin":
        cli_live = read_cli_evil_live()
        evil_session = None
        if practice and practice.get("active"):
            evil_session = practice
        elif cli_live and cli_live.get("active"):
            evil_session = cli_live
        elif practice and cli_live:
            evil_session = practice if practice.get("updated", 0) >= cli_live.get("updated", 0) else cli_live
        else:
            evil_session = practice or cli_live
        if evil_session:
            summary, events, detections = practice_live_data(evil_session)
            return {"scenario": scenario, "status": evil_session.get("status"), "summary": summary,
                    "events": events, "practice": evil_session, "detections": detections}
    if show_host and scenario == "arp-spoofing":
        cli_live = read_cli_arp_live()
        arp_session = None
        if practice and practice.get("active"):
            arp_session = practice
        elif cli_live and cli_live.get("active"):
            arp_session = cli_live
        elif practice and cli_live:
            arp_session = practice if practice.get("updated", 0) >= cli_live.get("updated", 0) else cli_live
        else:
            arp_session = practice or cli_live
        if arp_session:
            summary, events, detections = arp_practice_live_data(arp_session, cli_summary=read_summary("arp-spoofing"))
            offline = read_detections(scenario="arp-spoofing", include_association=not REPORT_ONLY)
            if offline.get("capture_source"):
                detections["capture_source"] = offline["capture_source"]
            if offline.get("arp_timeline"):
                detections["offline_arp_timeline"] = offline["arp_timeline"]
            if offline.get("findings"):
                detections["offline_findings"] = offline["findings"]
                if not detections.get("findings"):
                    detections["findings"] = offline["findings"]
            return {"scenario": scenario, "status": arp_session.get("status"), "summary": summary,
                    "events": events, "practice": arp_session, "detections": detections}
    if show_host and scenario == "beacon-flood":
        cli_live = read_cli_beacon_live()
        beacon_session = None
        if practice and practice.get("active"):
            beacon_session = practice
        elif cli_live and cli_live.get("active"):
            beacon_session = cli_live
        elif practice and cli_live:
            beacon_session = practice if practice.get("updated", 0) >= cli_live.get("updated", 0) else cli_live
        else:
            beacon_session = practice or cli_live
        if beacon_session:
            summary, events, detections = beacon_practice_live_data(beacon_session)
            offline = read_detections(scenario=scenario, include_association=not REPORT_ONLY)
            if not detections.get("beacon_timeline") and offline.get("beacon_timeline"):
                detections["beacon_timeline"] = offline["beacon_timeline"]
                if offline.get("capture_source"):
                    detections["capture_source"] = offline["capture_source"]
            if not detections.get("findings") and offline.get("findings"):
                detections["findings"] = offline["findings"]
            if not detections.get("ap_table") and offline.get("ap_table"):
                detections["ap_table"] = offline["ap_table"]
            return {
                "scenario": scenario,
                "status": beacon_session.get("status"),
                "summary": summary,
                "events": events,
                "practice": beacon_session,
                "detections": detections,
            }
    if show_host and scenario == "karma":
        cli_live = read_cli_karma_live()
        karma_session = None
        if practice and practice.get("active"):
            karma_session = practice
        elif cli_live and cli_live.get("active"):
            karma_session = cli_live
        elif practice and cli_live:
            karma_session = practice if practice.get("updated", 0) >= cli_live.get("updated", 0) else cli_live
        else:
            karma_session = practice or cli_live
        if karma_session:
            summary, events, detections = karma_practice_live_data(karma_session)
            offline = read_detections(scenario="karma", include_association=not REPORT_ONLY)
            if offline.get("capture_source"):
                detections["capture_source"] = offline["capture_source"]
            if not detections["ap_table"] and offline.get("ap_table"):
                detections["ap_table"] = offline["ap_table"]
                detections["findings"] = offline.get("findings") or []
            return {
                "scenario": scenario,
                "status": karma_session.get("status"),
                "summary": summary,
                "events": events,
                "practice": karma_session,
                "detections": detections,
            }
    if show_host and scenario == "wps":
        cli_live = read_cli_wps_live()
        wps_session = None
        if practice and practice.get("active"):
            wps_session = practice
        elif cli_live and cli_live.get("active"):
            wps_session = cli_live
        elif practice and cli_live:
            wps_session = practice if practice.get("updated", 0) >= cli_live.get("updated", 0) else cli_live
        else:
            wps_session = practice or cli_live
        if wps_session:
            summary, events, detections = wps_practice_live_data(wps_session)
            offline = read_detections(scenario="wps", include_association=not REPORT_ONLY)
            if offline.get("capture_source"):
                detections["capture_source"] = offline["capture_source"]
            if not detections["ap_table"] and offline.get("ap_table"):
                detections["ap_table"] = offline["ap_table"]
                detections["findings"] = offline.get("findings") or []
            return {
                "scenario": scenario,
                "status": wps_session.get("status"),
                "summary": summary,
                "events": events,
                "practice": wps_session,
                "detections": detections,
            }
    summary = read_summary(scenario) if show_host else None
    return {
        "scenario": scenario,
        "status": summary.get("status", "idle") if isinstance(summary, dict) else "idle",
        "summary": summary,
        "events": read_events(scenario) if show_host else [],
        "practice": practice,
        "detections": read_detections(scenario=scenario, include_association=not REPORT_ONLY),
    }


class Handler(BaseHTTPRequestHandler):
    def parse_request(self):
        if not super().parse_request():
            return False
        if REPORT_ONLY and not re.fullmatch(r"127\.0\.0\.1(?::[0-9]+)?", self.headers.get("Host", "")):
            self._send_json({"error": "허용되지 않은 접속 주소입니다."}, code=403)
            return False
        return True

    # 기본 요청 로그: 주기적 폴링(/api/state, /api/exec/log 등)과 정적 파일 200 응답은
    # 브리지 터미널을 덮지 않도록 숨긴다. 전체 HTTP 로그가 필요하면 WFSAT_HTTP_LOG=1 설정.
    def log_message(self, fmt, *args):
        if os.environ.get("WFSAT_HTTP_LOG", "0").strip().lower() not in ("1", "true", "yes", "on"):
            path = getattr(self, "path", "").split("?", 1)[0]
            msg = fmt % args
            is_error = any(f" {code} " in msg for code in ("400", "403", "404", "409", "500"))
            if not is_error and (
                path in ("/api/state", "/api/exec/log", "/api/exec/commands", "/", "/index.html")
                or path.endswith((".js", ".css", ".ico", ".png", ".svg", ".map"))
            ):
                return
        sys.stderr.write("  %s - %s\n" % (self.address_string(), fmt % args))

    def _send_json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        # 같은 origin 에서 서빙하지만, 별도 호스트에서 열 경우를 위해 CORS 허용
        if not REPORT_ONLY:
            self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):  # CORS preflight
        if REPORT_ONLY:
            self._send_json({"error": "허용되지 않은 요청입니다."}, code=403)
            return
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/api/exec/commands":
            self._send_json(exec_commands_info())
            return
        if path == "/api/exec/log":
            if REPORT_ONLY or not EXEC_ENABLED:
                self._send_json({"ok": False, "error": "비활성화됨"}, code=403)
                return
            q = parse_qs(urlparse(self.path).query)
            job_id = (q.get("job") or [""])[0]
            offset = (q.get("offset") or ["0"])[0]
            self._send_json(exec_job_log(job_id, offset))
            return
        if path == "/api/state":
            scenario = parse_qs(urlparse(self.path).query, keep_blank_values=True).get("scenario", [None])[0]
            try:
                self._send_json(build_state(scenario))
            except Exception as exc:  # 어떤 경우에도 500 대신 빈 상태
                self._send_json({
                    "scenario": scenario, "status": "idle", "summary": None,
                    "events": [], "detections": {"ap_table": [], "findings": []},
                    "error": str(exc),
                })
            return
        self._serve_static(path)

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path == "/api/practice":
            if REPORT_ONLY or not EXEC_ENABLED:
                self._send_json({"ok": False, "error": "실습 실행이 꺼져 있습니다."}, code=403)
                return
            origin = self.headers.get("Origin")
            if origin and urlparse(origin).netloc != self.headers.get("Host"):
                self._send_json({"ok": False, "error": "같은 대시보드에서 요청하세요."}, code=403)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 1024:
                    raise ValueError("invalid request size")
                payload = json.loads(self.rfile.read(length))
                if not isinstance(payload, dict) or payload.get("action") not in ("start", "attack", "stop-attack", "probe-test", "defend-autojoin", "defend-macrand", "pin-test", "lock-wps", "defend-pmf", "defend-wpa3", "block-open", "defend-allowlist", "defend-ratelimit", "defend-channel", "defend-static", "defend-dai", "stop", "reset"):
                    raise ValueError("invalid action")
                self._send_json(practice_command(payload["action"], payload.get("scenario")))
            except (ValueError, TypeError, OSError) as exc:
                self._send_json({"ok": False, "error": str(exc)}, code=400)
            return
        if path == "/api/normal-ap/stop":
            if REPORT_ONLY or not EXEC_ENABLED:
                self._send_json({"ok": False, "error": "명령 실행이 꺼져 있습니다."}, code=403)
                return
            self._stop_normal_ap()
            return
        if path == "/api/exec":
            self._handle_exec()
            return
        if path != "/api/events":
            self._send_json({"error": "unknown endpoint"}, code=404)
            return
        if REPORT_ONLY:
            self._send_json({"error": "탐지 결과 조회 모드에서는 이벤트를 받지 않습니다."}, code=403)
            return
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            event = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            self._send_json({"error": "invalid json"}, code=400)
            return
        scenario = event.get("scenario") if isinstance(event, dict) else None
        if not isinstance(event, dict) or (scenario is not None and (
            not isinstance(scenario, str) or scenario not in LAB_SCENARIOS
        )):
            self._send_json({"error": "invalid event scenario"}, code=400)
            return
        with _EVENTS_LOCK:
            _EVENTS[scenario].append(event)
        self._send_json({"ok": True})

    def _stop_normal_ap(self):
        origin = self.headers.get("Origin")
        if origin and urlparse(origin).netloc != self.headers.get("Host"):
            self._send_json({"ok": False, "error": "같은 대시보드에서만 정상 AP를 종료할 수 있습니다."}, code=403)
            return
        requested_job = parse_qs(urlparse(self.path).query).get("job", [None])[0]
        with _NORMAL_AP_LOCK:
            job_id, proc = _active_normal_ap()
            if not requested_job or requested_job != job_id:
                self._send_json({"ok": False, "error": "해당 정상 AP가 이미 종료됐거나 다른 작업으로 바뀌었습니다."}, code=409)
                return
            try:
                proc.terminate()
            except ProcessLookupError:
                pass
            except OSError as exc:
                self._send_json({"ok": False, "error": str(exc)}, code=500)
                return
        self._send_json({"ok": True})

    def _handle_exec(self):
        if not EXEC_ENABLED:
            self._send_json({"ok": False,
                             "error": "명령 실행 기능이 비활성화되어 있습니다. "
                                      "(WFSAT_ENABLE_EXEC=1 로 실행)"}, code=403)
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._send_json({"error": "invalid content length"}, code=400)
            return
        if length < 0 or (REPORT_ONLY and length > 1024):
            self._send_json({"error": "invalid content length"}, code=400)
            return
        raw = self.rfile.read(length) if length else b""
        try:
            payload = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            self._send_json({"ok": False, "error": "invalid json"}, code=400)
            return
        if not isinstance(payload, dict) or not isinstance(payload.get("command"), str):
            self._send_json({"error": "invalid command"}, code=400)
            return
        cmd = payload["command"]
        try:
            scenario = payload.get("scenario")
            if scenario is not None and not isinstance(scenario, str):
                self._send_json({"ok": False, "error": "invalid scenario"}, code=400)
                return
            result = run_command(cmd, scenario=scenario)
        except Exception as exc:  # 어떤 실행 오류도 500 대신 JSON 으로
            result = {"ok": False, "command": cmd,
                      "error": "실행 중 오류: %s" % exc}
        self._send_json(result)

    def _serve_static(self, path):
        if path == "/" or path == "":
            path = "/index.html"
        # 경로 탈출 방지: STATIC_DIR 밖으로 나가지 못하게 정규화
        rel = os.path.normpath(path.lstrip("/")).replace("\\", "/")
        if rel.startswith("..") or os.path.isabs(rel):
            self._send_json({"error": "forbidden"}, code=403)
            return
        full = os.path.join(STATIC_DIR, rel)
        if not os.path.isfile(full):
            self._send_json({"error": "not found", "path": path}, code=404)
            return
        ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
        try:
            with open(full, "rb") as fh:
                body = fh.read()
        except OSError:
            self._send_json({"error": "read error"}, code=500)
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


def main():
    if REPORT_ONLY and HOST != "127.0.0.1":
        sys.stderr.write("[!] WFSAT_REPORT_ONLY=1 requires WFSAT_HOST=127.0.0.1\n")
        return 1
    if not os.path.isdir(STATIC_DIR):
        sys.stderr.write("[!] Static folder not found: %s\n" % STATIC_DIR)
        sys.stderr.write("    Set WFSAT_STATIC_DIR to the dashboard_html path.\n")
        return 1
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print("=" * 60)
    print(" WFSAT Dashboard Bridge Server")
    print("=" * 60)
    print(" Dashboard  : http://%s:%d/  (live data in the Practice tab)"
          % ("localhost" if HOST == "0.0.0.0" else HOST, PORT))
    print(" Webhook    : POST http://<this host IP>:%d/api/events" % PORT)
    print("              -> set as dashboard_url in et_config.conf")
    print(" State API  : GET  /api/state")
    if REPORT_ONLY:
        print(" Exec API   : %s" % ("saved detection report only" if EXEC_ENABLED else "disabled"))
    elif EXEC_ENABLED:
        print(" Exec API   : POST /api/exec  (whitelist only, %ds timeout)"
              % EXEC_TIMEOUT)
        print("              !! binds %s - anyone reachable can run the "
              "whitelisted commands" % HOST)
        if _is_root():
            print(" Privilege  : running as root - root commands run directly "
                  "(no sudo)")
        elif SUDO_CMD:
            print(" Privilege  : not root - root commands auto-prefixed with "
                  "'%s'" % SUDO_CMD)
            print("              -> needs NOPASSWD sudoers, or start with sudo")
        else:
            print(" Privilege  : not root and WFSAT_SUDO disabled - root "
                  "commands will fail")
    else:
        print(" Exec API   : disabled (set WFSAT_ENABLE_EXEC=1 to enable)")
    print(" Log dir    : %s" % LOG_DIR)
    print(" Detect JSON: %s" % DETECT_JSON)
    print(" Static dir : %s" % STATIC_DIR)
    print("-" * 60)
    print(" Press Ctrl+C to stop")
    print("=" * 60)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[+] Shutting down.")
        server.shutdown()
    finally:
        if _PRACTICE is not None:
            _PRACTICE.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
