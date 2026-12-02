"""Unprivileged bridge control pipe. Fixed actions; workers own their cleanup."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
import uuid

from practice.console import open_session_terminal


class Controller:
    def __init__(self, root, logdir, sudo=()):
        self.root, self.logdir, self.sudo = Path(root), Path(logdir), list(sudo)
        self.proc, self.path, self.scenario, self.log = None, None, None, None
        self.lock = threading.RLock()
        previous = sorted((self.logdir / "practice").glob("session_*/session.json"), key=lambda p: p.stat().st_mtime)
        if previous:
            try:
                saved = json.loads(previous[-1].read_text(encoding="utf-8"))
                if not saved.get("cleanup_complete"):
                    self.path = previous[-1].parent
                    self.scenario = saved.get("scenario")
                    self.log = self.path / "worker.log"
            except (OSError, ValueError):
                pass

    def active(self):
        return self.proc is not None and self.proc.poll() is None

    def state(self, scenario):
        if scenario != self.scenario or self.path is None:
            return None
        try:
            data = json.loads((self.path / "session.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {"id": self.path.name, "scenario": scenario, "status": "preparing", "roles": [], "evidence": {}}
        if not self.active() and data.get("status") not in ("finished", "failed"):
            data["status"] = "failed"
            data["errors"] = ["실습 프로세스가 정리 결과 없이 종료됐습니다. 장치·네트워크 정리 확인이 필요합니다."]
            if self.log:
                try:
                    data["errors"].append(self.log.read_text(encoding="utf-8", errors="replace")[-1500:])
                except OSError:
                    pass
        data["active"] = self.active()
        return data

    def command(self, action, scenario):
        with self.lock:
            if action == "start":
                if self.active():
                    if scenario == self.scenario:
                        return {"ok": True, "session": self.path.name, "running": True}
                    return {"ok": False, "error": "다른 실습 세션을 먼저 전체 종료하세요."}
                if self.path and self.state(self.scenario).get("cleanup_complete") is not True:
                    return {"ok": False, "error": "이전 세션의 정리 실패를 확인해야 합니다. 자동 재배정하지 않습니다.", "session": self.path.name}
                self.path = self.logdir / "practice" / f"session_{int(time.time())}_{uuid.uuid4().hex[:8]}"
                self.path.mkdir(parents=True, mode=0o755)
                try:
                    self.path.chmod(0o755)
                except OSError:
                    pass
                self.scenario = scenario
                self.log = self.path / "worker.log"
                argv = self.sudo + ["python3", "-u", "-m", "practice.session", scenario, str(self.path.resolve())]
                with self.log.open("ab") as out:
                    self.proc = subprocess.Popen(argv, cwd=self.root, stdin=subprocess.PIPE,
                                                 stdout=out, stderr=out, start_new_session=True)
                try:
                    self.log.chmod(0o644)
                except OSError:
                    pass
                term_name, _, note = open_session_terminal(
                    self.path,
                    scenario=scenario,
                    worker_pid=self.proc.pid,
                    cwd=self.root,
                )
                if term_name:
                    sys.stderr.write(f"  [*] 실습 세션 콘솔 창 실행: {self.path.name} ({scenario}) · {note}\n")
                else:
                    sys.stderr.write(
                        f"  [*] 실습 세션 시작: {self.path.name} ({scenario}) · {note}\n"
                        f"      수동 콘솔 확인: python3 -m practice.console {self.path.resolve()}\n"
                    )
                sys.stderr.flush()
                return {
                    "ok": True,
                    "session": self.path.name,
                    "running": True,
                    "console": term_name,
                    "console_note": note,
                }
            if not self.active() or scenario != self.scenario:
                return {"ok": False, "error": "실행 중인 해당 실습 세션이 없습니다."}
            if action not in ("attack", "stop-attack", "probe-test", "defend-autojoin", "defend-macrand", "pin-test", "lock-wps", "defend-pmf", "defend-wpa3", "block-open", "defend-allowlist", "defend-ratelimit", "defend-channel", "defend-static", "defend-dai", "stop"):
                return {"ok": False, "error": "지원하지 않는 세션 동작입니다."}
            state = self.state(scenario)
            if action == "attack" and not state.get("evidence", {}).get("baseline"):
                return {"ok": False, "error": "패킷으로 정상 연결 기준을 먼저 확보하세요."}
            try:
                self.proc.stdin.write((action + "\n").encode())
                self.proc.stdin.flush()
            except (BrokenPipeError, OSError):
                return {"ok": False, "error": "세션 제어 연결이 종료됐습니다."}
            return {"ok": True, "session": self.path.name, "queued": action}

    def reset(self):
        """Stop active session worker, clear unfinished cleanup locks, and reset controller state."""
        stopped_session = None
        with self.lock:
            if self.active():
                stopped_session = self.path.name if self.path else "active"
                try:
                    if self.proc.stdin and not self.proc.stdin.closed:
                        self.proc.stdin.write(b"stop\n")
                        self.proc.stdin.flush()
                        self.proc.stdin.close()
                except OSError:
                    pass
                try:
                    self.proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    try:
                        if hasattr(os, "killpg"):
                            os.killpg(self.proc.pid, signal.SIGTERM)
                        else:
                            self.proc.terminate()
                        self.proc.wait(timeout=3)
                    except (subprocess.TimeoutExpired, OSError):
                        try:
                            if hasattr(os, "killpg"):
                                os.killpg(self.proc.pid, signal.SIGKILL)
                            else:
                                self.proc.kill()
                            self.proc.wait(timeout=2)
                        except OSError:
                            pass
            practice_root = self.logdir / "practice"
            candidates = sorted(practice_root.glob("session_*/session.json"), key=lambda p: p.stat().st_mtime) if practice_root.is_dir() else []
            if self.path and (self.path / "session.json") not in candidates and (self.path / "session.json").is_file():
                candidates.append(self.path / "session.json")
            for meta_path in candidates[-5:]:
                try:
                    saved = json.loads(meta_path.read_text(encoding="utf-8"))
                    if not isinstance(saved, dict):
                        continue
                    changed = False
                    if not saved.get("cleanup_complete"):
                        saved["cleanup_complete"] = True
                        changed = True
                    if saved.get("status") not in ("finished", "failed"):
                        saved["status"] = "finished"
                        changed = True
                    if saved.get("attack_status") in ("starting", "running"):
                        saved["attack_status"] = "stopped"
                        changed = True
                    if changed:
                        tmp = meta_path.with_suffix(".json.tmp")
                        tmp.write_text(json.dumps(saved, ensure_ascii=False), encoding="utf-8")
                        tmp.replace(meta_path)
                except (OSError, ValueError):
                    pass
            self.proc, self.path, self.scenario, self.log = None, None, None, None
        return stopped_session

    def close(self):
        with self.lock:
            if self.active():
                self.proc.stdin.close()  # EOF requests cleanup; no global kill
