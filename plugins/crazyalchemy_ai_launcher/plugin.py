"""
Crazy Alchemy Plugin API v1 Entry Module: CrazyAlchemyAI Swarm Launcher (v1.1.1).

Lets operators place CrazyAlchemyAI in any chosen folder (inside or beside the app),
configure keys/tokens/HMAC & SHA-256 integrity hashes securely (Windows DPAPI + ACL
hardening, injected via CA_* environment variables — never plaintext CLI args or
plugins_state.json), auto-start CrazyAlchemyAI with Crazy Alchemy, and watch/control
it inside an embedded CMD-style live terminal (or pop out an external cmd.exe console).
"""

from __future__ import annotations

import json
import logging
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

from backend.plugins import CrazyAlchemyPlugin, PluginContext

from .security import (
    build_pinned_ssl_context,
    compute_cert_fingerprints,
    compute_folder_hashes,
    harden_private_dir,
    is_loopback_url,
    load_secrets,
    normalize_bearer_token,
    normalize_sha256,
    probe_gateway_endpoint,
    save_secrets,
    validate_bearer_token_format,
    validate_gateway_url,
    verify_ca_pin,
    verify_folder_hashes,
    verify_secret_sha256,
)

logger = logging.getLogger("crazyalchemy.plugin.ai_swarm_launcher")

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_REQUIRED_AGENT_FILES = ("run_agents.py", "ca_client.py")
_ALLOWED_CLI_CMDS = {
    "status", "health", "models", "logs", "missions", "receipts",
    "research", "court", "plan", "edit", "evolve", "autonomy",
    "smooth", "swarm", "pipeline",
}

DEFAULT_CONFIG: Dict[str, Any] = {
    "auto_start": False,
    "agent_folder": "",
    "python_exe": "",
    "run_mode": "smooth",
    "autonomy_mode": "dry-run",
    "pause_logs_on_start": False,
    "hide_console_window": True,
    "verify_integrity_on_launch": True,
    "block_on_hash_mismatch": True,
    "require_https": True,
    "auto_restart_on_crash": False,
    "gateway_url": "https://127.0.0.1:49410",
    "ca_cert_path": "",
    "model_override": "qwen3.5:4b",
    "hmac_enabled": False,
    "hmac_key_id": "",
    "expected_ca_sha256": "",
    "expected_admin_token_sha256": "",
    "expected_read_token_sha256": "",
    "expected_folder_hashes": {},
}


class Plugin(CrazyAlchemyPlugin):
    """Plugin tool for managing, verifying, auto-starting, and interacting with CrazyAlchemyAI."""

    def __init__(self) -> None:
        self.ctx: Optional[PluginContext] = None
        self._lock = threading.RLock()
        self._cfg: Dict[str, Any] = dict(DEFAULT_CONFIG)
        self._secrets_path: Path = Path(".")
        self._proc: Optional[subprocess.Popen[Any]] = None
        self._cli_proc: Optional[subprocess.Popen[Any]] = None
        self._log_fh: Optional[Any] = None
        self._last_error: str = ""
        self._last_status_msg: str = "Stopped"
        self._started_at: float = 0.0
        self._missions_seen: int = 0
        self._stop_evt = threading.Event()
        self._unload_evt = threading.Event()
        self._watch_thread: Optional[threading.Thread] = None
        self._presence_thread: Optional[threading.Thread] = None
        self._last_sym_sync_ts: float = 0.0
        self._last_registered_pid: int = 0
        self._sym_registered: bool = False

        # Live embedded CMD-style ring buffer
        self._term_lock = threading.Lock()
        self._term_buf: Deque[Tuple[int, str]] = deque(maxlen=4000)
        self._term_seq: int = 0
        self._term_clear_seq: int = 0

    def on_load(self, context: PluginContext) -> None:
        self.ctx = context
        merged = dict(DEFAULT_CONFIG)
        if isinstance(context.config, dict):
            for k in DEFAULT_CONFIG:
                if k in context.config:
                    merged[k] = context.config[k]
        if not merged.get("agent_folder"):
            merged["agent_folder"] = self.detect_default_folder()
        if not merged.get("ca_cert_path"):
            merged["ca_cert_path"] = self.detect_default_ca_cert()
        self._cfg = merged

        secrets_dir = Path(context.data_dir) / "secrets"
        harden_private_dir(secrets_dir)
        self._secrets_path = secrets_dir / "launcher_secrets.json"

        self._append_terminal_line(f"CrazyAlchemyAI Embedded Console ready — Folder: {merged['agent_folder'] or '(unset)'}")
        self._append_terminal_line("Type 'help' for commands, or click 'Start Swarm' to stream live output.")

        context.register_hook("on_startup", self._on_startup)
        context.register_hook("on_shutdown", self._on_shutdown)
        context.register_hook("on_symbiosis_mission", self._on_symbiosis_mission)
        self._ensure_presence_watcher()
        context.log(
            "info",
            f"CrazyAlchemyAI Swarm Launcher v1.1.2 loaded (folder={merged['agent_folder'] or 'unset'}, auto_start={merged['auto_start']})",
        )

    # ── Direct SymbiosisHub Presence & Immune-Identity Bridge ────────────

    def _get_symbiosis_hub(self) -> Optional[Any]:
        if self.ctx is None:
            return None
        return getattr(self.ctx, "symbiosis_hub", None) or self.ctx.get_subsystem("symbiosis_hub")

    @staticmethod
    def _proc_create_time(pid: int) -> float:
        if pid <= 0:
            return 0.0
        try:
            import psutil
            return float(psutil.Process(pid).create_time())
        except Exception:
            return 0.0

    def _read_workspace_status(self, cfg: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        c = cfg if cfg is not None else self.get_config()
        folder = Path(str(c.get("agent_folder") or ""))
        sf = folder / "workspace" / "swarm_status.json"
        if not sf.is_file():
            return {}
        try:
            obj = json.loads(sf.read_text(encoding="utf-8"))
            return obj if isinstance(obj, dict) else {}
        except Exception:
            return {}

    def _detect_external_swarm(self, cfg: Optional[Dict[str, Any]] = None) -> Tuple[int, float, Dict[str, Any]]:
        """
        Detects a live CrazyAlchemyAI process started outside this launcher session
        (e.g. start_smooth.bat or surviving an app restart) by verifying BOTH PID
        liveness and its actual command line (`run_agents.py` / `swarm.py`).
        """
        c = cfg if cfg is not None else self.get_config()
        ws = self._read_workspace_status(c)
        try:
            cand_pid = int(ws.get("pid") or 0)
        except (TypeError, ValueError):
            cand_pid = 0
        if cand_pid <= 0:
            return 0, 0.0, ws
        try:
            import psutil
            if not psutil.pid_exists(cand_pid):
                return 0, 0.0, ws
            p = psutil.Process(cand_pid)
            cmdline = " ".join(str(a).lower() for a in (p.cmdline() or []))
            if "run_agents.py" not in cmdline and "swarm.py" not in cmdline:
                return 0, 0.0, ws
            return cand_pid, float(p.create_time()), ws
        except Exception:
            return 0, 0.0, ws

    def _sync_symbiosis_presence(self, *, force: bool = False) -> None:
        now = time.monotonic()
        if not force and (now - self._last_sym_sync_ts) < 12.0:
            return
        self._last_sym_sync_ts = now
        hub = self._get_symbiosis_hub()
        if hub is None:
            return

        cfg = self.get_config()
        with self._lock:
            proc = self._proc
            managed_pid = int(proc.pid) if (proc is not None and proc.poll() is None) else 0
            prev_pid = self._last_registered_pid

        ws = self._read_workspace_status(cfg)
        live_pid = managed_pid
        live_ctime = 0.0
        managed = True
        if live_pid > 0:
            live_ctime = self._proc_create_time(live_pid)
        else:
            ext_pid, ext_ctime, ws_ext = self._detect_external_swarm(cfg)
            if ext_pid > 0:
                live_pid = ext_pid
                live_ctime = ext_ctime
                ws = ws_ext or ws
                managed = False

        if live_pid > 0:
            model = str(ws.get("pinned_model") or cfg.get("model_override") or "qwen3.5:4b")
            gov = ws.get("governor") if isinstance(ws.get("governor"), dict) else {}
            gov_mode = str(gov.get("mode") or "?")
            sym_mode = str(ws.get("symbiosis_mode") or "?")
            raw_act = str(ws.get("activity") or "running")
            cycles = int(ws.get("cycles_completed") or 0)
            activity = f"{'managed' if managed else 'external'}:{gov_mode.lower()}:{raw_act[:36]} (c={cycles}, gw={sym_mode})"
            scope = "admin" if str(cfg.get("autonomy_mode") or "dry-run").lower() == "autonomous" else "read"
            need_register = force or (not self._sym_registered) or (prev_pid != live_pid)
            try:
                if need_register and hasattr(hub, "register_agent"):
                    hub.register_agent(
                        agent_id="ca_swarm_launcher",
                        name="AI-Swarm",
                        role="swarm",
                        pid=live_pid,
                        create_time=live_ctime,
                        capabilities=["researcher", "court", "writer", "editor", "evolver", "launcher_managed" if managed else "external_swarm"],
                        model=model,
                        host_ip="127.0.0.1",
                        scope=scope,
                        meta={
                            "source": "ai_swarm_launcher",
                            "managed": managed,
                            "folder": str(cfg.get("agent_folder") or ""),
                            "run_mode": str(cfg.get("run_mode") or "smooth"),
                            "gateway_symbiosis_mode": sym_mode,
                            "cycles_completed": cycles,
                            "governor_mode": gov_mode,
                        },
                    )
                if hasattr(hub, "heartbeat"):
                    hb = hub.heartbeat(
                        "ca_swarm_launcher",
                        activity=activity,
                        model=model,
                        pid=live_pid,
                        create_time=live_ctime if live_ctime > 0 else None,
                    )
                    if hb is None and hasattr(hub, "register_agent"):
                        hub.register_agent(
                            agent_id="ca_swarm_launcher",
                            name="AI-Swarm",
                            role="swarm",
                            pid=live_pid,
                            create_time=live_ctime,
                            capabilities=["researcher", "court", "writer", "editor", "evolver", "launcher_managed" if managed else "external_swarm"],
                            model=model,
                            host_ip="127.0.0.1",
                            scope=scope,
                            meta={"source": "ai_swarm_launcher", "managed": managed, "gateway_symbiosis_mode": sym_mode},
                        )
                with self._lock:
                    self._last_registered_pid = live_pid
                    self._sym_registered = True
            except Exception as exc:
                logger.debug(f"Symbiosis direct sync notice: {exc}")
        elif self._sym_registered or prev_pid > 0:
            self._mark_symbiosis_offline(prev_pid, reason="stopped")

    def _mark_symbiosis_offline(self, pid: int = 0, reason: str = "stopped") -> None:
        hub = self._get_symbiosis_hub()
        with self._lock:
            self._sym_registered = False
            if pid <= 0:
                pid = self._last_registered_pid
            self._last_registered_pid = 0
        if hub is None:
            return
        try:
            if hasattr(hub, "mark_agent_offline"):
                hub.mark_agent_offline("ca_swarm_launcher", reason=reason)
            if pid > 0 and hasattr(hub, "mark_agents_offline_for_pid"):
                hub.mark_agents_offline_for_pid(pid, reason=reason)
        except Exception as exc:
            logger.debug(f"Symbiosis offline sync notice: {exc}")

    def _ensure_presence_watcher(self) -> None:
        with self._lock:
            if self._presence_thread is not None and self._presence_thread.is_alive():
                return
            self._unload_evt.clear()
            t = threading.Thread(target=self._presence_loop, name="ca-ai-symbiosis-sync", daemon=True)
            self._presence_thread = t
            t.start()

    def _presence_loop(self) -> None:
        # Run an immediate initial check so already-running swarms appear in Symbiosis right away.
        try:
            self._sync_symbiosis_presence(force=True)
        except Exception:
            pass
        while not self._unload_evt.wait(15.0):
            try:
                self._sync_symbiosis_presence()
            except Exception:
                pass

    # ── Embedded CMD Terminal Buffer Helpers ─────────────────────────────

    def _append_terminal_line(self, line: str) -> None:
        clean = _ANSI_RE.sub("", str(line or "")).rstrip("\r\n")
        if "[term] __CLEAR__" in clean:
            self.clear_terminal()
            return
        with self._term_lock:
            self._term_seq += 1
            self._term_buf.append((self._term_seq, clean))

    def get_terminal_since(self, since_seq: int = 0) -> Tuple[List[str], int, bool]:
        """Returns (new_lines, latest_seq, was_cleared) for flicker-free incremental UI updates."""
        with self._term_lock:
            was_cleared = since_seq > 0 and self._term_clear_seq > since_seq
            if was_cleared or since_seq <= 0:
                lines = [ln for _, ln in self._term_buf]
            else:
                lines = [ln for seq, ln in self._term_buf if seq > since_seq]
            return lines, self._term_seq, was_cleared

    def clear_terminal(self) -> None:
        with self._term_lock:
            self._term_buf.clear()
            self._term_seq += 1
            self._term_clear_seq = self._term_seq

    def _stream_pipe_reader(self, proc: subprocess.Popen[Any], log_fh: Optional[Any], prefix: str = "") -> None:
        stdout = proc.stdout
        if stdout is None:
            return
        try:
            for raw in iter(stdout.readline, b""):
                if not raw:
                    break
                text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                # Handle CR-updated single lines cleanly
                if "\r" in text:
                    text = text.split("\r")[-1]
                self._append_terminal_line(f"{prefix}{text}" if prefix else text)
                if log_fh is not None:
                    try:
                        log_fh.write(text + "\n")
                        log_fh.flush()
                    except Exception:
                        pass
        except Exception:
            pass

    def send_terminal_input(self, raw_input: str) -> Tuple[bool, str]:
        """
        If the swarm is running in embedded mode, sends hotkey/line straight to its stdin.
        When stopped (or prefixed with `!`), runs a safe allow-listed `run_agents.py` CLI
        command inside the embedded CMD console (shell=False).
        """
        text = str(raw_input or "").strip()
        if not text:
            return True, ""
        low = text.lower()
        if low in ("cls", "clear"):
            self.clear_terminal()
            return True, "Cleared."
        if low in ("help", "?"):
            self._append_terminal_line("> help")
            self._append_terminal_line("While RUNNING (live hotkeys sent to swarm stdin):")
            self._append_terminal_line("  p = Pause/Resume logs   l = Verbosity   s = Status   e = ECO/AUTO   c = Clear   q = Quit")
            self._append_terminal_line("Console commands:")
            self._append_terminal_line("  start | stop | restart | probe | cls | status | health | models | logs --tail 30 | smooth --once --dry-run")
            self._append_terminal_line("  (Prefix with '!' while swarm is running to execute a CLI subcommand alongside it.)")
            return True, "OK"

        if low in ("probe", "verify"):
            ok, notes = self.verify_integrity_now(check_gateway=True)
            self._append_terminal_line(f"> {low}")
            for line in notes:
                self._append_terminal_line(f"  {line}")
            self._append_terminal_line(f"[probe] {'ALL CHECKS PASSED' if ok else 'ISSUES FOUND'}")
            return ok, ("All checks passed." if ok else "Probe found issues.")

        if low == "start":
            ok, msg = self.start(force_embedded=True)
            self._append_terminal_line(f"[cmd] {msg}")
            return ok, msg
        if low == "stop":
            ok, msg = self.stop()
            self._append_terminal_line(f"[cmd] {msg}")
            return ok, msg
        if low == "restart":
            ok, msg = self.restart()
            self._append_terminal_line(f"[cmd] {msg}")
            return ok, msg

        run_cli = text.startswith("!")
        cli_text = text[1:].strip() if run_cli else text

        with self._lock:
            proc = self._proc
            running_embedded = proc is not None and proc.poll() is None and proc.stdin is not None

        if running_embedded and not run_cli:
            self._append_terminal_line(f"> {text}")
            try:
                assert proc is not None and proc.stdin is not None
                proc.stdin.write((text + "\n").encode("utf-8"))
                proc.stdin.flush()
                return True, f"Sent '{text}' to swarm."
            except Exception as exc:
                self._append_terminal_line(f"[term] stdin send failed: {exc}")
                return False, str(exc)

        # Safe allow-listed run_agents.py CLI execution (never shell=True)
        try:
            tokens = shlex.split(cli_text, posix=False)
        except ValueError as exc:
            self._append_terminal_line(f"[term] parse error: {exc}")
            return False, str(exc)
        if not tokens:
            return True, ""
        # Accept optional leading "python run_agents.py"
        if tokens[0].lower() in ("python", "python.exe", "py"):
            tokens = tokens[1:]
        if tokens and tokens[0].lower().endswith("run_agents.py"):
            tokens = tokens[1:]
        if not tokens:
            tokens = ["status"]
        subcmd = tokens[0].lower()
        if subcmd not in _ALLOWED_CLI_CMDS:
            msg = f"Command '{subcmd}' not in allow-list ({', '.join(sorted(_ALLOWED_CLI_CMDS))}). Type 'help'."
            self._append_terminal_line(f"[term] {msg}")
            return False, msg
        return self._run_cli_in_terminal(tokens)

    def _run_cli_in_terminal(self, tokens: List[str]) -> Tuple[bool, str]:
        cfg = self.get_config()
        folder = Path(str(cfg.get("agent_folder") or "").strip())
        ok_dir, msg_dir = self.validate_folder(str(folder))
        if not ok_dir:
            self._append_terminal_line(f"[term] {msg_dir}")
            return False, msg_dir
        py_cmd, py_err = self.resolve_python_cmd(cfg)
        if not py_cmd:
            self._append_terminal_line(f"[term] {py_err}")
            return False, py_err
        sec, _ = self.get_secrets()
        env = self._build_env(cfg, sec)
        cmd = [*py_cmd, str(folder / "run_agents.py"), *tokens]
        self._append_terminal_line(f"{folder}> python run_agents.py {' '.join(tokens)}")
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
        try:
            cproc = subprocess.Popen(
                cmd,
                cwd=str(folder),
                env=env,
                shell=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                bufsize=0,
                creationflags=flags,
            )
        except Exception as exc:
            self._append_terminal_line(f"[term] failed: {exc}")
            return False, str(exc)

        with self._lock:
            self._cli_proc = cproc

        def _wait_cli() -> None:
            self._stream_pipe_reader(cproc, None)
            rc = cproc.wait()
            self._append_terminal_line(f"[exit {rc}]")
            with self._lock:
                if self._cli_proc is cproc:
                    self._cli_proc = None

        threading.Thread(target=_wait_cli, name="ca-ai-cli-term", daemon=True).start()
        return True, f"Running: {' '.join(tokens)}"

    # ── Defaults, Config & DPAPI Secrets ─────────────────────────────────

    def detect_default_folder(self) -> str:
        """Prefers bundled/adjacent CrazyAlchemyAI folder so it can travel with the app."""
        candidates: List[Path] = []
        if self.ctx is not None:
            pdir = Path(self.ctx.plugin_dir).resolve()
            candidates.append(pdir / "CrazyAlchemyAI")
            candidates.append(Path(self.ctx.data_dir) / "CrazyAlchemyAI")
        try:
            app_root = Path(__file__).resolve().parents[2]
            candidates.append(app_root / "CrazyAlchemyAI")
            candidates.append(app_root.parent / "CrazyAlchemyAI")
        except Exception:
            pass
        candidates.append(Path(r"E:\Vitorius\CrazyAlchemyAI"))
        for c in candidates:
            if (c / "run_agents.py").is_file() and (c / "ca_client.py").is_file():
                return str(c)
        return str(Path(r"E:\Vitorius\CrazyAlchemyAI"))

    def detect_default_ca_cert(self) -> str:
        candidates: List[Path] = []
        if self.ctx is not None:
            plugins_root = Path(self.ctx.data_dir).parent
            candidates.append(plugins_root / "com.crazyalchemy.ollama-agent-gateway" / "pki" / "ca.crt")
        candidates.append(Path(r"C:\ProgramData\CrazyAlchemy\data\plugins\_data\com.crazyalchemy.ollama-agent-gateway\pki\ca.crt"))
        for c in candidates:
            if c.is_file():
                return str(c)
        return ""

    def get_config(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self._cfg)

    def update_config(self, updates: Dict[str, Any]) -> Tuple[bool, str]:
        safe: Dict[str, Any] = {}
        for k, v in (updates or {}).items():
            if k in DEFAULT_CONFIG:
                safe[k] = v
        if "expected_ca_sha256" in safe:
            safe["expected_ca_sha256"] = normalize_sha256(str(safe["expected_ca_sha256"]))
        if "expected_admin_token_sha256" in safe:
            safe["expected_admin_token_sha256"] = normalize_sha256(str(safe["expected_admin_token_sha256"]))
        if "expected_read_token_sha256" in safe:
            safe["expected_read_token_sha256"] = normalize_sha256(str(safe["expected_read_token_sha256"]))
        if safe:
            with self._lock:
                self._cfg.update(safe)
            if self.ctx is not None:
                self.ctx.save_config(safe)
        return True, "Settings saved."

    def get_secrets(self) -> Tuple[Dict[str, str], str]:
        return load_secrets(self._secrets_path)

    def save_secret_values(self, *, admin_token: str, read_token: str, hmac_secret_hex: str) -> Tuple[bool, str]:
        raw_admin = str(admin_token or "")
        raw_read = str(read_token or "")
        norm_admin = normalize_bearer_token(raw_admin)
        norm_read = normalize_bearer_token(raw_read)
        clean = {
            "admin_token": norm_admin,
            "read_token": norm_read,
            "hmac_secret_hex": str(hmac_secret_hex or "").strip().lower(),
        }
        warnings: List[str] = []
        if norm_admin and raw_admin.strip() != norm_admin:
            warnings.append("Stripped quotes/comma/'Bearer ' prefix from Admin token.")
        if norm_read and raw_read.strip() != norm_read:
            warnings.append("Stripped quotes/comma/'Bearer ' prefix from Read token.")
        for lbl, val in (("Admin token", norm_admin), ("Read token", norm_read)):
            ok_fmt, is_warn, msg_fmt = validate_bearer_token_format(lbl, val)
            if not ok_fmt:
                return False, msg_fmt
            if is_warn:
                warnings.append(msg_fmt)
        if clean["hmac_secret_hex"]:
            try:
                bytes.fromhex(clean["hmac_secret_hex"])
            except ValueError:
                return False, "HMAC secret must be valid hexadecimal bytes."
        try:
            mode = save_secrets(self._secrets_path, clean)
            extra = (" Note: " + " ".join(warnings)) if warnings else ""
            return True, f"Secrets saved securely ({mode}).{extra}"
        except Exception as exc:
            return False, f"Could not save secrets: {exc}"

    def clear_secrets(self) -> Tuple[bool, str]:
        try:
            if self._secrets_path.exists():
                self._secrets_path.unlink()
            return True, "Saved secrets deleted."
        except OSError as exc:
            return False, f"Could not delete secrets: {exc}"

    def resolve_python_cmd(self, cfg: Dict[str, Any]) -> Tuple[List[str], str]:
        override = str(cfg.get("python_exe") or "").strip()
        if override:
            p = Path(override)
            if p.is_file():
                return [str(p)], ""
            return [], f"Configured Python executable not found: {override}"
        if not getattr(sys, "frozen", False) and sys.executable and Path(sys.executable).is_file():
            exe = Path(sys.executable)
            if exe.name.lower() == "pythonw.exe":
                py_console = exe.with_name("python.exe")
                if py_console.is_file():
                    return [str(py_console)], ""
            return [str(exe)], ""
        found_py = shutil.which("python")
        if found_py:
            return [found_py], ""
        found_launcher = shutil.which("py")
        if found_launcher:
            return [found_launcher, "-3"], ""
        return [], "Python 3 interpreter not found. Set a custom Python path in Launcher Options."

    def validate_folder(self, folder_str: str) -> Tuple[bool, str]:
        raw = str(folder_str or "").strip()
        if not raw:
            return False, "No CrazyAlchemyAI folder selected."
        folder = Path(raw)
        if not folder.is_dir():
            return False, f"Folder does not exist: {folder}"
        missing = [f for f in _REQUIRED_AGENT_FILES if not (folder / f).is_file()]
        if missing:
            return False, f"Missing required files in folder: {', '.join(missing)}"
        return True, f"Valid CrazyAlchemyAI folder: {folder}"

    def pin_current_folder_hashes(self, folder_str: Optional[str] = None) -> Tuple[bool, Dict[str, str], str]:
        cfg = self.get_config()
        target = folder_str if folder_str is not None else str(cfg.get("agent_folder") or "")
        ok, msg = self.validate_folder(target)
        if not ok:
            return False, {}, msg
        hashes = compute_folder_hashes(Path(target))
        self.update_config({"expected_folder_hashes": hashes})
        return True, hashes, f"Pinned SHA-256 baseline for {len(hashes)} files."

    def compute_ca_cert_pin(self, ca_path: str) -> Tuple[bool, str, str]:
        p = Path(ca_path or "")
        if not p.is_file():
            return False, "", f"CA cert file not found: {ca_path}"
        try:
            der_sha, pem_sha = compute_cert_fingerprints(p)
            return True, (der_sha or pem_sha), f"DER={der_sha[:16]}... PEM={pem_sha[:16]}..."
        except Exception as exc:
            return False, "", f"Could not fingerprint CA cert: {exc}"

    def probe_gateway_auth(self, cfg_override: Optional[Dict[str, Any]] = None) -> Tuple[bool, List[str]]:
        """
        Tests configured Read/Admin tokens against the gateway's Symbiosis endpoint
        (max 2 requests; stops immediately on HTTP 429 to avoid extending a temp ban).
        Distinguishes invalid/revoked tokens (401) from outdated gateway plugins (404 LEGACY_V1).
        """
        cfg = dict(cfg_override) if cfg_override is not None else self.get_config()
        sec, _ = self.get_secrets()
        notes: List[str] = []
        url = str(cfg.get("gateway_url") or "").strip()
        ok_url, msg_url = validate_gateway_url(url, require_https=bool(cfg.get("require_https", True)))
        if not ok_url:
            return False, [f"[gateway] FAIL: {msg_url}"]

        ssl_ctx, ssl_err = build_pinned_ssl_context(
            str(cfg.get("ca_cert_path") or ""),
            str(cfg.get("expected_ca_sha256") or ""),
        )
        if ssl_ctx is None:
            return False, [f"[gateway] FAIL: {ssl_err}"]

        hmac_kid = str(cfg.get("hmac_key_id") or "").strip() if bool(cfg.get("hmac_enabled", False)) else ""
        hmac_sec = str(sec.get("hmac_secret_hex") or "").strip() if bool(cfg.get("hmac_enabled", False)) else ""
        if bool(cfg.get("hmac_enabled", False)) and (not hmac_kid or not hmac_sec):
            notes.append("[gateway] WARN: HMAC enabled, but HMAC Key ID or Secret is empty.")

        tokens_to_check: List[Tuple[str, str]] = []
        norm_read = normalize_bearer_token(sec.get("read_token", ""))
        norm_admin = normalize_bearer_token(sec.get("admin_token", ""))
        if norm_read:
            tokens_to_check.append(("read_token", norm_read))
        if norm_admin and norm_admin != norm_read:
            tokens_to_check.append(("admin_token", norm_admin))
        elif norm_admin and norm_admin == norm_read:
            notes.append("[gateway:admin_token] INFO: Same token value as read_token; reusing probe result.")
        if not tokens_to_check:
            notes.append("[gateway] WARN: No Bearer tokens saved in launcher; skipping live auth probe.")
            return True, notes

        all_ok = True
        saw_legacy = False
        for label, tok in tokens_to_check:
            status, data = probe_gateway_endpoint(
                url,
                "/v1/symbiosis/state",
                bearer_token=tok,
                ssl_ctx=ssl_ctx,
                hmac_key_id=hmac_kid,
                hmac_secret_hex=hmac_sec,
            )
            if status == 200:
                mode = str(data.get("autonomy_mode") or "?")
                online = int(data.get("online_agents") or 0)
                notes.append(f"[gateway:{label}] OK: Symbiosis reachable (mode={mode}, online_agents={online}).")
                continue
            if status == 404:
                saw_legacy = True
                all_ok = False
                notes.append(
                    f"[gateway:{label}] FAIL: HTTP 404 on /v1/symbiosis/state (LEGACY_V1 gateway). "
                    "Install/update com.crazyalchemy.ollama-agent-gateway.caplugin v1.1.1."
                )
                # Auth passed only if status endpoint wasn't checked — no need to hammer admin if read already saw 404
                break
            if status in (401, 403):
                all_ok = False
                reason = str(data.get("reason") or data.get("error") or "unauthorized")
                notes.append(
                    f"[gateway:{label}] FAIL: HTTP {status} ({reason}). "
                    "Copy the active raw 'cagw_...' token from Gateway -> Tokens & Policy."
                )
                continue
            if status == 429:
                all_ok = False
                retry = data.get("retry_after_sec", "60")
                notes.append(
                    f"[gateway:{label}] FAIL: HTTP 429 (rate-limited or temporary auth ban; retry in ~{retry}s). "
                    "Stop the swarm while updating tokens, then wait 60s."
                )
                break
            if status == 0:
                notes.append(f"[gateway:{label}] WARN: Gateway unreachable ({data.get('error', 'connection failed')}).")
                break
            all_ok = False
            notes.append(f"[gateway:{label}] FAIL: HTTP {status} ({data.get('error', data)}).")

        if saw_legacy:
            notes.append("[symbiosis] FAIL: Active gateway lacks /v1/symbiosis/* routes — swarm agents cannot register until gateway v1.1.1 is installed.")
        return all_ok, notes

    def verify_integrity_now(
        self,
        cfg_override: Optional[Dict[str, Any]] = None,
        *,
        check_gateway: bool = False,
    ) -> Tuple[bool, List[str]]:
        cfg = dict(cfg_override) if cfg_override is not None else self.get_config()
        sec, sec_mode = self.get_secrets()
        folder = str(cfg.get("agent_folder") or "")
        notes: List[str] = []
        all_ok = True

        ok_dir, msg_dir = self.validate_folder(folder)
        notes.append(f"[folder] {'OK' if ok_dir else 'FAIL'}: {msg_dir}")
        if not ok_dir:
            return False, notes

        url = str(cfg.get("gateway_url") or "")
        ok_url, msg_url = validate_gateway_url(url, require_https=bool(cfg.get("require_https", True)))
        notes.append(f"[url] {'OK' if ok_url else 'FAIL'}: {msg_url}")
        if ok_url and not is_loopback_url(url):
            notes.append("[url] WARN: Non-loopback gateway URL — ensure TLS + mTLS + HMAC are enabled.")
        all_ok = all_ok and ok_url

        ca_path = str(cfg.get("ca_cert_path") or "")
        ok_ca, msg_ca = verify_ca_pin(ca_path, str(cfg.get("expected_ca_sha256") or ""))
        notes.append(f"[ca_pin] {'OK' if ok_ca else 'FAIL'}: {msg_ca}")
        all_ok = all_ok and ok_ca

        norm_admin = normalize_bearer_token(sec.get("admin_token", ""))
        norm_read = normalize_bearer_token(sec.get("read_token", ""))

        for lbl, raw_tok in (("admin_token", sec.get("admin_token", "")), ("read_token", sec.get("read_token", ""))):
            if not raw_tok:
                continue
            ok_fmt, is_warn, msg_fmt = validate_bearer_token_format(lbl, raw_tok)
            if not ok_fmt:
                notes.append(f"[token_fmt] FAIL: {msg_fmt}")
                all_ok = False
            elif is_warn:
                notes.append(f"[token_fmt] WARN: {msg_fmt}")
            elif raw_tok.strip() != normalize_bearer_token(raw_tok):
                notes.append(f"[token_fmt] WARN: {lbl} has extra quotes/comma/'Bearer ' prefix — re-save to normalize.")

        ok_ad, msg_ad = verify_secret_sha256("admin_token", norm_admin, str(cfg.get("expected_admin_token_sha256") or ""))
        notes.append(f"[admin_hash] {'OK' if ok_ad else 'FAIL'}: {msg_ad}")
        all_ok = all_ok and ok_ad

        ok_rd, msg_rd = verify_secret_sha256("read_token", norm_read, str(cfg.get("expected_read_token_sha256") or ""))
        notes.append(f"[read_hash] {'OK' if ok_rd else 'FAIL'}: {msg_rd}")
        all_ok = all_ok and ok_rd

        if not norm_admin and not norm_read:
            local_cfg = Path(folder) / "ca_config.json"
            if local_cfg.is_file():
                notes.append(f"[secrets] INFO: No tokens pasted in plugin (storage={sec_mode}); folder has ca_config.json.")
            else:
                notes.append("[secrets] WARN: No Bearer tokens saved in plugin and no ca_config.json in folder.")

        pinned = cfg.get("expected_folder_hashes") or {}
        if isinstance(pinned, dict) and pinned:
            ok_fh, fh_msgs = verify_folder_hashes(Path(folder), pinned)
            for fm in fh_msgs[:12]:
                notes.append(f"[files] {'OK' if ok_fh else 'FAIL'}: {fm}")
            all_ok = all_ok and ok_fh
        else:
            notes.append("[files] INFO: No folder SHA-256 baseline pinned yet.")

        if check_gateway and ok_url and ok_ca:
            ok_gw, gw_notes = self.probe_gateway_auth(cfg)
            notes.extend(gw_notes)
            all_ok = all_ok and ok_gw
        return all_ok, notes

    def is_running(self) -> bool:
        with self._lock:
            return self._proc is not None and self._proc.poll() is None

    def _build_env(self, cfg: Dict[str, Any], sec: Dict[str, str], *, embedded: bool = True) -> Dict[str, str]:
        env = dict(os.environ)
        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        if embedded:
            env["CA_EMBEDDED_TERMINAL"] = "1"
        else:
            env.pop("CA_EMBEDDED_TERMINAL", None)
        if cfg.get("gateway_url"):
            env["CA_GATEWAY_URL"] = str(cfg["gateway_url"]).strip()
        if cfg.get("ca_cert_path"):
            env["CA_CERT"] = str(cfg["ca_cert_path"]).strip()
        if cfg.get("expected_ca_sha256"):
            env["CA_CERT_SHA256"] = normalize_sha256(str(cfg["expected_ca_sha256"]))
        if cfg.get("model_override"):
            env["CA_MODEL"] = str(cfg["model_override"]).strip()
        if sec.get("admin_token"):
            env["CA_ADMIN_TOKEN"] = normalize_bearer_token(sec["admin_token"])
        if sec.get("read_token"):
            env["CA_READ_TOKEN"] = normalize_bearer_token(sec["read_token"])
        if bool(cfg.get("hmac_enabled", False)) and sec.get("hmac_secret_hex"):
            env["CA_HMAC_KEY_ID"] = str(cfg.get("hmac_key_id") or "").strip()
            env["CA_HMAC_SECRET"] = sec["hmac_secret_hex"]
        return env

    def start(self, *, force_embedded: bool = False, force_external_cmd: bool = False) -> Tuple[bool, str]:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return True, f"CrazyAlchemyAI is already running (PID {self._proc.pid})."
            cfg = dict(self._cfg)

        folder = Path(str(cfg.get("agent_folder") or "").strip())
        ok_dir, msg_dir = self.validate_folder(str(folder))
        if not ok_dir:
            self._last_error = msg_dir
            self._append_terminal_line(f"[error] {msg_dir}")
            return False, msg_dir

        if bool(cfg.get("verify_integrity_on_launch", True)):
            ok_int, notes = self.verify_integrity_now(cfg)
            if not ok_int and bool(cfg.get("block_on_hash_mismatch", True)):
                fails = [n for n in notes if "FAIL" in n]
                msg = "Blocked launch by security/hash check: " + ("; ".join(fails[:3]) or "verification failed")
                self._last_error = msg
                self._append_terminal_line(f"[SECURITY BLOCK] {msg}")
                if self.ctx is not None:
                    self.ctx.log("critical", msg)
                return False, msg

        py_cmd, py_err = self.resolve_python_cmd(cfg)
        if not py_cmd:
            self._last_error = py_err
            self._append_terminal_line(f"[error] {py_err}")
            return False, py_err

        sec, _ = self.get_secrets()
        run_mode = str(cfg.get("run_mode") or "smooth").strip().lower()
        autonomy = str(cfg.get("autonomy_mode") or "dry-run").strip().lower()
        cmd = [*py_cmd, str(folder / "run_agents.py")]
        if run_mode in ("turbo", "eco"):
            cmd.extend(["smooth", f"--{run_mode}"])
        else:
            cmd.append("smooth")
        if autonomy != "autonomous":
            cmd.append("--dry-run")
        if bool(cfg.get("pause_logs_on_start", False)):
            cmd.append("--pause-logs")

        embedded = True if force_embedded else (False if force_external_cmd else bool(cfg.get("hide_console_window", True)))
        flags = 0
        if sys.platform == "win32":
            flags = getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0x00004000)
            if embedded:
                flags |= getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
            else:
                flags |= getattr(subprocess, "CREATE_NEW_CONSOLE", 0x00000010)

        env = self._build_env(cfg, sec, embedded=embedded)
        log_fh = None
        if embedded:
            log_dir = folder / "workspace"
            log_dir.mkdir(parents=True, exist_ok=True)
            log_fh = open(log_dir / "launcher_stdio.log", "a", encoding="utf-8", errors="replace")
            header = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {folder}> python run_agents.py {' '.join(cmd[len(py_cmd)+1:])}"
            log_fh.write("\n" + header + "\n")
            log_fh.flush()
            self._append_terminal_line(header)

        try:
            proc = subprocess.Popen(
                cmd,
                cwd=str(folder),
                env=env,
                shell=False,
                stdin=subprocess.PIPE if embedded else None,
                stdout=subprocess.PIPE if embedded else None,
                stderr=subprocess.STDOUT if embedded else None,
                bufsize=0 if embedded else -1,
                creationflags=flags,
            )
        except Exception as exc:
            if log_fh is not None:
                try:
                    log_fh.close()
                except Exception:
                    pass
            self._last_error = f"Launch failed: {exc}"
            self._append_terminal_line(f"[error] {self._last_error}")
            return False, self._last_error

        with self._lock:
            self._proc = proc
            self._log_fh = log_fh
            self._started_at = time.time()
            self._last_error = ""
            self._last_status_msg = f"Running (PID {proc.pid}, {'embedded' if embedded else 'external CMD'})"

        if embedded:
            threading.Thread(
                target=self._stream_pipe_reader,
                args=(proc, log_fh),
                name="ca-ai-term-reader",
                daemon=True,
            ).start()
        else:
            self._append_terminal_line(f"[term] Opened CrazyAlchemyAI in an external CMD console (PID {proc.pid}).")

        if self.ctx is not None:
            self.ctx.log("info", f"Started CrazyAlchemyAI PID={proc.pid} from {folder} ({run_mode}, {autonomy}, embedded={embedded})")
        self._sync_symbiosis_presence(force=True)
        self._ensure_watcher()
        return True, f"Started CrazyAlchemyAI (PID {proc.pid})."

    def pop_out_external_cmd(self) -> Tuple[bool, str]:
        """Restarts CrazyAlchemyAI inside a visible Windows CMD window (or opens a CMD in the folder if stopped)."""
        if self.is_running():
            self.stop()
            return self.start(force_external_cmd=True)
        cfg = self.get_config()
        folder = Path(str(cfg.get("agent_folder") or "").strip())
        if not folder.is_dir():
            return False, f"Folder does not exist: {folder}"
        if sys.platform == "win32":
            sec, _ = self.get_secrets()
            env = self._build_env(cfg, sec, embedded=False)
            safe_title_folder = re.sub(r'[&|<>^"%!()\r\n]', '', str(folder))
            subprocess.Popen(
                ["cmd.exe", "/k", f"title CrazyAlchemyAI - {safe_title_folder}"],
                cwd=str(folder),
                env=env,
                shell=False,
                creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0x00000010),
            )
            return True, f"Opened CMD window at {folder}"
        return False, "External CMD is Windows-only."

    def _ensure_watcher(self) -> None:
        with self._lock:
            if self._watch_thread is not None and self._watch_thread.is_alive():
                return
            self._stop_evt.clear()
            t = threading.Thread(target=self._watch_loop, name="ca-ai-launcher-watch", daemon=True)
            self._watch_thread = t
            t.start()

    def _watch_loop(self) -> None:
        while not self._stop_evt.wait(1.5):
            with self._lock:
                proc = self._proc
                if proc is None:
                    break
                rc = proc.poll()
                if rc is None:
                    continue
                self._proc = None
                if self._log_fh is not None:
                    try:
                        self._log_fh.close()
                    except Exception:
                        pass
                    self._log_fh = None
                self._last_status_msg = f"Exited (code {rc})"
                auto_restart = bool(self._cfg.get("auto_restart_on_crash", False))
            self._append_terminal_line(f"[swarm exited with code {rc}]")
            self._mark_symbiosis_offline(int(proc.pid), reason=f"exited_code_{rc}")
            if auto_restart and not self._stop_evt.is_set() and rc != 0:
                time.sleep(8.0)
                if not self._stop_evt.is_set():
                    self.start()
            else:
                break

    def stop(self) -> Tuple[bool, str]:
        self._stop_evt.set()
        with self._lock:
            proc = self._proc
            cproc = self._cli_proc
            log_fh = self._log_fh
            self._proc = None
            self._cli_proc = None
            self._log_fh = None
        for p in (proc, cproc):
            if p is not None and p.poll() is None:
                try:
                    if p.stdin is not None:
                        try:
                            p.stdin.write(b"q\n")
                            p.stdin.flush()
                        except Exception:
                            pass
                    p.wait(timeout=2.0)
                except Exception:
                    try:
                        p.terminate()
                        p.wait(timeout=3.0)
                    except Exception:
                        try:
                            p.kill()
                            p.wait(timeout=2.0)
                        except Exception:
                            pass
        if log_fh is not None:
            try:
                log_fh.close()
            except Exception:
                pass
        with self._lock:
            self._last_status_msg = "Stopped"
        stopped_pid = int(proc.pid) if proc is not None else 0
        self._mark_symbiosis_offline(stopped_pid, reason="stopped")
        self._append_terminal_line("[stopped]")
        if self.ctx is not None:
            self.ctx.log("info", "Stopped CrazyAlchemyAI swarm cleanly.")
        return True, "CrazyAlchemyAI stopped."

    def restart(self) -> Tuple[bool, str]:
        self.stop()
        return self.start()

    def get_status_dict(self) -> Dict[str, Any]:
        with self._lock:
            managed_running = self._proc is not None and self._proc.poll() is None
            managed_pid = int(self._proc.pid) if managed_running and self._proc else 0
            has_pipe = bool(managed_running and self._proc is not None and self._proc.stdin is not None)
            cfg = dict(self._cfg)
            err = self._last_error
            msg = self._last_status_msg
            missions = self._missions_seen
            sym_reg = self._sym_registered
        ws_status = self._read_workspace_status(cfg)
        folder = Path(str(cfg.get("agent_folder") or ""))
        external_pid = 0
        if not managed_running:
            ext_pid, _, ws_ext = self._detect_external_swarm(cfg)
            if ext_pid > 0:
                external_pid = ext_pid
                ws_status = ws_ext or ws_status
        eff_running = managed_running or (external_pid > 0)
        eff_pid = managed_pid or external_pid
        eff_msg = msg if managed_running else (f"Running externally (PID {external_pid})" if external_pid > 0 else msg)
        return {
            "running": eff_running,
            "managed_running": managed_running,
            "external_pid": external_pid,
            "pid": eff_pid,
            "embedded_pipe": has_pipe,
            "symbiosis_registered": sym_reg,
            "status_msg": eff_msg,
            "last_error": err,
            "folder": str(folder),
            "missions_seen": missions,
            "swarm_status": ws_status,
        }

    def read_log_tail(self, lines: int = 80) -> str:
        folder = Path(str(self.get_config().get("agent_folder") or ""))
        ws = folder / "workspace"
        parts: List[str] = []
        for fname in ("swarm.log", "launcher_stdio.log"):
            p = ws / fname
            if p.is_file():
                try:
                    txt = p.read_text(encoding="utf-8", errors="replace").splitlines()[-max(10, lines):]
                    if txt:
                        parts.append(f"=== {fname} ===\n" + "\n".join(txt))
                except OSError:
                    pass
        return "\n\n".join(parts) if parts else "No workspace/swarm.log output yet."

    def _on_startup(self) -> None:
        if not bool(self.get_config().get("auto_start", False)):
            return
        def _delayed_start() -> None:
            time.sleep(3.5)
            if self._stop_evt.is_set():
                return
            ok, msg = self.start()
            if not ok and self.ctx is not None:
                self.ctx.log("warning", f"CrazyAlchemyAI auto-start blocked: {msg}")
        threading.Thread(target=_delayed_start, name="ca-ai-autostart", daemon=True).start()

    def _on_shutdown(self) -> None:
        self.stop()

    def _on_symbiosis_mission(self, _mission: Any) -> None:
        with self._lock:
            self._missions_seen += 1

    def on_unload(self) -> None:
        self._unload_evt.set()
        self.stop()

    def create_widget(self, parent: Any = None) -> Any:
        from .widget import CrazyAlchemyAILauncherWidget
        return CrazyAlchemyAILauncherWidget(self, parent=parent)
