"""
Vitorius Firewall Win - Windows Background Service
Runs under LocalSystem to maintain persistent firewall enforcement and
real-time file system protection even before any user logs in.
"""

import sys
import os
import time
import hmac
import secrets
import logging
import threading
import json
from pathlib import Path
from typing import Dict, Optional

# Add project root to sys.path BEFORE importing backend modules
_BOOTSTRAP_DIR = Path(__file__).resolve().parent.parent
if str(_BOOTSTRAP_DIR) not in sys.path:
    sys.path.insert(0, str(_BOOTSTRAP_DIR))
from backend.paths import get_resource_dir, ensure_seeded_data
PROJECT_DIR = get_resource_dir()
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

from backend.core_win import WindowsFirewallCore
from backend.antivirus import AntivirusEngine
from backend.realtime_shield import RealtimeShield

logger = logging.getLogger('vitorius.service')

PIPE_NAME = r"\\.\pipe\VitoriusFirewallWinIPC"

try:
    import win32serviceutil
    import win32service
    import win32event
    import servicemanager
    import win32pipe
    import win32file
    HAS_WIN32SERVICE = True
except ImportError:
    HAS_WIN32SERVICE = False
    logger.warning("pywin32 not installed — Windows Service framework running in daemon simulation mode.")


class CoreServiceDaemon:
    """Core logic of the persistent background service."""

    _PRIVILEGED_ACTIONS = {
        "SET_PANIC",
        "TOGGLE_RULE",
        "BLOCK_APP",
        "UNBLOCK_APP",
        "ALLOW_APP",
        "ADD_PORT_RULE",
        "REMOVE_PORT_RULE",
        "BLOCK_IP",
        "UNBLOCK_IP",
        "BLOCK_GEO",
        "UNBLOCK_GEO",
        "DELETE_RULE",
        "SET_ICMP",
        "KILL_PID",
        "FLEET_SYNC_NOW",
        "FLEET_PUBLISH_AV",
    }

    def __init__(self):
        self.running = False
        self.profiles = None
        self.fw_logger = None
        _disabled_rules = set()
        _active_prof = ""
        try:
            from backend.profiles_win import FirewallLogger, WindowsProfileManager
            from backend.network_safeguards import set_global_active_profile
            self.fw_logger = FirewallLogger()
            _prof_mgr = WindowsProfileManager()
            self.profiles = _prof_mgr
            _disabled_rules = set(_prof_mgr.get_setting("disabled_firewall_rules", []) or ())
            _active_prof = _prof_mgr.get_active_profile() or ""
            if _active_prof:
                set_global_active_profile(_active_prof)
        except Exception as _prof_exc:
            logger.debug(f"Service active profile load notice: {_prof_exc}")
        self.fw_core = WindowsFirewallCore(disabled_rules=_disabled_rules)
        self.fw_core._running_in_service = True
        if _active_prof:
            try:
                self.fw_core.set_active_profile_context(_active_prof)
            except Exception:
                pass
        self.av_engine = AntivirusEngine(data_dir=ensure_seeded_data())
        self.shield = RealtimeShield(self.av_engine, on_threat_cb=self._on_threat)
        self.fleet_manager = None
        try:
            from backend.fleet.config import ROLE_CLIENT, ROLE_SERVER, load_fleet_policy
            f_pol = load_fleet_policy()
            if f_pol.fleet_role == ROLE_SERVER:
                from backend.fleet.server import FleetServerHub
                self.fleet_manager = FleetServerHub(
                    ensure_seeded_data(), f_pol,
                    av_engine=self.av_engine, fw_logger=self.fw_logger, profiles=self.profiles,
                )
            elif f_pol.fleet_role == ROLE_CLIENT:
                from backend.fleet.client import FleetClientAgent
                self.fleet_manager = FleetClientAgent(
                    ensure_seeded_data(), f_pol,
                    fw_core=self.fw_core, av_engine=self.av_engine,
                    profiles=self.profiles, fw_logger=self.fw_logger,
                )
        except Exception as _fl_exc:
            logger.debug(f"Service AlchemyMesh initialization notice: {_fl_exc}")
        self._pipe_thread = None
        self._stop_pipe_event = win32event.CreateEvent(None, 1, 0, None) if HAS_WIN32SERVICE else None
        self._auth_lock = threading.Lock()
        self._auth_tokens: Dict[str, float] = {}
        self._failed_auth_by_user: Dict[str, list[float]] = {}
        self._pipe_sem = threading.Semaphore(16)
        self.ipc_anomaly_callback = None
        self.aegismind_engine = None
        try:
            from backend.aegismind import AegisMindEngine
            _get_s = self.profiles.get_setting if self.profiles else (lambda _k, d=True: d)
            self.aegismind_engine = AegisMindEngine(
                fw_core=self.fw_core,
                fw_logger=self.fw_logger,
                adaptive_engine=getattr(self.profiles, "adaptive", None) if self.profiles else None,
                profiles=self.profiles,
                av_engine=self.av_engine,
                auto_contain=bool(_get_s("aegismind_auto_contain", True)),
                training_mode=bool(_get_s("aegismind_training_mode", False)),
                auto_learn=bool(_get_s("aegismind_auto_learn", True)),
                enable_localhost_decoy=bool(_get_s("aegismind_localhost_decoy", True)),
                enable_stackwalk=bool(_get_s("aegismind_stackwalk_enabled", True)),
                alert_callback=lambda evt: self.fw_logger.log_event(
                    "aegismind_threat",
                    "critical" if ("Training" not in evt.action_taken and ("Frozen" in evt.action_taken or "Containment" in evt.action_taken or "Quarantined" in evt.action_taken or evt.convergence_score >= 0.90)) else "warning",
                    f"AegisMind™ Service [{','.join(evt.phases)}] AI={int(evt.ai_threat_prob * 100)}%: {evt.process_name} (PID {evt.pid}) - {evt.details}",
                ) if self.fw_logger else None,
            )
            self.fw_core.aegismind_engine = self.aegismind_engine
            self.ipc_anomaly_callback = self.aegismind_engine.record_control_plane_probe
        except Exception as _am_exc:
            logger.debug(f"Service AegisMind initialization notice: {_am_exc}")

    def _on_threat(self, threat):
        logger.critical(f"SERVICE DETECTED THREAT: {threat.threat_name} in {threat.file_path}")
        if self.aegismind_engine is not None and hasattr(self.aegismind_engine, "ingest_external_signal"):
            try:
                self.aegismind_engine.ingest_external_signal(
                    source_engine="RealtimeShieldService",
                    signal_type="AV.SignatureOrYaraHit",
                    phase="P2_PAYLOAD_MUTATION",
                    weight=0.90,
                    pid=int(getattr(threat, "pid", 0) or 0),
                    process_name=str(getattr(threat, "file_name", "") or ""),
                    file_path=str(getattr(threat, "file_path", "") or ""),
                    details=f"Service shield caught {threat.threat_name}",
                    confirmed_malicious=True,
                )
            except Exception:
                pass

    def start(self):
        self.running = True
        if HAS_WIN32SERVICE and self._stop_pipe_event:
            win32event.ResetEvent(self._stop_pipe_event)
        logger.info("Vitorius Background Service initializing...")
        self.shield.start()
        if self.aegismind_engine is not None:
            try:
                am_enabled = self.profiles.get_setting("aegismind_enabled", True) if self.profiles else True
                if am_enabled:
                    self.aegismind_engine.start()
            except Exception as exc:
                logger.debug(f"Service AegisMind start notice: {exc}")
        self._pipe_thread = threading.Thread(target=self._ipc_pipe_loop, daemon=True, name="service-pipe")
        self._pipe_thread.start()
        if self.fleet_manager is not None:
            try:
                self.fleet_manager.start()
            except Exception as _fl_start_exc:
                logger.debug(f"Service AlchemyMesh start notice: {_fl_start_exc}")
        if self.profiles is not None and sys.platform == "win32":
            def _restore_dns_on_boot():
                try:
                    from backend.device_options import restore_saved_secure_dns
                    ok, msg = restore_saved_secure_dns(self.profiles, fw_logger=self.fw_logger)
                    # Re-check once after DHCP/Wi-Fi settles following Windows boot
                    if self.running:
                        time.sleep(15.0)
                        if self.running:
                            restore_saved_secure_dns(self.profiles, fw_logger=self.fw_logger)
                    if ok:
                        logger.info(f"Service DNS persistence check: {msg}")
                except Exception as _dns_exc:
                    logger.debug(f"Service Secure DNS restore notice: {_dns_exc}")
                try:
                    from backend.device_options import restore_saved_win11_optimizations
                    # Service runs as LocalSystem: restore machine-wide HKLM/power/hibernation only (never SYSTEM HKCU)
                    restore_saved_win11_optimizations(
                        self.profiles,
                        fw_logger=self.fw_logger,
                        include_hkcu=False,
                        include_hklm=True,
                    )
                except Exception as _opt_exc:
                    logger.debug(f"Service Win11 optimization restore notice: {_opt_exc}")
            threading.Thread(target=_restore_dns_on_boot, daemon=True, name="service-dns-restore").start()
        logger.info("Vitorius Background Service running.")

    def stop(self):
        self.running = False
        if HAS_WIN32SERVICE and self._stop_pipe_event:
            try:
                win32event.SetEvent(self._stop_pipe_event)
            except Exception as e:
                logger.debug(f"Stop pipe event notice: {e}")
        if self.aegismind_engine is not None:
            try:
                self.aegismind_engine.stop()
            except Exception as exc:
                logger.debug(f"Service AegisMind stop notice: {exc}")
        if self.fleet_manager is not None:
            try:
                self.fleet_manager.stop()
            except Exception:
                pass
        self.shield.stop()
        if self._pipe_thread and self._pipe_thread.is_alive():
            self._pipe_thread.join(timeout=2.0)
        if HAS_WIN32SERVICE and self._stop_pipe_event:
            try:
                win32file.CloseHandle(self._stop_pipe_event)
            except Exception:
                pass
            self._stop_pipe_event = None
        logger.info("Vitorius Background Service stopped.")

    @staticmethod
    def _create_pipe_security_attributes():
        """Creates a security descriptor granting Administrators and Authenticated Users IPC access."""
        try:
            import win32security
            import ntsecuritycon
            sd = win32security.SECURITY_DESCRIPTOR()
            dacl = win32security.ACL()
            admins_sid = win32security.ConvertStringSidToSid("S-1-5-32-544")
            system_sid = win32security.ConvertStringSidToSid("S-1-5-18")
            auth_sid = win32security.ConvertStringSidToSid("S-1-5-11")
            dacl.AddAccessAllowedAce(win32security.ACL_REVISION, ntsecuritycon.FILE_ALL_ACCESS, system_sid)
            dacl.AddAccessAllowedAce(win32security.ACL_REVISION, ntsecuritycon.FILE_ALL_ACCESS, admins_sid)
            dacl.AddAccessAllowedAce(
                win32security.ACL_REVISION,
                ntsecuritycon.FILE_GENERIC_READ | ntsecuritycon.FILE_GENERIC_WRITE,
                auth_sid
            )
            sd.SetSecurityDescriptorDacl(1, dacl, 0)
            sa = win32security.SECURITY_ATTRIBUTES()
            sa.SECURITY_DESCRIPTOR = sd
            return sa
        except Exception as e:
            logger.error(f"Failed to create restrictive pipe security descriptor (failing closed): {e}")
            return None

    def _overlapped_wait(self, ol_event, timeout_ms: int = 5000) -> bool:
        """Waits for overlapped I/O event or stop signal; returns True only on I/O completion."""
        wait_res = win32event.WaitForMultipleObjects(
            [ol_event, self._stop_pipe_event], False, timeout_ms
        )
        return wait_res == win32event.WAIT_OBJECT_0 and self.running

    def _overlapped_read(self, pipe, max_bytes: int = 64 * 1024) -> Optional[bytes]:
        """Reads a complete message from a FILE_FLAG_OVERLAPPED pipe handle without truncation or dangling I/O."""
        import pywintypes
        import winerror

        ev = win32event.CreateEvent(None, 1, 0, None)
        chunks = []
        total = 0
        try:
            while total < max_bytes:
                win32event.ResetEvent(ev)
                ol = pywintypes.OVERLAPPED()
                ol.hEvent = ev
                buf = win32file.AllocateReadBuffer(min(65536, max_bytes - total))
                more = False
                try:
                    hr, _ = win32file.ReadFile(pipe, buf, ol)
                except pywintypes.error as e:
                    if e.winerror == winerror.ERROR_IO_PENDING:
                        hr = winerror.ERROR_IO_PENDING
                    elif e.winerror == winerror.ERROR_MORE_DATA:
                        hr = winerror.ERROR_MORE_DATA
                        more = True
                    else:
                        raise
                if hr == winerror.ERROR_IO_PENDING:
                    if not self._overlapped_wait(ev):
                        try:
                            win32file.CancelIo(pipe)
                            win32file.GetOverlappedResult(pipe, ol, True)
                        except Exception:
                            pass
                        return None
                try:
                    nbytes = win32file.GetOverlappedResult(pipe, ol, True)
                except pywintypes.error as e:
                    if e.winerror == winerror.ERROR_MORE_DATA:
                        more = True
                        nbytes = len(buf)
                    else:
                        raise
                chunks.append(bytes(buf[:nbytes]))
                total += nbytes
                if not more:
                    break
            return b"".join(chunks)
        finally:
            try:
                win32file.CloseHandle(ev)
            except Exception:
                pass

    def _overlapped_write(self, pipe, payload: bytes) -> bool:
        """Writes a full payload to a FILE_FLAG_OVERLAPPED named pipe handle safely."""
        import pywintypes
        import winerror

        ev = win32event.CreateEvent(None, 1, 0, None)
        try:
            ol = pywintypes.OVERLAPPED()
            ol.hEvent = ev
            try:
                hr, _ = win32file.WriteFile(pipe, payload, ol)
            except pywintypes.error as e:
                if e.winerror == winerror.ERROR_IO_PENDING:
                    hr = winerror.ERROR_IO_PENDING
                else:
                    raise
            if hr == winerror.ERROR_IO_PENDING and not self._overlapped_wait(ev):
                try:
                    win32file.CancelIo(pipe)
                    win32file.GetOverlappedResult(pipe, ol, True)
                except Exception:
                    pass
                return False
            win32file.GetOverlappedResult(pipe, ol, True)
            return True
        finally:
            try:
                win32file.CloseHandle(ev)
            except Exception:
                pass

    def _handle_pipe_client(self, pipe):
        """Processes a single connected pipe client safely in a worker thread."""
        try:
            # Must read at least one message from the pipe before calling ImpersonateNamedPipeClient
            raw_req = self._overlapped_read(pipe, 64 * 1024)
            if raw_req is None:
                return
            caller_is_admin = self._is_pipe_caller_admin(pipe)
            req_text = raw_req.decode('utf-8', errors='replace').strip()
            resp = self._handle_ipc_request(req_text, caller_is_admin=caller_is_admin)
            self._overlapped_write(pipe, json.dumps(resp).encode('utf-8'))
            win32file.FlushFileBuffers(pipe)
            win32pipe.DisconnectNamedPipe(pipe)
        except Exception as e:
            if self.running:
                logger.debug(f"Service IPC client notice: {e}")
        finally:
            try:
                win32file.CloseHandle(pipe)
            except Exception:
                pass
            try:
                self._pipe_sem.release()
            except Exception:
                pass

    def _ipc_pipe_loop(self):
        """Listens on Windows Named Pipe using overlapped I/O so stop() unblocks cleanly."""
        if not HAS_WIN32SERVICE:
            return

        import pywintypes
        import winerror
        sa = self._create_pipe_security_attributes()
        if sa is None:
            logger.error("Refusing to open service IPC pipe without explicit restrictive security descriptor.")
            return

        first_instance = True
        while self.running:
            pipe = None
            ol_event = None
            handed_off = False
            try:
                open_flags = win32pipe.PIPE_ACCESS_DUPLEX | win32file.FILE_FLAG_OVERLAPPED
                if first_instance:
                    open_flags |= 0x00080000  # FILE_FLAG_FIRST_PIPE_INSTANCE
                pipe_mode = (
                    win32pipe.PIPE_TYPE_MESSAGE
                    | win32pipe.PIPE_READMODE_MESSAGE
                    | win32pipe.PIPE_WAIT
                    | 0x00000008  # PIPE_REJECT_REMOTE_CLIENTS
                )
                pipe = win32pipe.CreateNamedPipe(
                    PIPE_NAME,
                    open_flags,
                    pipe_mode,
                    win32pipe.PIPE_UNLIMITED_INSTANCES,
                    65536, 65536, 0, sa
                )
                first_instance = False
                ol_event = win32event.CreateEvent(None, 1, 0, None)
                ol = pywintypes.OVERLAPPED()
                ol.hEvent = ol_event

                pending = False
                try:
                    rc = win32pipe.ConnectNamedPipe(pipe, ol)
                    if rc == winerror.ERROR_IO_PENDING:
                        pending = True
                    elif rc not in (0, winerror.ERROR_PIPE_CONNECTED):
                        raise pywintypes.error(rc, "ConnectNamedPipe", "Unexpected connect status")
                except pywintypes.error as e:
                    if e.winerror == winerror.ERROR_PIPE_CONNECTED:
                        pending = False
                    elif e.winerror == winerror.ERROR_IO_PENDING:
                        pending = True
                    else:
                        raise

                if pending:
                    wait_res = win32event.WaitForMultipleObjects(
                        [ol_event, self._stop_pipe_event], False, win32event.INFINITE
                    )
                    if wait_res != win32event.WAIT_OBJECT_0 or not self.running:
                        break
                    win32file.GetOverlappedResult(pipe, ol, True)

                if not self.running:
                    break

                if not self._pipe_sem.acquire(timeout=2.0):
                    try:
                        win32pipe.DisconnectNamedPipe(pipe)
                    except Exception:
                        pass
                    continue

                handed_off = True
                client_pipe = pipe
                pipe = None
                try:
                    threading.Thread(
                        target=self._handle_pipe_client,
                        args=(client_pipe,),
                        daemon=True,
                        name="service-pipe-worker",
                    ).start()
                except Exception:
                    self._pipe_sem.release()
                    try:
                        win32file.CloseHandle(client_pipe)
                    except Exception:
                        pass
                    raise
            except Exception as e:
                if handed_off:
                    try:
                        self._pipe_sem.release()
                    except Exception:
                        pass
                if self.running:
                    logger.debug(f"Service IPC pipe notice: {e}")
                    time.sleep(0.25)
            finally:
                if pipe is not None:
                    try:
                        win32file.CloseHandle(pipe)
                    except Exception:
                        pass
                if ol_event is not None:
                    try:
                        win32file.CloseHandle(ol_event)
                    except Exception:
                        pass

    @staticmethod
    def _is_pipe_caller_admin(pipe) -> bool:
        """Verifies via Win32 pipe client impersonation whether caller holds an elevated Admin/System token."""
        if not HAS_WIN32SERVICE or pipe is None:
            return False
        impersonating = False
        try:
            import win32security
            import win32api
            import win32con
            win32pipe.ImpersonateNamedPipeClient(pipe)
            impersonating = True
            h_tok = win32security.OpenThreadToken(
                win32api.GetCurrentThread(),
                win32con.TOKEN_QUERY,
                True,
            )
            try:
                for sid_str in ("S-1-5-32-544", "S-1-5-18"):
                    sid = win32security.ConvertStringSidToSid(sid_str)
                    if win32security.CheckTokenMembership(h_tok, sid):
                        return True
                return False
            finally:
                win32api.CloseHandle(h_tok)
        except Exception as e:
            logger.debug(f"IPC caller admin check notice: {e}")
            return False
        finally:
            if impersonating:
                try:
                    import win32security
                    win32security.RevertToSelf()
                except Exception:
                    pass

    def _validate_auth_token(self, token: str) -> bool:
        """Checks whether an ephemeral IPC session token matches an active non-expired token."""
        tok = (token or "").strip()
        if not tok:
            return False
        now = time.time()
        with self._auth_lock:
            expired = [k for k, exp in self._auth_tokens.items() if exp <= now]
            for k in expired:
                del self._auth_tokens[k]
            for active_tok in self._auth_tokens:
                if hmac.compare_digest(tok, active_tok):
                    return True
        return False

    def _authenticate_admin_credentials(self, username: str, password: str) -> dict:
        """Validates Windows Administrator credentials with canonicalized per-account & global throttling."""
        raw_user = (username or "").strip().lower()
        if "\\" in raw_user:
            user_key = raw_user.rsplit("\\", 1)[-1].strip() or "<empty>"
        elif "@" in raw_user:
            user_key = raw_user.split("@", 1)[0].strip() or "<empty>"
        else:
            user_key = raw_user or "<empty>"
        now = time.time()
        with self._auth_lock:
            # Prune expired tracking entries across accounts to keep memory bounded
            stale_keys = [
                k for k, ts_list in self._failed_auth_by_user.items()
                if not any(now - t <= 60.0 for t in ts_list)
            ]
            for k in stale_keys:
                del self._failed_auth_by_user[k]

            recent = [t for t in self._failed_auth_by_user.get(user_key, []) if now - t <= 60.0]
            self._failed_auth_by_user[user_key] = recent
            global_recent = [t for t in self._failed_auth_by_user.get("<global>", []) if now - t <= 60.0]
            self._failed_auth_by_user["<global>"] = global_recent
            if len(recent) >= 5 or len(global_recent) >= 20:
                return {"status": "rate_limited", "message": "Too many failed authentication attempts. Wait 60 seconds."}

        from backend.admin_auth import verify_windows_admin_credentials
        ok, msg = verify_windows_admin_credentials(username, password)
        if not ok:
            with self._auth_lock:
                if len(self._failed_auth_by_user) > 256:
                    # Evict oldest idle usernames ONLY rather than wiping active admin lockouts on username spray
                    oldest_users = sorted(
                        [(k, v) for k, v in self._failed_auth_by_user.items() if k != "<global>"],
                        key=lambda kv: max(kv[1]) if kv[1] else 0.0,
                    )[:128]
                    for old_k, _ in oldest_users:
                        self._failed_auth_by_user.pop(old_k, None)
                ts_now = time.time()
                lst = [t for t in self._failed_auth_by_user.get(user_key, []) if ts_now - t <= 60.0]
                lst.append(ts_now)
                self._failed_auth_by_user[user_key] = lst
                glst = [t for t in self._failed_auth_by_user.get("<global>", []) if ts_now - t <= 60.0]
                glst.append(ts_now)
                self._failed_auth_by_user["<global>"] = glst
            if self.ipc_anomaly_callback:
                try:
                    self.ipc_anomaly_callback("ServiceIPC.AuthFailure", f"Failed admin authentication for '{user_key}'")
                except Exception:
                    pass
            return {"status": "unauthorized", "message": msg}

        token = secrets.token_hex(32)
        ttl_sec = 900
        with self._auth_lock:
            self._failed_auth_by_user.pop(user_key, None)
            now_tok = time.time()
            expired_toks = [k for k, exp in self._auth_tokens.items() if exp <= now_tok]
            for k in expired_toks:
                self._auth_tokens.pop(k, None)
            if len(self._auth_tokens) >= 64:
                oldest_tok = min(self._auth_tokens.items(), key=lambda kv: kv[1])[0]
                self._auth_tokens.pop(oldest_tok, None)
            self._auth_tokens[token] = now_tok + ttl_sec
        return {"status": "ok", "auth_token": token, "ttl_seconds": ttl_sec}

    def _handle_ipc_request(self, request_str: str, caller_is_admin: bool = False) -> dict:
        try:
            req = json.loads(request_str)
            action = str(req.get("action") or "").strip().upper()
            if action == "GET_STATUS":
                return {
                    "status": "ok",
                    "panic_mode": self.fw_core.get_panic_mode(),
                    "shield_active": self.shield.is_running,
                    "aegismind_active": bool(self.aegismind_engine and self.aegismind_engine.is_running()),
                }
            if action == "AUTHENTICATE_ADMIN":
                return self._authenticate_admin_credentials(
                    str(req.get("username", "")),
                    str(req.get("password", "")),
                )

            if action in self._PRIVILEGED_ACTIONS:
                token_valid = self._validate_auth_token(str(req.get("auth_token", "")))
                if not caller_is_admin and not token_valid:
                    logger.warning(f"Rejected unauthorized service IPC action '{action}' from non-admin caller.")
                    if self.ipc_anomaly_callback:
                        try:
                            self.ipc_anomaly_callback("ServiceIPC.UnauthorizedAction", f"Rejected unauthorized '{action}' over service IPC")
                        except Exception:
                            pass
                    return {"status": "unauthorized", "message": "Administrator privilege or verified token required."}

            if action == "SET_PANIC":
                enable = bool(req.get("enable", False))
                ok = self.fw_core.set_panic_mode(enable)
                actual = self.fw_core.get_panic_mode(force_refresh=True)
                return {"status": "ok" if ok else "error", "panic_mode": actual}
            elif action == "TOGGLE_RULE":
                rule_name = str(req.get("rule_name", "")).strip()
                enable = bool(req.get("enabled", True))
                ok = bool(rule_name) and self.fw_core.toggle_rule_enabled(rule_name, enable)
                return {"status": "ok" if ok else "error", "rule_name": rule_name, "enabled": enable}
            elif action == "BLOCK_APP":
                app_name = str(req.get("app_name", "")).strip()
                exec_path = str(req.get("exec_path", "")).strip()
                ok = bool(app_name and exec_path) and self.fw_core.block_app(app_name, exec_path)
                return {"status": "ok" if ok else "error"}
            elif action == "UNBLOCK_APP":
                app_name = str(req.get("app_name", "")).strip()
                exec_path = str(req.get("exec_path", "")).strip()
                ok = bool(app_name or exec_path) and self.fw_core.unblock_app(app_name, exec_path)
                return {"status": "ok" if ok else "error"}
            elif action == "ALLOW_APP":
                app_name = str(req.get("app_name", "")).strip()
                exec_path = str(req.get("exec_path", "")).strip()
                ok = bool(app_name and exec_path) and self.fw_core.allow_app(app_name, exec_path)
                return {"status": "ok" if ok else "error"}
            elif action == "ADD_PORT_RULE":
                port_s = str(req.get("port", "")).strip()
                proto_s = str(req.get("protocol", "TCP")).strip()
                act_s = str(req.get("fw_action", "allow")).strip()
                dir_s = str(req.get("direction", "in")).strip()
                rn_s = req.get("rule_name")
                if rn_s is not None:
                    rn_s = str(rn_s).strip()
                ok = self.fw_core.add_port_rule(
                    port=port_s,
                    protocol=proto_s,
                    action=act_s,
                    direction=dir_s,
                    rule_name=rn_s,
                )
                return {"status": "ok" if ok else "error"}
            elif action == "REMOVE_PORT_RULE":
                ok = self.fw_core.remove_port_rule(
                    port=str(req.get("port", "")).strip(),
                    protocol=str(req.get("protocol", "TCP")).strip(),
                    direction=str(req.get("direction", "in")).strip(),
                    rule_name=req.get("rule_name"),
                )
                return {"status": "ok" if ok else "error"}
            elif action == "BLOCK_IP":
                ok = self.fw_core.block_ip(str(req.get("ip", "")).strip())
                return {"status": "ok" if ok else "error"}
            elif action == "UNBLOCK_IP":
                ok = self.fw_core.unblock_ip(str(req.get("ip", "")).strip())
                return {"status": "ok" if ok else "error"}
            elif action == "BLOCK_GEO":
                cc = str(req.get("country_code", "")).strip()
                cidrs = req.get("cidrs") if isinstance(req.get("cidrs"), list) else []
                replace_ex = bool(req.get("replace", True))
                ok, cnt = self.fw_core.block_geo_cidrs(cc, cidrs, replace_existing=replace_ex)
                return {"status": "ok" if ok else "error", "rule_pairs": cnt}
            elif action == "UNBLOCK_GEO":
                cc = str(req.get("country_code", "")).strip()
                ok, cnt = self.fw_core.unblock_geo(cc)
                return {"status": "ok" if ok else "error", "removed": cnt}
            elif action == "DELETE_RULE":
                rule_name = str(req.get("rule_name", "")).strip()
                ok = bool(rule_name) and self.fw_core.delete_rule_by_name(rule_name)
                return {"status": "ok" if ok else "error"}
            elif action == "SET_ICMP":
                enable = bool(req.get("block", True))
                ok = self.fw_core.block_icmp(enable)
                return {"status": "ok" if ok else "error"}
            elif action == "KILL_PID":
                from backend.core_win import terminate_process_pid
                ok, msg = terminate_process_pid(int(req.get("pid", 0)), allow_ipc=False, allow_uac=False)
                return {"status": "ok" if ok else "error", "message": msg}
            elif action == "FLEET_STATUS":
                fm = self.fleet_manager
                if fm is None:
                    return {"status": "ok", "role": "standalone", "running": False}
                token_valid = self._validate_auth_token(str(req.get("auth_token", "")))
                is_priv = bool(caller_is_admin or token_valid)
                running_flag = bool(getattr(fm, "is_running", False))
                role_val = str(getattr(getattr(fm, "policy", None), "fleet_role", "standalone") or "standalone")
                if not is_priv:
                    return {"status": "ok", "role": role_val, "running": running_flag}
                if hasattr(fm, "get_fleet_overview"):
                    ov = dict(fm.get_fleet_overview())
                    ov.setdefault("running", running_flag)
                    return {"status": "ok", **ov}
                if hasattr(fm, "get_status"):
                    st = dict(fm.get_status())
                    st.setdefault("running", running_flag)
                    return {"status": "ok", **st}
                return {"status": "ok", "role": role_val, "running": running_flag}
            elif action == "FLEET_SYNC_NOW":
                if self.fleet_manager is not None and hasattr(self.fleet_manager, "sync_once"):
                    return {"status": "ok", **self.fleet_manager.sync_once()}
                return {"status": "error", "message": "Client agent not active in service"}
            elif action == "FLEET_PUBLISH_AV":
                if self.fleet_manager is not None and hasattr(self.fleet_manager, "publish_all_av_artifacts"):
                    return {"status": "ok", "roots": self.fleet_manager.publish_all_av_artifacts()}
                return {"status": "error", "message": "Server hub not active in service"}
            return {"status": "unknown_action"}
        except Exception as e:
            return {"status": "error", "message": str(e)}


if HAS_WIN32SERVICE:
    class VitoriusWindowsService(win32serviceutil.ServiceFramework):
        _svc_name_ = "VitoriusFirewallService"
        _svc_display_name_ = "Vitorius Firewall & Antivirus Core Service"
        _svc_description_ = "Maintains persistent enterprise firewall policies and real-time antivirus file protection."

        def __init__(self, args):
            super().__init__(args)
            self.stop_event = win32event.CreateEvent(None, 0, 0, None)
            self.daemon = CoreServiceDaemon()

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            win32event.SetEvent(self.stop_event)
            self.daemon.stop()
            self.ReportServiceStatus(win32service.SERVICE_STOPPED)

        def SvcDoRun(self):
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, '')
            )
            self.daemon.start()
            win32event.WaitForSingleObject(self.stop_event, win32event.INFINITE)


def handle_service_cli():
    if not HAS_WIN32SERVICE:
        print("pywin32 is required to install or manage Windows Services.")
        return

    # Check if running as a Windows Service under SCM (e.g. "--service run")
    if len(sys.argv) > 2 and sys.argv[2] == "run":
        try:
            servicemanager.Initialize()
            servicemanager.PrepareToHostSingle(VitoriusWindowsService)
            servicemanager.StartServiceCtrlDispatcher()
            return
        except Exception as e:
            logger.error(f"Error starting service control dispatcher: {e}")
            return

    # Strip '--service' argument so HandleCommandLine gets standard verbs:
    # e.g. ['app.exe', '--service', 'install'] -> ['app.exe', 'install']
    filtered_argv = [sys.argv[0]] + [arg for arg in sys.argv[1:] if not arg.startswith("--service")]
    if len(filtered_argv) == 1:
        filtered_argv.append("debug")

    win32serviceutil.HandleCommandLine(VitoriusWindowsService, argv=filtered_argv)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1].startswith("--service"):
        handle_service_cli()
    else:
        d = CoreServiceDaemon()
        d.start()
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            d.stop()
