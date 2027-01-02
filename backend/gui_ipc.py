"""Local single-instance IPC handoff for Crazy Alchemy GUI actions."""

from __future__ import annotations

import hmac
import json
import logging
import os
import secrets
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Optional, Sequence, Tuple

logger = logging.getLogger("vitorius.win.gui_ipc")

_NON_GUI_FLAGS = frozenset({
    "-h", "--help", "-v", "--version",
    "-m", "--minimized", "--tray",
    "--uninstall", "-u", "--update", "--fleet-init", "--traces-only", "--unpin-taskbar",
    "--offline-scan",
    "--panic", "--enable-panic", "--unpanic", "--disable-panic",
})

try:
    if sys.platform == "win32":
        import ntsecuritycon
        import pywintypes
        import win32api
        import win32event
        import win32file
        import win32pipe
        import win32security
        import winerror
        HAS_WIN32_PIPE = True
    else:
        HAS_WIN32_PIPE = False
except ImportError:
    HAS_WIN32_PIPE = False


def get_gui_ipc_state_path(state_path: Optional[Path] = None) -> Path:
    """Returns per-user private path for GUI IPC endpoint metadata (never TEMP)."""
    if state_path is not None:
        return Path(state_path)
    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app_data:
        base_dir = Path(local_app_data) / "CrazyAlchemy"
    else:
        base_dir = Path.home() / ".crazy_alchemy"
    base_dir.mkdir(parents=True, exist_ok=True)
    return base_dir / "gui_ipc.json"


def parse_cli_ipc_command(argv: Sequence[str]) -> Optional[Tuple[str, str]]:
    """Extracts a single-instance handoff command from CLI arguments, or None for CLI-only modes."""
    args = list(argv or [])
    if len(args) > 1 and str(args[1]).startswith("--service"):
        return None
    if any(arg in _NON_GUI_FLAGS for arg in args[1:]):
        return None

    if "--scan" in args:
        idx = args.index("--scan")
        if idx + 1 < len(args):
            target = str(args[idx + 1]).strip()
            if target and "\x00" not in target:
                return ("scan", target)
    return ("activate", "")


def _get_token_integrity_and_appcontainer():
    """Returns (integrity_rid, appcontainer_sids)."""
    if not HAS_WIN32_PIPE:
        return 0, []
    h_tok = None
    try:
        h_tok = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
        il_rid = 0x2000  # SECURITY_MANDATORY_MEDIUM_RID
        try:
            il_info = win32security.GetTokenInformation(h_tok, win32security.TokenIntegrityLevel)
            if il_info and il_info[0]:
                sid_s = win32security.ConvertSidToStringSid(il_info[0])
                il_rid = int(sid_s.rsplit("-", 1)[-1])
        except Exception:
            pass
        ac_sids = []
        try:
            def_dacl = win32security.GetTokenInformation(h_tok, win32security.TokenDefaultDacl)
            if def_dacl:
                for i in range(def_dacl.GetAceCount()):
                    sid = def_dacl.GetAce(i)[2]
                    if win32security.ConvertSidToStringSid(sid).startswith("S-1-15-2-"):
                        ac_sids.append(sid)
        except Exception:
            pass
        return il_rid, ac_sids
    finally:
        if h_tok is not None:
            try:
                win32api.CloseHandle(h_tok)
            except Exception:
                pass


def _build_current_user_pipe_sa():
    """Creates a DACL granting access strictly to current user, SYSTEM, and Administrators."""
    if not HAS_WIN32_PIPE:
        return None
    h_tok = None
    try:
        h_tok = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
        user_sid = win32security.GetTokenInformation(h_tok, win32security.TokenUser)[0]
        _, ac_sids = _get_token_integrity_and_appcontainer()

        dacl = win32security.ACL()
        dacl.AddAccessAllowedAce(
            win32security.ACL_REVISION,
            ntsecuritycon.FILE_ALL_ACCESS,
            win32security.ConvertStringSidToSid("S-1-5-18"),
        )
        dacl.AddAccessAllowedAce(
            win32security.ACL_REVISION,
            ntsecuritycon.FILE_ALL_ACCESS,
            win32security.ConvertStringSidToSid("S-1-5-32-544"),
        )
        dacl.AddAccessAllowedAce(
            win32security.ACL_REVISION,
            ntsecuritycon.FILE_GENERIC_READ | ntsecuritycon.FILE_GENERIC_WRITE,
            user_sid,
        )
        for ac_sid in ac_sids:
            dacl.AddAccessAllowedAce(win32security.ACL_REVISION, ntsecuritycon.FILE_ALL_ACCESS, ac_sid)

        sd = win32security.SECURITY_DESCRIPTOR()
        sd.SetSecurityDescriptorDacl(1, dacl, 0)
        sa = win32security.SECURITY_ATTRIBUTES()
        sa.SECURITY_DESCRIPTOR = sd
        return sa
    except Exception as e:
        logger.debug(f"Could not build user-SID pipe DACL: {e}")
        return None
    finally:
        if h_tok is not None:
            try:
                win32api.CloseHandle(h_tok)
            except Exception:
                pass


class GuiIpcServer:
    """Authenticated single-instance IPC server using Windows Named Pipes (or loopback TCP fallback)."""

    def __init__(
        self,
        on_command: Callable[[str, str], None],
        state_path: Optional[Path] = None,
        anomaly_callback: Optional[Callable[[str, str], None]] = None,
    ):
        self._on_command = on_command
        self.anomaly_callback = anomaly_callback
        self.state_path = get_gui_ipc_state_path(state_path)
        self.token = secrets.token_hex(24)
        self.pid = os.getpid()
        self.port: Optional[int] = None
        self.pipe_name: Optional[str] = None
        self._sock: Optional[socket.socket] = None
        self._stop_event = win32event.CreateEvent(None, 1, 0, None) if HAS_WIN32_PIPE else None
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._worker_sem = threading.Semaphore(8)

    def start(self) -> int:
        if self._running:
            return int(self.port or 0)

        if HAS_WIN32_PIPE:
            sa = _build_current_user_pipe_sa()
            if sa is None:
                raise RuntimeError("Refusing to create GUI IPC pipe without explicit user-SID DACL.")
            self.pipe_name = rf"\\.\pipe\CrazyAlchemyGUI_{self.pid}_{secrets.token_hex(4)}"
            if self._stop_event:
                win32event.ResetEvent(self._stop_event)
            first_pipe = self._create_pipe_instance(sa)
            try:
                self._running = True
                self._write_state()
                self._thread = threading.Thread(
                    target=self._pipe_accept_loop,
                    args=(sa, first_pipe),
                    daemon=True,
                    name="gui-ipc-pipe",
                )
                self._thread.start()
            except Exception:
                self._running = False
                try:
                    win32file.CloseHandle(first_pipe)
                except Exception:
                    pass
                raise
            return 0

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            srv.bind(("127.0.0.1", 0))
            srv.listen(8)
            srv.settimeout(0.5)
            self.port = int(srv.getsockname()[1])
            self._sock = srv
            self._running = True
            self._write_state()
            self._thread = threading.Thread(target=self._tcp_accept_loop, daemon=True, name="gui-ipc-tcp")
            self._thread.start()
            return self.port
        except Exception:
            try:
                srv.close()
            except Exception:
                pass
            raise

    def _write_state(self):
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "pipe_name": self.pipe_name,
            "port": self.port,
            "token": self.token,
            "pid": self.pid,
        }
        tmp_path = self.state_path.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(payload), encoding="utf-8")
        tmp_path.replace(self.state_path)

    def _process_raw_payload(self, raw: bytes) -> bytes:
        try:
            req = json.loads(raw.decode("utf-8", errors="replace"))
            if not isinstance(req, dict):
                return b'{"status":"error","error":"invalid_payload"}'

            req_token = str(req.get("token", ""))
            if not req_token or not hmac.compare_digest(req_token, self.token):
                if self.anomaly_callback:
                    try:
                        self.anomaly_callback("GuiIPC.UnauthorizedToken", "Invalid token sent to GUI IPC endpoint")
                    except Exception:
                        pass
                return b'{"status":"unauthorized"}'

            action = str(req.get("action", "")).strip().lower()
            if action == "activate":
                self._on_command("activate", "")
                return b'{"status":"ok"}'

            if action == "scan":
                target = str(req.get("path", "")).strip()
                if (
                    not target
                    or "\x00" in target
                    or len(target) > 32768
                    or target.startswith("\\\\")
                    or target.startswith("//")
                ):
                    if self.anomaly_callback:
                        try:
                            self.anomaly_callback("GuiIPC.InvalidScanPath", f"Blocked suspicious scan path over GUI IPC: {target[:80]!r}")
                        except Exception:
                            pass
                    return b'{"status":"error","error":"invalid_path"}'
                self._on_command("scan", target)
                return b'{"status":"ok"}'

            return b'{"status":"error","error":"unsupported_action"}'
        except Exception as e:
            logger.debug(f"GUI IPC payload notice: {e}")
            return b'{"status":"error"}'

    def _create_pipe_instance(self, sa):
        """Creates a named pipe instance with Medium-IL compatibility label when elevated."""
        pipe = win32pipe.CreateNamedPipe(
            self.pipe_name,
            win32pipe.PIPE_ACCESS_DUPLEX | win32file.FILE_FLAG_OVERLAPPED,
            win32pipe.PIPE_TYPE_MESSAGE | win32pipe.PIPE_READMODE_MESSAGE | win32pipe.PIPE_WAIT | 0x00000008,
            win32pipe.PIPE_UNLIMITED_INSTANCES,
            16384, 16384, 0, sa,
        )
        # Lower High->Medium mandatory label when elevated so non-elevated Explorer can reach GUI in same user session
        try:
            il_rid, _ = _get_token_integrity_and_appcontainer()
            if il_rid >= 0x2000:
                ml_sd = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
                    "S:(ML;;NW;;;ME)", win32security.SDDL_REVISION_1
                )
                sacl = ml_sd.GetSecurityDescriptorSacl()
                if sacl is not None:
                    win32security.SetSecurityInfo(
                        pipe,
                        win32security.SE_KERNEL_OBJECT,
                        win32security.LABEL_SECURITY_INFORMATION,
                        None, None, None, sacl,
                    )
        except Exception:
            pass
        return pipe

    def _pipe_accept_loop(self, sa=None, initial_pipe=None):
        if sa is None:
            sa = _build_current_user_pipe_sa()
        if sa is None:
            logger.error("Refusing to create GUI IPC pipe without explicit user-SID DACL.")
            self._running = False
            if initial_pipe is not None:
                try:
                    win32file.CloseHandle(initial_pipe)
                except Exception:
                    pass
            return

        next_pipe = initial_pipe
        try:
            while self._running and self.pipe_name:
                pipe = None
                ol_event = None
                try:
                    pipe = next_pipe if next_pipe is not None else self._create_pipe_instance(sa)
                    next_pipe = None

                    ol_event = win32event.CreateEvent(None, 1, 0, None)
                    ol = pywintypes.OVERLAPPED()
                    ol.hEvent = ol_event

                    pending = False
                    try:
                        rc = win32pipe.ConnectNamedPipe(pipe, ol)
                        if rc == winerror.ERROR_IO_PENDING:
                            pending = True
                        elif rc not in (0, winerror.ERROR_PIPE_CONNECTED):
                            raise pywintypes.error(rc, "ConnectNamedPipe", "Unexpected status")
                    except pywintypes.error as e:
                        if e.winerror == winerror.ERROR_PIPE_CONNECTED:
                            pending = False
                        elif e.winerror == winerror.ERROR_IO_PENDING:
                            pending = True
                        else:
                            raise

                    if pending:
                        res = win32event.WaitForMultipleObjects(
                            [ol_event, self._stop_event], False, win32event.INFINITE
                        )
                        if res != win32event.WAIT_OBJECT_0 or not self._running:
                            break
                        win32file.GetOverlappedResult(pipe, ol, True)

                    if not self._running:
                        break

                    client_pipe = pipe
                    pipe = None
                    # Pre-create the next instance while client_pipe is still open so the pipe name never disappears
                    try:
                        next_pipe = self._create_pipe_instance(sa)
                    except Exception:
                        next_pipe = None

                    if not self._worker_sem.acquire(blocking=False):
                        try:
                            win32pipe.DisconnectNamedPipe(client_pipe)
                        except Exception:
                            pass
                        try:
                            win32file.CloseHandle(client_pipe)
                        except Exception:
                            pass
                        continue

                    def _run_pipe(p_h=client_pipe):
                        try:
                            self._handle_pipe_client(p_h)
                        finally:
                            self._worker_sem.release()

                    threading.Thread(
                        target=_run_pipe,
                        daemon=True,
                        name="gui-ipc-pipe-worker",
                    ).start()
                except Exception as e:
                    if self._running:
                        logger.debug(f"GUI IPC pipe loop notice: {e}")
                        time.sleep(0.1)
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
        finally:
            if next_pipe is not None:
                try:
                    win32file.CloseHandle(next_pipe)
                except Exception:
                    pass

    def _handle_pipe_client(self, pipe):
        ev = None
        try:
            ev = win32event.CreateEvent(None, 1, 0, None)
            buf_chunks = []
            total = 0
            while total < 65536:
                win32event.ResetEvent(ev)
                ol = pywintypes.OVERLAPPED()
                ol.hEvent = ev
                buf = win32file.AllocateReadBuffer(16384)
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
                    res = win32event.WaitForMultipleObjects([ev, self._stop_event], False, 1500)
                    if res != win32event.WAIT_OBJECT_0:
                        try:
                            win32file.CancelIo(pipe)
                            win32file.GetOverlappedResult(pipe, ol, True)
                        except Exception:
                            pass
                        return
                try:
                    nbytes = win32file.GetOverlappedResult(pipe, ol, True)
                except pywintypes.error as e:
                    if e.winerror == winerror.ERROR_MORE_DATA:
                        more = True
                        nbytes = len(buf)
                    else:
                        raise
                buf_chunks.append(bytes(buf[:nbytes]))
                total += nbytes
                if not more:
                    break
            resp = self._process_raw_payload(b"".join(buf_chunks))

            win32event.ResetEvent(ev)
            ol_w = pywintypes.OVERLAPPED()
            ol_w.hEvent = ev
            try:
                hr_w, _ = win32file.WriteFile(pipe, resp, ol_w)
            except pywintypes.error as e:
                if e.winerror == winerror.ERROR_IO_PENDING:
                    hr_w = winerror.ERROR_IO_PENDING
                else:
                    raise
            if hr_w == winerror.ERROR_IO_PENDING:
                res_w = win32event.WaitForMultipleObjects([ev, self._stop_event], False, 1500)
                if res_w != win32event.WAIT_OBJECT_0:
                    try:
                        win32file.CancelIo(pipe)
                        win32file.GetOverlappedResult(pipe, ol_w, True)
                    except Exception:
                        pass
                    return
            win32file.GetOverlappedResult(pipe, ol_w, True)
            win32file.FlushFileBuffers(pipe)
            win32pipe.DisconnectNamedPipe(pipe)
        except Exception as e:
            if self._running:
                logger.debug(f"GUI IPC pipe client notice: {e}")
        finally:
            if ev is not None:
                try:
                    win32file.CloseHandle(ev)
                except Exception:
                    pass
            try:
                win32file.CloseHandle(pipe)
            except Exception:
                pass

    def _tcp_accept_loop(self):
        while self._running and self._sock is not None:
            try:
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            except Exception as e:
                if self._running:
                    logger.debug(f"GUI IPC accept notice: {e}")
                continue

            if addr and addr[0] != "127.0.0.1":
                conn.close()
                continue
            if not self._worker_sem.acquire(blocking=False):
                conn.close()
                continue
            def _run_tcp(c=conn):
                try:
                    self._handle_tcp_client(c)
                finally:
                    self._worker_sem.release()
            threading.Thread(
                target=_run_tcp,
                daemon=True,
                name="gui-ipc-tcp-worker",
            ).start()

    def _handle_tcp_client(self, conn: socket.socket):
        try:
            conn.settimeout(1.5)
            chunks = []
            total = 0
            while total < 65536:
                part = conn.recv(16384)
                if not part:
                    break
                chunks.append(part)
                total += len(part)
                if b"\n" in part:
                    break
            raw = b"".join(chunks)
            if raw:
                conn.sendall(self._process_raw_payload(raw))
        except Exception as e:
            logger.debug(f"GUI IPC tcp client notice: {e}")
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def stop(self):
        self._running = False
        if self._stop_event is not None:
            try:
                win32event.SetEvent(self._stop_event)
            except Exception:
                pass
        if self._sock is not None:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        if self._stop_event is not None:
            try:
                win32file.CloseHandle(self._stop_event)
            except Exception:
                pass
            self._stop_event = None
        try:
            if self.state_path.exists():
                data = json.loads(self.state_path.read_text(encoding="utf-8"))
                if data.get("pid") == self.pid:
                    self.state_path.unlink(missing_ok=True)
        except Exception:
            pass


def _send_pipe_json(pipe_name: str, payload: bytes, timeout: float) -> Optional[dict]:
    if not HAS_WIN32_PIPE or not pipe_name:
        return None
    deadline = time.monotonic() + max(0.2, timeout)
    handle = None
    try:
        while True:
            remaining_ms = max(50, int((deadline - time.monotonic()) * 1000))
            try:
                win32pipe.WaitNamedPipe(pipe_name, remaining_ms)
            except Exception:
                pass
            try:
                handle = win32file.CreateFile(
                    pipe_name,
                    win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                    0, None,
                    win32file.OPEN_EXISTING,
                    0, None,
                )
                break
            except pywintypes.error as e:
                if e.winerror == winerror.ERROR_PIPE_BUSY and time.monotonic() < deadline:
                    time.sleep(0.01)
                    continue
                raise
        win32file.WriteFile(handle, payload)
        _, resp_bytes = win32file.ReadFile(handle, 8192)
        if resp_bytes:
            return json.loads(resp_bytes.decode("utf-8", errors="replace"))
    finally:
        if handle is not None:
            try:
                win32file.CloseHandle(handle)
            except Exception:
                pass
    return None


def try_forward_cli_to_running_instance(
    argv: Sequence[str],
    state_path: Optional[Path] = None,
    timeout: float = 1.5,
    retries: int = 1,
) -> bool:
    """Forwards activate or --scan command to an already-running GUI instance."""
    cmd = parse_cli_ipc_command(argv)
    if cmd is None:
        return False

    action, target = cmd
    ep_path = get_gui_ipc_state_path(state_path)
    deadline = time.monotonic() + max(0.2, timeout * max(1, retries))

    for attempt in range(max(1, retries)):
        try:
            if ep_path.exists():
                data = json.loads(ep_path.read_text(encoding="utf-8"))
                token = str(data.get("token", ""))
                pipe_name = data.get("pipe_name")
                port = data.get("port")
                if token:
                    payload = json.dumps({"token": token, "action": action, "path": target}).encode("utf-8")
                    resp = None
                    if pipe_name and HAS_WIN32_PIPE:
                        resp = _send_pipe_json(str(pipe_name), payload, timeout)
                    elif port and 1 <= int(port) <= 65535:
                        with socket.create_connection(("127.0.0.1", int(port)), timeout=timeout) as sock:
                            sock.settimeout(timeout)
                            sock.sendall(payload)
                            resp_raw = sock.recv(2048)
                        if resp_raw:
                            resp = json.loads(resp_raw.decode("utf-8", errors="replace"))
                    if isinstance(resp, dict) and resp.get("status") == "ok":
                        return True
        except Exception as e:
            logger.debug(f"GUI IPC forward attempt {attempt + 1} notice: {e}")

        if attempt + 1 < max(1, retries) and time.monotonic() < deadline:
            time.sleep(0.15)
    return False
