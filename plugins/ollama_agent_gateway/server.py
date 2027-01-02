"""
Hardened TLS 1.2+/1.3 Threaded HTTPS Gateway Server for the
Ollama Encrypted AI Agent Gateway plugin.

Security invariants:
  - Strictly TLS-only (refuses to bind or serve plaintext HTTP).
  - Requires valid scoped Bearer token on EVERY endpoint (no unauthenticated info leak).
  - Enforces optional HMAC-SHA256 + nonce replay protection (and always verifies if signature sent).
  - Supports toggleable strict mutual TLS (mTLS) with Root CA + expiration + serial revocation.
  - Rejects Transfer-Encoding: chunked and enforces bounded request/response sizes.
  - Per-IP rate limiting + temporary brute-force auth ban guard.
  - Never logs Bearer tokens, HMAC secrets, or upstream API keys.
"""

from __future__ import annotations

import http.server
import json
import logging
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
from collections import deque
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from .agent_bridge import AgentBridge
from .crypto_auth import AuthPrincipal, GatewayPKI, RateLimiterAndBanGuard, TokenStore, is_loopback_host
from .ollama_client import OllamaClient, validate_ollama_url

logger = logging.getLogger("crazyalchemy.plugin.ollama_gateway.server")

DEFAULT_BIND_HOST = "127.0.0.1"
DEFAULT_PORT = 49410
MAX_REQUEST_BODY_BYTES = 2 * 1024 * 1024
MAX_AUDIT_FILE_BYTES = 5 * 1024 * 1024
FW_RULE_NAME = "CrazyAlchemy_OllamaAgentGateway_TCP"
CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def manage_windows_firewall_rule(port: int, enable: bool, profiles: str = "private") -> Tuple[bool, str]:
    """Explicit user-triggered helper to open/remove an inbound Windows Firewall TCP rule."""
    if sys.platform != "win32":
        return False, "Windows Firewall helper is only available on Windows."
    try:
        p = int(port)
        if not (1 <= p <= 65535):
            return False, "Port must be between 1 and 65535."
    except (TypeError, ValueError):
        return False, "Invalid TCP port."
    prof = str(profiles or "private").strip().lower()
    if prof not in ("private", "domain", "private,domain", "any"):
        prof = "private"
    try:
        subprocess.run(
            ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={FW_RULE_NAME}"],
            capture_output=True, text=True, creationflags=CREATE_NO_WINDOW, timeout=10,
        )
        if not enable:
            return True, f"Removed firewall rule '{FW_RULE_NAME}'."
        res = subprocess.run(
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={FW_RULE_NAME}",
                "dir=in", "action=allow", "protocol=TCP",
                f"localport={p}",
                f"profile={prof}",
                "enable=yes",
            ],
            capture_output=True, text=True, creationflags=CREATE_NO_WINDOW, timeout=10,
        )
        if res.returncode == 0:
            return True, f"Added inbound TCP rule '{FW_RULE_NAME}' on port {p} ({prof})."
        detail = (res.stderr or res.stdout or "Run Crazy Alchemy as Administrator to modify firewall rules.").strip()
        return False, detail[:300]
    except Exception as exc:
        return False, f"Firewall rule update failed: {exc}"


class AuditLog:
    """Thread-safe ring buffer + rotating JSONL audit trail (never logs credentials)."""

    def __init__(self, log_path: Path, max_memory: int = 300):
        self.log_path = Path(log_path)
        self._lock = threading.RLock()
        self._entries: Deque[Dict[str, Any]] = deque(maxlen=max_memory)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, event: str, severity: str, message: str, **meta: Any) -> None:
        safe_meta = {}
        for k, v in meta.items():
            kl = str(k).lower()
            if any(s in kl for s in ("token", "secret", "password", "authorization", "api_key")):
                continue
            safe_meta[k] = v
        rec = {
            "ts": time.time(),
            "time_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
            "event": str(event),
            "severity": str(severity),
            "message": str(message)[:500],
            "meta": safe_meta,
        }
        with self._lock:
            self._entries.appendleft(rec)
            try:
                if self.log_path.exists() and self.log_path.stat().st_size > MAX_AUDIT_FILE_BYTES:
                    bak = self.log_path.with_suffix(".jsonl.1")
                    if bak.exists():
                        bak.unlink()
                    self.log_path.replace(bak)
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            except OSError:
                pass

    def recent(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._entries)[: max(1, min(300, int(limit or 100)))]


class _GatewayHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 32

    def __init__(self, server_address: Tuple[str, int], handler_cls: Any, gateway: "EncryptedOllamaGatewayServer"):
        self.gateway = gateway
        self.address_family = socket.AF_INET6 if ":" in str(server_address[0]) else socket.AF_INET
        super().__init__(server_address, handler_cls)

    def process_request_thread(self, request: socket.socket, client_address: Any) -> None:
        client_ip = str(client_address[0]) if client_address else "unknown"
        tls_sock: Optional[ssl.SSLSocket] = None
        try:
            request.settimeout(12.0)
            ssl_ctx = self.gateway._build_current_ssl_context()
            tls_sock = ssl_ctx.wrap_socket(request, server_side=True)
            tls_sock.settimeout(60.0)

            # Enforce mTLS peer certificate revocation / validity when required
            mtls_ok = False
            client_cn = ""
            client_serial = ""
            if self.gateway.is_mtls_required():
                der = tls_sock.getpeercert(binary_form=True)
                ok, reason, client_cn, client_serial = self.gateway.pki.verify_peer_certificate_der(der)
                if not ok:
                    self.gateway.audit.record(
                        "mtls_rejected",
                        "warning",
                        f"mTLS rejected from {client_ip}: {reason}",
                        client_ip=client_ip,
                        client_cn=client_cn,
                        serial=client_serial,
                    )
                    self.gateway.rate_guard.record_auth_failure(client_ip)
                    return
                mtls_ok = True

            # Pass verified mTLS metadata cleanly alongside handler via socket attribute shim
            tls_sock._ca_mtls_info = (mtls_ok, client_cn, client_serial)  # type: ignore[attr-defined]
            self.finish_request(tls_sock, client_address)
        except ssl.SSLError as exc:
            self.gateway.audit.record(
                "tls_handshake_failed",
                "warning",
                f"TLS handshake failed from {client_ip}: {exc}",
                client_ip=client_ip,
            )
        except (TimeoutError, socket.timeout, ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
            pass
        except OSError as exc:
            logger.debug(f"Gateway OS/socket error ({client_ip}): {exc!r}")
        except Exception as exc:
            logger.debug(f"Gateway connection error ({client_ip}): {exc}")
        finally:
            sock_to_close = tls_sock if tls_sock is not None else request
            try:
                self.shutdown_request(sock_to_close)
            except Exception:
                try:
                    sock_to_close.close()
                except Exception:
                    pass


class _GatewayRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "CrazyAlchemyGateway/1.1.2"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, obj: Any, extra_headers: Optional[Dict[str, str]] = None) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(int(status))
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Connection", "close")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)
        self.close_connection = True

    def _read_bounded_body(self) -> Tuple[Optional[bytes], int, str]:
        te = str(self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            return None, 411, "Chunked transfer encoding is not supported; send Content-Length."
        cl_hdr = self.headers.get("Content-Length")
        if cl_hdr is None:
            if self.command == "POST":
                return b"", 200, ""
            return b"", 200, ""
        try:
            length = int(cl_hdr.strip())
        except ValueError:
            return None, 400, "Invalid Content-Length header."
        if length < 0:
            return None, 400, "Negative Content-Length rejected."
        if length > MAX_REQUEST_BODY_BYTES:
            return None, 413, f"Request body exceeds {MAX_REQUEST_BODY_BYTES // (1024 * 1024)} MB safety limit."
        if length == 0:
            return b"", 200, ""
        body = self.rfile.read(length)
        if len(body) != length:
            return None, 400, "Incomplete request body."
        return body, 200, ""

    def _handle_all(self) -> None:
        gw: EncryptedOllamaGatewayServer = self.server.gateway  # type: ignore[attr-defined]
        client_ip = str(self.client_address[0]) if self.client_address else "unknown"
        mtls_info = getattr(self.connection, "_ca_mtls_info", (False, "", ""))
        mtls_ok, client_cn, client_serial = mtls_info

        # 1. Pre-auth rate limit / brute-force ban check
        allowed, rl_reason, retry_after = gw.rate_guard.check_request_allowed(client_ip, bucket_key=f"ip:{client_ip}")
        if not allowed:
            self._send_json(
                429,
                {"error": rl_reason, "retry_after_sec": retry_after},
                extra_headers={"Retry-After": str(retry_after)},
            )
            return

        # 2. Read bounded body bytes (needed for HMAC verification)
        body_bytes, body_status, body_err = self._read_bounded_body()
        if body_bytes is None:
            self._send_json(body_status, {"error": body_err})
            return

        # 3. Authenticate every request (Token + optional/required HMAC + mTLS status)
        cfg = gw.get_config()
        principal, auth_err = gw.tokens.authenticate_request(
            headers=dict(self.headers.items()),
            method=self.command,
            path_with_query=self.path,
            body_bytes=body_bytes,
            require_hmac=bool(cfg.get("require_hmac", False)),
            client_ip=client_ip,
            client_cn=client_cn,
            client_serial=client_serial,
            mtls_verified=mtls_ok,
        )
        if principal is None:
            banned = gw.rate_guard.record_auth_failure(client_ip)
            gw.audit.record(
                "auth_failed",
                "warning",
                f"Auth failed on {self.command} {self.path[:80]} from {client_ip}: {auth_err}" + (" [TEMP BANNED]" if banned else ""),
                client_ip=client_ip,
                reason=auth_err,
            )
            self._send_json(401, {"error": "unauthorized", "reason": auth_err})
            return

        gw.rate_guard.clear_failures(client_ip)
        parsed = urllib.parse.urlparse(self.path)
        route = parsed.path.rstrip("/") or "/"

        # 4. Dispatch allowlisted endpoints
        try:
            if self.command == "GET":
                self._dispatch_get(gw, route, parsed.query, principal, cfg)
            elif self.command == "POST":
                self._dispatch_post(gw, route, body_bytes, principal, cfg)
            else:
                self._send_json(405, {"error": "method_not_allowed"})
        except Exception as exc:
            logger.debug(f"Gateway handler error on {route}: {exc}")
            gw.audit.record("request_error", "warning", f"Error handling {self.command} {route}: {exc}", client_ip=client_ip, key_id=principal.key_id)
            self._send_json(500, {"error": "internal_gateway_error"})

    def _parse_json_obj(self, body_bytes: bytes) -> Tuple[Optional[Dict[str, Any]], str]:
        if not body_bytes:
            return {}, ""
        try:
            obj = json.loads(body_bytes.decode("utf-8"))
        except Exception:
            return None, "Request body must be valid UTF-8 JSON."
        if not isinstance(obj, dict):
            return None, "JSON request body must be an object."
        return obj, ""

    def _dispatch_get(
        self,
        gw: "EncryptedOllamaGatewayServer",
        route: str,
        query: str,
        principal: AuthPrincipal,
        cfg: Dict[str, Any],
    ) -> None:
        ollama = gw.build_ollama_client()
        if route == "/v1/health":
            self._send_json(200, {
                "ok": True,
                "service": "crazyalchemy-ollama-agent-gateway",
                "version": "1.1.2",
                "symbiosis_api": True,
                "tls": True,
                "mtls_required": bool(cfg.get("mtls_required", False)),
                "hmac_required": bool(cfg.get("require_hmac", False)),
                "caller_scope": principal.scope,
                "caller_key_id": principal.key_id,
            })
            return
        if route == "/v1/status":
            self._send_json(200, {
                "gateway": gw.get_runtime_status(),
                "caller": {
                    "key_id": principal.key_id,
                    "label": principal.label,
                    "scope": principal.scope,
                    "mtls_verified": principal.mtls_verified,
                    "client_cn": principal.client_cn,
                    "hmac_verified": principal.hmac_verified,
                },
                "ollama": ollama.health(),
                "posture": gw.agent_bridge.get_posture_summary(),
            })
            return
        if route in ("/v1/models", "/api/tags"):
            names, raw, status, err = ollama.list_models()
            if err:
                self._send_json(status if status >= 400 else 502, {"error": err})
                return
            if route == "/api/tags":
                self._send_json(200, raw or {"models": []})
            else:
                self._send_json(200, {"models": names, "raw": raw})
            return
        if route == "/v1/models/tiers":
            health = ollama.health()
            if not health.get("reachable"):
                self._send_json(502, {"error": health.get("error") or "Ollama unreachable"})
                return
            self._send_json(200, {
                "models": health.get("models") or [],
                "running_models": health.get("running_models") or [],
                "recommended_tiers": health.get("recommended_tiers") or {},
                "configured": {
                    "default_model": str(cfg.get("default_model") or ""),
                    "fast_model": str(cfg.get("fast_model") or ""),
                    "court_model": str(cfg.get("court_model") or ""),
                },
            })
            return
        if route == "/api/version":
            data, status, err = ollama.get_version()
            if err:
                self._send_json(status if status >= 400 else 502, {"error": err})
            else:
                self._send_json(200, data or {})
            return
        if route == "/v1/tools":
            self._send_json(200, {
                "scope": principal.scope,
                "allow_mutating_tools": bool(cfg.get("allow_mutating_tools", True)),
                "tools": gw.agent_bridge.list_tools(principal),
            })
            return
        if route == "/v1/events":
            qs = urllib.parse.parse_qs(query)
            try:
                limit = int((qs.get("limit") or ["50"])[0])
            except ValueError:
                limit = 50
            self._send_json(200, {"events": gw.get_recent_events(limit)})
            return
        if route == "/v1/events/wait":
            hub = gw.agent_bridge.get_symbiosis_hub()
            if hub is None:
                self._send_json(503, {"error": "SymbiosisHub unavailable"})
                return
            qs = urllib.parse.parse_qs(query)
            try:
                since_seq = int((qs.get("since_seq") or ["0"])[0])
            except ValueError:
                since_seq = 0
            try:
                import math as _m
                timeout_s = float((qs.get("timeout_s") or ["12"])[0])
                if not _m.isfinite(timeout_s) or timeout_s < 0:
                    timeout_s = 12.0
            except (TypeError, ValueError):
                timeout_s = 12.0
            try:
                limit = int((qs.get("limit") or ["50"])[0])
            except ValueError:
                limit = 50
            evts, latest_seq = hub.wait_events(since_seq=since_seq, timeout_s=timeout_s, limit=limit)
            self._send_json(200, {"events": evts, "latest_seq": latest_seq, "autonomy_mode": hub.get_autonomy_mode()})
            return
        if route.startswith("/v1/symbiosis/"):
            hub = gw.agent_bridge.get_symbiosis_hub()
            if hub is None:
                self._send_json(503, {"error": "SymbiosisHub unavailable"})
                return
            qs = urllib.parse.parse_qs(query)
            if route == "/v1/symbiosis/state":
                self._send_json(200, hub.get_state_snapshot())
                return
            if route == "/v1/symbiosis/missions":
                st_flt = str((qs.get("status") or [""])[0]).strip().upper()
                try:
                    import math as _m
                    wait_sec = float((qs.get("wait_sec") or ["0"])[0])
                    if not _m.isfinite(wait_sec) or wait_sec < 0:
                        wait_sec = 0.0
                except (TypeError, ValueError):
                    wait_sec = 0.0
                try:
                    limit = int((qs.get("limit") or ["40"])[0])
                except ValueError:
                    limit = 40
                if wait_sec > 0 and (not st_flt or st_flt == "PENDING"):
                    items = hub.wait_for_missions(timeout_s=wait_sec, limit=limit)
                else:
                    items = hub.list_missions(status=st_flt, limit=limit)
                self._send_json(200, {"missions": items, "autonomy_mode": hub.get_autonomy_mode()})
                return
            if route == "/v1/symbiosis/verdicts":
                self._send_json(200, {"verdicts": hub.list_verdicts(limit=40)})
                return
            if route == "/v1/symbiosis/receipts":
                self._send_json(200, {"receipts": hub.list_receipts(limit=50)})
                return
            if route == "/v1/symbiosis/blackboard":
                ns = str((qs.get("namespace") or [""])[0]).strip()
                key = str((qs.get("key") or [""])[0]).strip()
                if key:
                    self._send_json(200, {"entry": hub.blackboard_get(key)})
                else:
                    self._send_json(200, {"entries": hub.blackboard_list(namespace=ns, limit=60)})
                return
            self._send_json(404, {"error": "not_found"})
            return
        self._send_json(404, {"error": "not_found"})

    def _dispatch_post(
        self,
        gw: "EncryptedOllamaGatewayServer",
        route: str,
        body_bytes: bytes,
        principal: AuthPrincipal,
        cfg: Dict[str, Any],
    ) -> None:
        payload, jerr = self._parse_json_obj(body_bytes)
        if payload is None:
            self._send_json(400, {"error": jerr})
            return
        ollama = gw.build_ollama_client()

        if route == "/v1/tools/call":
            t_name = str(payload.get("tool") or payload.get("name") or "").strip()
            t_args = payload.get("args") if "args" in payload else payload.get("arguments", {})
            agent_id = str(self.headers.get("X-CA-Agent-Id") or payload.get("agent_id") or "").strip()[:64]
            verdict_id = str(self.headers.get("X-CA-Verdict-Id") or payload.get("verdict_id") or "").strip()[:64]
            ok, status, output, extra = gw.agent_bridge.execute_tool(
                t_name, t_args, principal, agent_id=agent_id, verdict_id=verdict_id,
            )
            self._send_json(status, {
                "ok": ok,
                "tool": t_name,
                "output": output,
                **extra,
            })
            return

        if route == "/v1/agent/chat":
            msg = str(payload.get("message") or "").strip()
            model = str(payload.get("model") or "").strip()
            tier = str(payload.get("tier") or "deep").strip().lower()
            history = payload.get("history") if isinstance(payload.get("history"), list) else []
            max_steps = payload.get("max_steps", 4)
            agent_id = str(self.headers.get("X-CA-Agent-Id") or payload.get("agent_id") or "").strip()[:64]
            verdict_id = str(self.headers.get("X-CA-Verdict-Id") or payload.get("verdict_id") or "").strip()[:64]
            ok, status, result = gw.agent_bridge.run_agent_chat(
                user_message=msg,
                ollama=ollama,
                principal=principal,
                model=model,
                tier=tier,
                history=history,
                max_steps=max_steps,
                agent_id=agent_id,
                verdict_id=verdict_id,
            )
            self._send_json(status, result)
            return

        if route.startswith("/v1/symbiosis/"):
            hub = gw.agent_bridge.get_symbiosis_hub()
            if hub is None:
                self._send_json(503, {"error": "SymbiosisHub unavailable"})
                return
            header_aid = str(payload.get("agent_id") or self.headers.get("X-CA-Agent-Id") or "").strip()[:64]
            if route == "/v1/symbiosis/register":
                if not principal.is_admin():
                    self._send_json(403, {"error": "Admin-scoped token required to register trusted Symbiosis agents."})
                    return
                try:
                    reg_pid = int(payload.get("pid") or 0)
                    reg_ct = float(payload.get("create_time") or 0.0)
                except (TypeError, ValueError):
                    self._send_json(400, {"error": "Invalid pid/create_time value."})
                    return
                import math as _math
                if not _math.isfinite(reg_ct):
                    self._send_json(400, {"error": "Invalid create_time value."})
                    return
                if reg_pid > 0:
                    try:
                        import psutil as _psutil
                        reg_ct = float(_psutil.Process(reg_pid).create_time())
                    except Exception:
                        reg_ct = 0.0
                ag = hub.register_agent(
                    name=str(payload.get("name") or header_aid or "external-agent"),
                    role=str(payload.get("role") or "general"),
                    agent_id=header_aid,
                    pid=reg_pid,
                    create_time=reg_ct,
                    capabilities=payload.get("capabilities") if isinstance(payload.get("capabilities"), list) else [],
                    model=str(payload.get("model") or ""),
                    host_ip=principal.client_ip,
                    scope=principal.scope,
                    meta=payload.get("meta") if isinstance(payload.get("meta"), dict) else {},
                )
                self._send_json(200, {"agent": ag, "autonomy_mode": hub.get_autonomy_mode(), "epistemic_brief": hub.get_epistemic_brief()})
                return
            if route == "/v1/symbiosis/heartbeat":
                if not principal.is_admin():
                    self._send_json(403, {"error": "Admin-scoped token required to update Symbiosis agent heartbeats."})
                    return
                try:
                    hb_pid = int(payload["pid"]) if "pid" in payload and payload["pid"] is not None else None
                    hb_ct = float(payload["create_time"]) if "create_time" in payload and payload["create_time"] is not None else None
                except (TypeError, ValueError):
                    self._send_json(400, {"error": "Invalid pid/create_time value."})
                    return
                if hb_pid is not None and hb_pid > 0:
                    try:
                        import psutil as _psutil
                        hb_ct = float(_psutil.Process(hb_pid).create_time())
                    except Exception:
                        hb_ct = 0.0
                ag = hub.heartbeat(
                    header_aid,
                    activity=str(payload.get("activity") or ""),
                    model=str(payload.get("model") or ""),
                    pid=hb_pid,
                    create_time=hb_ct,
                )
                if ag is None:
                    self._send_json(404, {"error": "agent_not_registered"})
                    return
                self._send_json(200, {"agent": ag, "autonomy_mode": hub.get_autonomy_mode()})
                return
            if route == "/v1/symbiosis/missions/create":
                if not principal.is_admin():
                    self._send_json(403, {"error": "Admin-scoped token required to create Symbiosis missions."})
                    return
                import math as _math
                try:
                    dd_w = float(payload.get("dedup_window_sec", 60.0))
                    if not _math.isfinite(dd_w):
                        dd_w = 60.0
                except (TypeError, ValueError):
                    dd_w = 60.0
                m = hub.create_mission(
                    mission_type=str(payload.get("mission_type") or "HUNT_ANOMALY"),
                    title=str(payload.get("title") or "Agent-requested mission"),
                    priority=str(payload.get("priority") or "P2"),
                    target_cluster_id=str(payload.get("target_cluster_id") or ""),
                    target_ip=str(payload.get("target_ip") or ""),
                    payload=payload.get("payload") if isinstance(payload.get("payload"), dict) else {},
                    created_by=header_aid or principal.label,
                    dedup_window_sec=dd_w,
                )
                self._send_json(200, {"mission": m, "deduplicated": m is None})
                return
            if route == "/v1/symbiosis/missions/claim":
                if not principal.is_admin():
                    self._send_json(403, {"error": "Admin-scoped token required to claim Symbiosis missions."})
                    return
                import math as _math
                try:
                    l_sec = float(payload.get("lease_sec", 180.0))
                    if not _math.isfinite(l_sec):
                        l_sec = 180.0
                except (TypeError, ValueError):
                    l_sec = 180.0
                ok_c, m_obj, msg_c = hub.claim_mission(
                    str(payload.get("mission_id") or ""),
                    header_aid or principal.label,
                    lease_sec=l_sec,
                )
                self._send_json(200 if ok_c else 409, {"ok": ok_c, "mission": m_obj, "message": msg_c})
                return
            if route == "/v1/symbiosis/missions/complete":
                if not principal.is_admin():
                    self._send_json(403, {"error": "Admin-scoped token required to complete Symbiosis missions."})
                    return
                ok_m, m_obj, msg_m = hub.complete_mission(
                    str(payload.get("mission_id") or ""),
                    header_aid or principal.label,
                    status=str(payload.get("status") or "COMPLETED"),
                    result=payload.get("result") if isinstance(payload.get("result"), dict) else {},
                    lesson=payload.get("lesson") if isinstance(payload.get("lesson"), dict) else None,
                )
                self._send_json(200 if ok_m else 404, {"ok": ok_m, "mission": m_obj, "message": msg_m})
                return
            if route == "/v1/symbiosis/verdicts":
                if not principal.is_admin():
                    self._send_json(403, {"error": "Admin-scoped token required to record Security Court verdicts."})
                    return
                v_tid = str(payload.get("target_id") or "").strip()
                if not v_tid:
                    self._send_json(400, {"error": "Field 'target_id' is required."})
                    return
                import math as _math
                try:
                    v_conf = float(payload.get("confidence", 0.5))
                except (TypeError, ValueError):
                    self._send_json(400, {"error": "Invalid confidence value."})
                    return
                if not _math.isfinite(v_conf):
                    self._send_json(400, {"error": "Confidence must be a finite number."})
                    return
                v_obj = hub.record_verdict(
                    target_type=str(payload.get("target_type") or "cluster"),
                    target_id=v_tid,
                    decision=str(payload.get("decision") or "WATCH_AND_TRAP"),
                    confidence=v_conf,
                    prosecutor=payload.get("prosecutor") if isinstance(payload.get("prosecutor"), dict) else {},
                    defender=payload.get("defender") if isinstance(payload.get("defender"), dict) else {},
                    judge=payload.get("judge") if isinstance(payload.get("judge"), dict) else {},
                    counterfactual=payload.get("counterfactual") if isinstance(payload.get("counterfactual"), dict) else {},
                    consensus_score=payload.get("consensus_score"),
                    mission_id=str(payload.get("mission_id") or ""),
                    executed_action=str(payload.get("executed_action") or ""),
                    receipt_id=str(payload.get("receipt_id") or ""),
                )
                self._send_json(200, {"verdict": v_obj})
                return
            if route == "/v1/symbiosis/court":
                if not principal.is_admin():
                    self._send_json(403, {"error": "Admin-scoped token required to convene Security Court."})
                    return
                ok_ct, st_ct, res_ct = gw.agent_bridge.run_adversarial_court(
                    target_id=str(payload.get("target_id") or ""),
                    ollama=ollama,
                    principal=principal,
                    target_type=str(payload.get("target_type") or "cluster"),
                    model=str(payload.get("model") or ""),
                    auto_execute=bool(payload.get("auto_execute", False)),
                    mission_id=str(payload.get("mission_id") or ""),
                )
                self._send_json(st_ct, res_ct)
                return
            if route == "/v1/symbiosis/blackboard":
                if not principal.is_admin():
                    self._send_json(403, {"error": "Admin-scoped token required to write to the Symbiosis blackboard."})
                    return
                key = str(payload.get("key") or "").strip()
                if not key:
                    self._send_json(400, {"error": "Field 'key' is required."})
                    return
                import math as _math
                try:
                    bb_conf = float(payload.get("confidence", 0.8))
                    bb_ttl = float(payload.get("ttl_sec", 0.0))
                except (TypeError, ValueError):
                    self._send_json(400, {"error": "Invalid confidence/ttl_sec value."})
                    return
                if not (_math.isfinite(bb_conf) and _math.isfinite(bb_ttl)):
                    self._send_json(400, {"error": "confidence and ttl_sec must be finite numbers."})
                    return
                entry = hub.blackboard_put(
                    key,
                    payload.get("value"),
                    namespace=str(payload.get("namespace") or "epistemic"),
                    confidence=bb_conf,
                    author_agent_id=header_aid or principal.label,
                    tags=payload.get("tags") if isinstance(payload.get("tags"), list) else [],
                    ttl_sec=bb_ttl,
                )
                self._send_json(200, {"entry": entry})
                return
            if route == "/v1/symbiosis/rollback":
                if not principal.is_admin():
                    self._send_json(403, {"error": "Admin-scoped token required for rollback."})
                    return
                rid = str(payload.get("receipt_id") or "").strip()
                reason = str(payload.get("reason") or "")
                def _rb_exec(u_tool: str, u_args: Dict[str, Any]) -> Tuple[bool, str]:
                    ok_u, _st_u, out_u, _ = gw.agent_bridge.execute_tool(u_tool, u_args, principal, is_rollback=True)
                    return ok_u, out_u
                ok_rb, msg_rb, upd = hub.execute_rollback(rid, _rb_exec, actor=header_aid or principal.label, reason=reason)
                self._send_json(200 if ok_rb else 400, {"ok": ok_rb, "message": msg_rb, "receipt": upd})
                return
            if route == "/v1/symbiosis/mode":
                if not principal.is_admin():
                    self._send_json(403, {"error": "Admin-scoped token required to change autonomy mode."})
                    return
                ok_md, msg_md = hub.set_autonomy_mode(
                    str(payload.get("mode") or ""),
                    actor=header_aid or principal.label,
                    lease_holder=str(payload.get("lease_holder") or ""),
                    lease_sec=float(payload.get("lease_sec", 0.0)),
                )
                self._send_json(200 if ok_md else 400, {"ok": ok_md, "message": msg_md, "autonomy_mode": hub.get_autonomy_mode()})
                return
            if route == "/v1/symbiosis/evolve":
                if not principal.is_admin():
                    self._send_json(403, {"error": "Admin-scoped token required to record evolution."})
                    return
                mk = str(payload.get("metric_key") or "").strip()
                if not mk:
                    self._send_json(400, {"error": "metric_key required"})
                    return
                ev = hub.record_evolution(
                    metric_key=mk,
                    prev_value=payload.get("prev_value"),
                    new_value=payload.get("new_value"),
                    reason=str(payload.get("reason") or ""),
                    evidence=payload.get("evidence") if isinstance(payload.get("evidence"), dict) else {},
                )
                if payload.get("apply_policy") and isinstance(payload.get("policy_updates"), dict):
                    hub.update_policy_config(payload["policy_updates"])
                self._send_json(200, {"evolution": ev, "policy": hub.get_policy_config()})
                return
            self._send_json(404, {"error": "not_found"})
            return

        if route in ("/api/chat", "/api/generate", "/api/embed"):
            if payload.get("stream") is True:
                self._send_json(400, {"error": "Streaming is disabled on this encrypted gateway; set stream=false."})
                return
            if route == "/api/chat":
                model = str(payload.get("model") or cfg.get("default_model") or "").strip()
                msgs = payload.get("messages")
                if not model or not isinstance(msgs, list):
                    self._send_json(400, {"error": "Fields 'model' and 'messages' (array) are required."})
                    return
                tools = payload.get("tools") if isinstance(payload.get("tools"), list) else None
                opts = payload.get("options") if isinstance(payload.get("options"), dict) else None
                raw_think = payload.get("think")
                think_flag = raw_think if isinstance(raw_think, bool) else None
                data, status, err = ollama.chat(
                    model, msgs, tools=tools, options=opts,
                    keep_alive=payload.get("keep_alive"),
                    format_spec=payload.get("format"),
                    think=think_flag,
                )
            elif route == "/api/generate":
                if not payload.get("model"):
                    payload["model"] = str(cfg.get("default_model") or "").strip()
                data, status, err = ollama.generate(payload)
            else:
                data, status, err = ollama.embed(payload)
            if err:
                self._send_json(status if status >= 400 else 502, {"error": err})
            else:
                gw.audit.record("ollama_proxy", "info", f"Proxied {route} ({payload.get('model', '')})", client_ip=principal.client_ip, key_id=principal.key_id)
                self._send_json(200, data or {})
            return

        if route == "/v1/chat/completions":
            if payload.get("stream") is True:
                self._send_json(400, {"error": "Streaming is disabled on this encrypted gateway; set stream=false."})
                return
            req_model = str(payload.get("model") or cfg.get("default_model") or "").strip()
            agent_hdr = str(self.headers.get("X-CA-Agent") or "").strip().lower() in ("1", "true", "yes")
            use_agent = agent_hdr or req_model.lower() == "aegismind" or req_model.lower().startswith("aegismind:")
            if use_agent:
                sub_model = req_model.split(":", 1)[1].strip() if req_model.lower().startswith("aegismind:") else str(cfg.get("default_model") or "").strip()
                msgs = payload.get("messages") if isinstance(payload.get("messages"), list) else []
                user_msg = ""
                hist: List[Dict[str, str]] = []
                for m in msgs:
                    if not isinstance(m, dict):
                        continue
                    r = str(m.get("role") or "").lower()
                    c = str(m.get("content") or "")
                    if r in ("user", "assistant"):
                        hist.append({"role": r, "content": c})
                if hist and hist[-1]["role"] == "user":
                    user_msg = hist.pop()["content"]
                else:
                    self._send_json(400, {"error": "At least one user message is required."})
                    return
                ok, status, res = gw.agent_bridge.run_agent_chat(
                    user_message=user_msg,
                    ollama=ollama,
                    principal=principal,
                    model=sub_model,
                    history=hist,
                )
                if not ok:
                    self._send_json(status, res)
                    return
                self._send_json(200, {
                    "id": f"chatcmpl-cagw-{int(time.time() * 1000)}",
                    "object": "chat.completion",
                    "created": int(time.time()),
                    "model": f"aegismind:{res.get('model', sub_model)}",
                    "choices": [{
                        "index": 0,
                        "message": {"role": "assistant", "content": res.get("reply", "")},
                        "finish_reason": "stop",
                    }],
                    "aegismind_tool_calls": res.get("tool_calls", []),
                })
                return

            if not req_model:
                self._send_json(400, {"error": "Missing 'model' field."})
                return
            payload["model"] = req_model
            data, status, err = ollama.openai_chat_completions(payload)
            if err:
                self._send_json(status if status >= 400 else 502, {"error": err})
            else:
                gw.audit.record("openai_proxy", "info", f"Proxied /v1/chat/completions ({req_model})", client_ip=principal.client_ip, key_id=principal.key_id)
                self._send_json(200, data or {})
            return

        self._send_json(404, {"error": "not_found"})

    def do_GET(self) -> None:
        self._handle_all()

    def do_POST(self) -> None:
        self._handle_all()


class EncryptedOllamaGatewayServer:
    """Lifecycle controller for PKI, tokens, audit trail, agent bridge, and HTTPS server."""

    def __init__(
        self,
        plugin_ctx: Any,
        data_dir: Path,
        config_getter: Callable[[], Dict[str, Any]],
    ):
        self.data_dir = Path(data_dir)
        self._get_cfg = config_getter
        self._lock = threading.RLock()
        self.audit = AuditLog(self.data_dir / "audit.jsonl")
        self.pki = GatewayPKI(self.data_dir / "pki")
        self.tokens = TokenStore(self.data_dir / "secrets")
        self.rate_guard = RateLimiterAndBanGuard(rpm_limit=int(self.get_config().get("rate_limit_rpm", 60)))
        self.agent_bridge = AgentBridge(
            plugin_ctx=plugin_ctx,
            data_dir=self.data_dir,
            get_policy_cb=self.get_config,
            audit_cb=self._audit_and_log,
        )
        self._plugin_ctx = plugin_ctx
        self._events: Deque[Dict[str, Any]] = deque(maxlen=200)
        self._httpd: Optional[_GatewayHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._ssl_cache_key: Optional[Tuple[Any, ...]] = None
        self._ssl_cache_ctx: Optional[ssl.SSLContext] = None
        self._running = False
        self._bound_host = ""
        self._bound_port = 0
        self._last_error = ""

    def _audit_and_log(self, event: str, severity: str, message: str, **meta: Any) -> None:
        self.audit.record(event, severity, message, **meta)
        if self._plugin_ctx is not None and severity in ("warning", "critical"):
            try:
                self._plugin_ctx.log(severity, message, details={k: str(v)[:120] for k, v in meta.items() if "token" not in k.lower() and "secret" not in k.lower()})
            except Exception:
                pass

    def get_config(self) -> Dict[str, Any]:
        return dict(self._get_cfg() or {})

    def is_mtls_required(self) -> bool:
        return bool(self.get_config().get("mtls_required", False))

    def _build_current_ssl_context(self) -> ssl.SSLContext:
        mtls = self.is_mtls_required()
        with self._lock:
            try:
                key = (
                    mtls,
                    self.pki.ca_cert_path.stat().st_mtime_ns,
                    self.pki.server_cert_path.stat().st_mtime_ns,
                    self.pki.server_key_path.stat().st_mtime_ns,
                )
                if self._ssl_cache_ctx is not None and self._ssl_cache_key == key:
                    return self._ssl_cache_ctx
            except OSError:
                key = None
        ctx = self.pki.build_server_ssl_context(require_mtls=mtls)
        with self._lock:
            try:
                self._ssl_cache_key = (
                    mtls,
                    self.pki.ca_cert_path.stat().st_mtime_ns,
                    self.pki.server_cert_path.stat().st_mtime_ns,
                    self.pki.server_key_path.stat().st_mtime_ns,
                )
                self._ssl_cache_ctx = ctx
            except OSError:
                pass
        return ctx

    def build_ollama_client(self) -> OllamaClient:
        cfg = self.get_config()
        return OllamaClient(
            base_url=str(cfg.get("ollama_url") or "http://127.0.0.1:11434"),
            api_key=str(cfg.get("ollama_api_key") or ""),
            ca_cert_path=str(cfg.get("ollama_ca_cert") or ""),
            timeout_sec=float(cfg.get("ollama_timeout_sec") or 150.0),
        )

    def record_app_event(self, kind: str, summary: str, details: Optional[Dict[str, Any]] = None) -> None:
        rec = {
            "ts": time.time(),
            "time_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
            "kind": str(kind),
            "summary": str(summary)[:300],
            "details": dict(details or {}),
        }
        with self._lock:
            self._events.appendleft(rec)

    def get_recent_events(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._events)[: max(1, min(200, int(limit or 50)))]

    def is_running(self) -> bool:
        with self._lock:
            return self._running and self._httpd is not None

    def start(self) -> Tuple[bool, str]:
        with self._lock:
            if self._running and self._httpd is not None:
                return True, f"Already listening on https://{self._bound_host}:{self._bound_port}"
            cfg = self.get_config()
            host = str(cfg.get("bind_host") or DEFAULT_BIND_HOST).strip() or DEFAULT_BIND_HOST
            try:
                port = int(cfg.get("port", DEFAULT_PORT))
                if not (0 <= port <= 65535):
                    raise ValueError("port out of range")
            except (TypeError, ValueError):
                self._last_error = f"Invalid port: {cfg.get('port')!r}"
                return False, self._last_error

            ollama_url = str(cfg.get("ollama_url") or "http://127.0.0.1:11434")
            ok_url, url_msg, is_remote_plain = validate_ollama_url(ollama_url)
            if not ok_url:
                self._last_error = url_msg
                return False, url_msg
            if is_remote_plain:
                self.audit.record("ollama_plaintext_warning", "warning", f"Configured remote Ollama uses plaintext HTTP: {url_msg}")

            self.rate_guard.set_rpm_limit(int(cfg.get("rate_limit_rpm", 60)))

            try:
                self.pki.ensure_ready(extra_hosts=[host] if not is_loopback_host(host) else None)
                self.pki.ensure_san_contains(host)
                # Probe SSL context construction before binding so we never bind without TLS
                _ = self._build_current_ssl_context()
            except Exception as exc:
                self._last_error = f"TLS initialization failed (refusing plaintext): {exc}"
                self.audit.record("gateway_start_failed", "critical", self._last_error)
                return False, self._last_error

            try:
                httpd = _GatewayHTTPServer((host, port), _GatewayRequestHandler, self)
            except OSError as exc:
                self._last_error = f"Failed binding https://{host}:{port}: {exc}"
                self.audit.record("gateway_start_failed", "warning", self._last_error)
                return False, self._last_error

            actual_port = int(httpd.server_address[1])
            t = threading.Thread(
                target=httpd.serve_forever,
                kwargs={"poll_interval": 0.4},
                name="ollama-encrypted-gateway",
                daemon=True,
            )
            t.start()
            self._httpd = httpd
            self._thread = t
            self._running = True
            self._bound_host = host
            self._bound_port = actual_port
            self._last_error = ""
            scope_note = "loopback-only" if is_loopback_host(host) else "NETWORK-EXPOSED (TLS + auth active)"
            msg = f"Encrypted gateway listening on https://{host}:{actual_port} ({scope_note})"
            self._audit_and_log("gateway_started", "info", msg, host=host, port=actual_port, mtls=bool(cfg.get("mtls_required", False)))
            return True, msg

    def stop(self) -> None:
        with self._lock:
            httpd = self._httpd
            thread = self._thread
            self._httpd = None
            self._thread = None
            self._ssl_cache_key = None
            self._ssl_cache_ctx = None
            self._running = False
            was_host, was_port = self._bound_host, self._bound_port
            self._bound_host = ""
            self._bound_port = 0
        if httpd is not None:
            try:
                httpd.shutdown()
            except Exception:
                pass
            try:
                httpd.server_close()
            except Exception:
                pass
        if thread is not None and thread.is_alive():
            thread.join(timeout=3.0)
        if was_port:
            self.audit.record("gateway_stopped", "info", f"Stopped gateway on https://{was_host}:{was_port}")

    def restart(self) -> Tuple[bool, str]:
        self.stop()
        return self.start()

    def get_runtime_status(self) -> Dict[str, Any]:
        cfg = self.get_config()
        meta = self.pki.get_meta()
        running = self.is_running()
        host = self._bound_host if running else str(cfg.get("bind_host") or DEFAULT_BIND_HOST)
        port = self._bound_port if running else int(cfg.get("port", DEFAULT_PORT))
        return {
            "running": running,
            "url": f"https://{host}:{port}",
            "bind_host": host,
            "port": port,
            "is_loopback": is_loopback_host(host),
            "tls_min_version": "TLSv1.2+",
            "mtls_required": bool(cfg.get("mtls_required", False)),
            "hmac_required": bool(cfg.get("require_hmac", False)),
            "allow_mutating_tools": bool(cfg.get("allow_mutating_tools", True)),
            "rate_limit_rpm": int(cfg.get("rate_limit_rpm", 60)),
            "default_model": str(cfg.get("default_model") or ""),
            "ollama_url": str(cfg.get("ollama_url") or "http://127.0.0.1:11434"),
            "ca_fingerprint": str(meta.get("ca_fingerprint") or ""),
            "server_fingerprint": str(meta.get("server_fingerprint") or ""),
            "ca_cert_path": str(self.pki.ca_cert_path),
            "last_error": self._last_error,
        }

    def export_client_bundle(self, dest_dir: Path, label: str = "remote-agent") -> Tuple[bool, str, Path]:
        """Exports CA cert + reference client + connection README (never exports server private key!)."""
        dest = Path(dest_dir)
        try:
            self.pki.ensure_ready()
            dest.mkdir(parents=True, exist_ok=True)
            ca_out = dest / "ca.crt"
            ca_out.write_bytes(self.pki.ca_cert_path.read_bytes())
            client_src = Path(__file__).parent / "client_example.py"
            if client_src.is_file():
                (dest / "client_example.py").write_bytes(client_src.read_bytes())
            status = self.get_runtime_status()
            connect_info = {
                "gateway_url": status["url"],
                "ca_cert": "ca.crt",
                "ca_fingerprint_sha256": status["ca_fingerprint"],
                "mtls_required": status["mtls_required"],
                "hmac_required": status["hmac_required"],
                "client_label": label,
                "note": "Place your issued client cert/key and Bearer token here securely; never commit secrets.",
                "endpoints": [
                    "GET  /v1/health",
                    "GET  /v1/status",
                    "GET  /v1/models",
                    "GET  /v1/tools",
                    "POST /v1/tools/call",
                    "POST /v1/agent/chat",
                    "GET  /v1/events",
                    "GET  /v1/events/wait",
                    "GET  /v1/models/tiers",
                    "GET  /v1/symbiosis/state",
                    "POST /v1/symbiosis/register",
                    "POST /v1/symbiosis/heartbeat",
                    "GET  /v1/symbiosis/missions",
                    "POST /v1/symbiosis/missions/claim",
                    "POST /v1/symbiosis/missions/complete",
                    "POST /v1/symbiosis/court",
                    "POST /v1/symbiosis/verdicts",
                    "GET  /v1/symbiosis/receipts",
                    "POST /v1/symbiosis/rollback",
                    "POST /v1/symbiosis/mode",
                    "POST /v1/symbiosis/blackboard",
                    "POST /v1/symbiosis/evolve",
                    "GET  /api/tags",
                    "POST /api/chat",
                    "POST /api/generate",
                    "POST /api/embed",
                    "POST /v1/chat/completions",
                ],
            }
            (dest / "gateway_connection.json").write_text(json.dumps(connect_info, indent=2), encoding="utf-8")
            return True, f"Exported client bundle (ca.crt + client_example.py + gateway_connection.json) to {dest}", dest
        except Exception as exc:
            return False, f"Failed exporting client bundle: {exc}", dest
