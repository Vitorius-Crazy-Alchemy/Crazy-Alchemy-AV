"""
Crazy Alchemy - AlchemyMesh™ FleetServerHub

Runs inside CoreServiceDaemon (when Windows Service is installed) or in-process
in main_win.py. Serves enrolled Clients over LAN-scoped mTLS (or HMAC-TLS /
loopback dev envelope when cryptography is not yet installed).
"""

from __future__ import annotations

import gzip
import json
import logging
import secrets
import socket
import socketserver
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from backend.fleet.config import FleetPolicy, get_fleet_data_dir
from backend.fleet.crypto import (
    CRYPTO_MODE_HMAC,
    CRYPTO_MODE_MTLS,
    HAS_CRYPTOGRAPHY,
    ReplayCache,
    build_server_ssl_context,
    derive_sas_code,
    ensure_server_pki,
    extract_peer_cert_info,
    extract_peer_cert_serial_from_der,
    generate_enroll_token,
    hash_token,
    make_relay_ticket,
    sign_client_csr,
    verify_hmac_request,
)
from backend.fleet.discovery import WhisperPairBeaconEmitter
from backend.fleet.herdpulse import HerdPulseCorrelator
from backend.fleet.merkle import ContentAddressedStore
from backend.fleet.policy import compute_policy_digest, evaluate_canary_health
from backend.fleet.protocol import (
    ALLOWED_COMMAND_TYPES,
    PROTOCOL_VERSION,
    is_allowed_lan_peer_ip,
    is_valid_md5,
    is_valid_sha256,
    sanitize_node_name,
    validate_settings_patch,
    validate_yara_content,
)
from backend.fleet.server_db import FleetServerDB
from backend.fleet.sync_adapters import (
    export_domains_bundle,
    export_exclusions_bundle,
    export_hashes_bundle,
    export_yara_bundle,
    get_signature_counts,
    upsert_hash_records,
)
from backend.time_utils import local_now_iso

logger = logging.getLogger("crazyalchemy.fleet.server")

MAX_JSON_BODY = 8 * 1024 * 1024  # 8 MiB


class _ThreadedFleetServer(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, RequestHandlerClass, ssl_ctx=None):
        self._fleet_ssl_ctx = ssl_ctx
        super().__init__(server_address, RequestHandlerClass)

    def process_request_thread(self, request, client_address):
        if self._fleet_ssl_ctx is not None:
            try:
                request.settimeout(10.0)
                request = self._fleet_ssl_ctx.wrap_socket(request, server_side=True)
            except Exception:
                try:
                    self.shutdown_request(request)
                except Exception:
                    pass
                return
        super().process_request_thread(request, client_address)


class FleetServerHub:
    """Central LAN Fleet Command Hub for Crazy Alchemy."""

    def __init__(
        self,
        data_dir: Path,
        policy: FleetPolicy,
        *,
        av_engine: Any = None,
        fw_logger: Any = None,
        profiles: Any = None,
        on_event: Optional[Callable[[str, Dict[str, Any]], None]] = None,
    ):
        self.data_dir = Path(data_dir)
        self.policy = policy
        self.fleet_dir = get_fleet_data_dir(self.data_dir)
        self.pki_dir = self.fleet_dir / "pki"
        self.cas = ContentAddressedStore(self.fleet_dir / "cas")
        self.db = FleetServerDB(self.fleet_dir)
        self.av_engine = av_engine
        self.fw_logger = fw_logger
        self.profiles = profiles
        self.on_event = on_event

        self.pki_meta = ensure_server_pki(self.pki_dir, server_name=policy.fleet_node_name or "CrazyAlchemy-Hub")
        self.server_id = str(self.pki_meta["server_id"])
        self.crypto_mode = str(self.pki_meta["crypto_mode"])
        self.ca_fingerprint = str(self.pki_meta["ca_fingerprint"])
        self.tls_enabled = bool(self.pki_meta.get("tls_enabled"))

        self.replay_cache = ReplayCache()
        self._rate_lock = threading.Lock()
        self._enroll_failures: Dict[str, List[float]] = {}
        self._tx_acks_lock = threading.Lock()
        self._tx_acks: Dict[str, Dict[str, Any]] = {}

        self.herdpulse = HerdPulseCorrelator(
            self.db,
            auto_inoculate=bool(policy.fleet_herdpulse_auto_inoculate),
            on_inoculate=self._execute_herdpulse_inoculation,
        )

        self._httpd: Optional[_ThreadedFleetServer] = None
        self._http_thread: Optional[threading.Thread] = None
        self._housekeeper_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._beacon: Optional[WhisperPairBeaconEmitter] = None
        self.bound_port: int = int(policy.fleet_port)

    @property
    def is_running(self) -> bool:
        return self._httpd is not None and self._http_thread is not None and self._http_thread.is_alive()

    def _emit_event(self, kind: str, payload: Dict[str, Any]) -> None:
        if self.on_event:
            try:
                self.on_event(kind, payload)
            except Exception:
                pass

    def _log(self, event_type: str, severity: str, msg: str, details: Optional[dict] = None) -> None:
        if self.fw_logger and hasattr(self.fw_logger, "log_event"):
            try:
                self.fw_logger.log_event(event_type, severity, msg, details=details)
            except Exception:
                pass

    def _cluster_hmac_hex(self) -> str:
        p = self.pki_dir / "cluster_hmac.key"
        return p.read_text(encoding="ascii").strip() if p.is_file() else ""

    def _check_enroll_rate_limit(self, ip: str) -> bool:
        now = time.time()
        with self._rate_lock:
            recent = [t for t in self._enroll_failures.get(ip, []) if now - t <= 60.0]
            self._enroll_failures[ip] = recent
            return len(recent) < 5

    def _record_enroll_failure(self, ip: str) -> None:
        now = time.time()
        with self._rate_lock:
            recent = [t for t in self._enroll_failures.get(ip, []) if now - t <= 60.0]
            recent.append(now)
            self._enroll_failures[ip] = recent

    # ── Lifecycle ─────────────────────────────────────────────────────

    def start(self) -> int:
        if self.is_running:
            return self.bound_port

        bind_host = self.policy.fleet_bind_host
        if not self.tls_enabled and not self.policy.fleet_allow_dev_plain_loopback:
            # Fail safely to loopback only when neither cryptography nor OpenSSL cert is available.
            bind_host = "127.0.0.1"
            logger.warning(
                "AlchemyMesh ServerHub binding strictly to 127.0.0.1 (no TLS cert found). "
                "Install 'cryptography>=42.0.0' for LAN mTLS encryption."
            )

        ssl_ctx = build_server_ssl_context(self.pki_dir, require_client_cert=False) if self.tls_enabled else None
        hub = self

        class FleetHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_json(self, code: int, obj: Any) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _send_bytes(self, code: int, body: bytes, ctype: str = "application/octet-stream") -> None:
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _read_body(self) -> Optional[bytes]:
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    return None
                if length < 0 or length > MAX_JSON_BODY:
                    return None
                return self.rfile.read(length) if length > 0 else b""

            def _guard_ip(self) -> Optional[str]:
                ip = str(self.client_address[0])
                if not is_allowed_lan_peer_ip(ip):
                    self._send_json(403, {"error": "non_lan_peer_rejected"})
                    return None
                return ip

            def _authenticate(self, method: str, path: str, body: bytes) -> Optional[Dict[str, Any]]:
                # 1. mTLS client certificate authentication
                if hub.crypto_mode == CRYPTO_MODE_MTLS and hub.tls_enabled:
                    cn, serial = extract_peer_cert_info(self.connection)
                    if not serial and hasattr(self.connection, "getpeercert"):
                        try:
                            serial = extract_peer_cert_serial_from_der(self.connection.getpeercert(binary_form=True))
                        except Exception:
                            serial = None
                    if not cn or not serial:
                        self._send_json(401, {"error": "client_cert_required"})
                        return None
                    if hub.db.is_cert_revoked(serial):
                        self._send_json(403, {"error": "cert_revoked"})
                        return None
                    node = hub.db.get_node(cn)
                    if not node or node.get("status") == "revoked":
                        self._send_json(403, {"error": "node_revoked_or_unknown"})
                        return None
                    if str(node.get("cert_serial") or "").lstrip("0").lower() != serial.lstrip("0").lower():
                        self._send_json(403, {"error": "cert_serial_mismatch"})
                        return None
                    return node

                # 2. HMAC-SHA256 mutual auth + anti-replay cache
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                node_id = hdrs.get("x-fleet-node-id", "")
                if not node_id:
                    self._send_json(401, {"error": "missing_node_id"})
                    return None
                node = hub.db.get_node(node_id)
                if not node or node.get("status") == "revoked":
                    self._send_json(403, {"error": "node_revoked_or_unknown"})
                    return None
                if node.get("crypto_mode") == CRYPTO_MODE_MTLS:
                    self._send_json(403, {"error": "downgrade_rejected"})
                    return None
                secret_hex = str(node.get("node_secret_hex") or "")
                if not secret_hex:
                    self._send_json(401, {"error": "no_node_secret"})
                    return None
                ok, err = verify_hmac_request(
                    secret_hex, method, path, body, hdrs, replay_cache=hub.replay_cache
                )
                if not ok:
                    self._send_json(401, {"error": err})
                    return None
                return node

            def do_GET(self) -> None:
                ip = self._guard_ip()
                if not ip:
                    return
                parsed = urllib.parse.urlparse(self.path)
                path = parsed.path

                if path == "/api/v1/health-public":
                    self._send_json(200, {
                        "status": "ok",
                        "protocol": PROTOCOL_VERSION,
                        "server_id": hub.server_id,
                        "server_name": hub.policy.fleet_node_name,
                        "crypto_mode": hub.crypto_mode,
                        "tls_enabled": hub.tls_enabled,
                        "ca_fp_prefix": hub.ca_fingerprint[:16],
                    })
                    return

                if path.startswith("/api/v1/enroll/"):
                    req_id = path.split("/api/v1/enroll/", 1)[1].strip()
                    resp_code, obj = hub._handle_enroll_poll(req_id)
                    self._send_json(resp_code, obj)
                    return

                node = self._authenticate("GET", path, b"")
                if not node:
                    return

                if path.startswith("/api/v1/artifacts/chunks/"):
                    digest = path.split("/api/v1/artifacts/chunks/", 1)[1].strip().lower()
                    data = hub.cas.get_chunk(digest)
                    if data is None:
                        self._send_json(404, {"error": "chunk_not_found"})
                        return
                    self._send_bytes(200, data)
                    return

                if path.startswith("/api/v1/artifacts/") and path.endswith("/manifest"):
                    domain = path[len("/api/v1/artifacts/") : -len("/manifest")].strip("/")
                    man = hub.cas.get_manifest(domain)
                    if not man:
                        self._send_json(404, {"error": "manifest_not_found"})
                        return
                    self._send_json(200, man)
                    return

                self._send_json(404, {"error": "not_found"})

            def do_POST(self) -> None:
                ip = self._guard_ip()
                if not ip:
                    return
                parsed = urllib.parse.urlparse(self.path)
                path = parsed.path
                body = self._read_body()
                if body is None:
                    self._send_json(413, {"error": "payload_too_large"})
                    return

                if path == "/api/v1/enroll":
                    try:
                        req_obj = json.loads(body.decode("utf-8"))
                    except Exception:
                        self._send_json(400, {"error": "invalid_json"})
                        return
                    if not isinstance(req_obj, dict):
                        self._send_json(400, {"error": "json_object_required"})
                        return
                    code, resp = hub._handle_enroll_submit(ip, req_obj)
                    self._send_json(code, resp)
                    return

                node = self._authenticate("POST", path, body)
                if not node:
                    return

                try:
                    if self.headers.get("Content-Encoding", "").lower() == "gzip":
                        import zlib as _zlib
                        _dec = _zlib.decompressobj(16 + _zlib.MAX_WBITS)
                        _out = _dec.decompress(body, 32 * 1024 * 1024 + 1)
                        if len(_out) > 32 * 1024 * 1024 or not _dec.eof:
                            self._send_json(413, {"error": "decompressed_body_too_large"})
                            return
                        raw = _out
                    else:
                        raw = body
                    payload = json.loads(raw.decode("utf-8")) if raw else {}
                    if not isinstance(payload, dict):
                        self._send_json(400, {"error": "json_object_required"})
                        return
                except Exception:
                    self._send_json(400, {"error": "invalid_json"})
                    return

                nid = str(node["node_id"])
                if path == "/api/v1/heartbeat":
                    self._send_json(200, hub._handle_heartbeat(node, ip, payload))
                    return
                if path.startswith("/api/v1/commands/") and path.endswith("/result"):
                    cmd_id = path[len("/api/v1/commands/") : -len("/result")].strip("/")
                    st = str(payload.get("status") or "failed")
                    res_data = payload.get("result") if isinstance(payload.get("result"), dict) else {}
                    job_id = hub.db.record_command_result(cmd_id, nid, st, res_data)
                    hub._emit_event("command_result", {"node_id": nid, "command_id": cmd_id, "job_id": job_id, "status": st})
                    self._send_json(200, {"status": "ok", "job_id": job_id})
                    return
                if path.startswith("/api/v1/tx/") and path.endswith("/ack"):
                    tx_id = path[len("/api/v1/tx/") : -len("/ack")].strip("/")
                    now_ack = time.time()
                    with hub._tx_acks_lock:
                        stale_tx = [k for k, v in hub._tx_acks.items() if now_ack - float(v.get("acked_at") or 0.0) > 600.0]
                        for k in stale_tx:
                            hub._tx_acks.pop(k, None)
                        if len(hub._tx_acks) >= 4096:
                            oldest_tx = min(hub._tx_acks.items(), key=lambda kv: float(kv[1].get("acked_at") or 0.0))[0]
                            hub._tx_acks.pop(oldest_tx, None)
                        hub._tx_acks[tx_id] = {"node_id": nid, "acked_at": now_ack, "payload": payload}
                    self._send_json(200, {"status": "acked", "tx_id": tx_id})
                    return
                if path == "/api/v1/logs/batch":
                    events = payload.get("events") if isinstance(payload.get("events"), list) else []
                    res = hub.db.ingest_log_batch(nid, str(node.get("display_name") or nid), events)
                    if res.get("tamper_detected"):
                        hub._log(
                            "fleet_log_tamper", "critical",
                            f"LedgerLog™ tamper alert on {node.get('display_name')}: {res.get('tamper_reason')}",
                            details={"node_id": nid},
                        )
                    hub._emit_event("logs_ingested", {"node_id": nid, **res})
                    self._send_json(200, res)
                    return
                if path == "/api/v1/herdpulse/ioc":
                    res = hub.herdpulse.ingest_candidate(
                        node_id=nid,
                        ioc_type=str(payload.get("ioc_type") or ""),
                        ioc_value=str(payload.get("ioc_value") or ""),
                        family_or_reason=str(payload.get("family_or_reason") or ""),
                        severity=str(payload.get("severity") or "high"),
                        confirmed_malicious=bool(payload.get("confirmed_malicious")),
                    )
                    if res.get("accepted"):
                        hub._emit_event("herdpulse_ioc", res["ioc"])
                    self._send_json(200 if res.get("accepted") else 400, res)
                    return
                if path == "/api/v1/config/snapshot":
                    hub.db.update_node_config_snapshot(nid, payload)
                    self._send_json(200, {"status": "ok"})
                    return

                self._send_json(404, {"error": "not_found"})

        httpd = _ThreadedFleetServer((bind_host, int(self.policy.fleet_port)), FleetHandler, ssl_ctx=ssl_ctx)
        self._httpd = httpd
        self.bound_port = int(httpd.server_address[1])
        self._stop_event.clear()

        self._http_thread = threading.Thread(target=httpd.serve_forever, daemon=True, name="alchemymesh-server")
        self._http_thread.start()

        self._housekeeper_thread = threading.Thread(target=self._housekeeper_loop, daemon=True, name="alchemymesh-housekeeper")
        self._housekeeper_thread.start()

        if self.policy.fleet_discovery_enabled and bind_host != "127.0.0.1":
            self._beacon = WhisperPairBeaconEmitter(
                server_id=self.server_id,
                server_name=self.policy.fleet_node_name or "CrazyAlchemy-Hub",
                fleet_port=self.bound_port,
                ca_fingerprint=self.ca_fingerprint,
                crypto_mode=self.crypto_mode,
                port=self.policy.fleet_discovery_port,
            )
            self._beacon.start()

        # Publish baseline artifacts asynchronously so Server Hub startup doesn't block compressing malware_hashes.db
        def _bg_publish():
            try:
                self.publish_all_av_artifacts()
            except Exception as exc:
                logger.debug(f"Initial artifact publish notice: {exc}")

        threading.Thread(target=_bg_publish, daemon=True, name="fleet-initial-publish").start()

        self._log("fleet_server_started", "info", f"AlchemyMesh™ Server Hub listening on {bind_host}:{self.bound_port} ({self.crypto_mode})")
        return self.bound_port

    def stop(self) -> None:
        self._stop_event.set()
        if self._beacon:
            self._beacon.stop()
            self._beacon = None
        if self._httpd:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:
                pass
            self._httpd = None
        if self._http_thread and self._http_thread.is_alive():
            self._http_thread.join(timeout=2.0)
        if self._housekeeper_thread and self._housekeeper_thread.is_alive():
            self._housekeeper_thread.join(timeout=1.5)

    def _housekeeper_loop(self) -> None:
        last_prune_ts = 0.0
        while not self._stop_event.is_set():
            try:
                self.evaluate_canary_jobs()
            except Exception as exc:
                logger.debug(f"CanaryGate housekeeper notice: {exc}")
            now_m = time.monotonic()
            if (now_m - last_prune_ts) >= 3600.0:
                last_prune_ts = now_m
                if hasattr(self.db, "prune_old_logs"):
                    try:
                        self.db.prune_old_logs()
                    except Exception:
                        pass
            self._stop_event.wait(timeout=5.0)

    # ── Enrollment handlers ───────────────────────────────────────────

    def create_enroll_token(
        self,
        *,
        ttl_sec: int = 900,
        max_uses: int = 1,
        auto_approve: bool = False,
        default_group: str = "Default",
    ) -> Dict[str, Any]:
        plaintext = generate_enroll_token()
        meta = self.db.create_enroll_token(
            plaintext, ttl_sec=ttl_sec, max_uses=max_uses,
            auto_approve=auto_approve, default_group=default_group,
        )
        return {**meta, "token": plaintext, "port": self.bound_port, "ca_fingerprint": self.ca_fingerprint}

    def _handle_enroll_submit(self, ip: str, req: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        if not self._check_enroll_rate_limit(ip):
            return 429, {"error": "rate_limited"}
        tok = str(req.get("token") or "").strip()
        if not tok:
            self._record_enroll_failure(ip)
            return 401, {"error": "missing_token"}
        tok_row = self.db.validate_and_consume_token(tok)
        if not tok_row:
            self._record_enroll_failure(ip)
            return 401, {"error": "invalid_or_expired_token"}

        node_name = sanitize_node_name(str(req.get("node_name") or ""), f"CLIENT-{ip.replace('.', '-')}")
        client_nonce = str(req.get("client_nonce") or secrets.token_hex(16))
        sas_code = derive_sas_code(self.ca_fingerprint, hash_token(tok), client_nonce)
        pending = self.db.create_pending_enrollment(
            token_id=tok_row["token_id"],
            node_name=node_name,
            hostname=str(req.get("hostname") or "")[:128],
            ip_address=ip,
            os_version=str(req.get("os_version") or "")[:64],
            app_version=str(req.get("app_version") or "")[:32],
            hw_id=str(req.get("hw_id") or "")[:128],
            csr_pem=str(req.get("csr_pem") or ""),
            client_nonce=client_nonce,
            sas_code=sas_code,
            crypto_mode=self.crypto_mode,
            default_group=str(tok_row.get("default_group") or "Default"),
        )
        req_id = pending["req_id"]

        if int(tok_row.get("auto_approve") or 0) == 1:
            ok, issued = self.approve_enrollment(req_id)
            if ok:
                return 200, {**issued, "sas_code": sas_code, "status": "approved"}
            return 500, issued

        self._emit_event("enrollment_pending", {"req_id": req_id, "node_name": node_name, "ip": ip, "sas_code": sas_code})
        return 202, {
            "status": "pending",
            "req_id": req_id,
            "sas_code": sas_code,
            "ca_fingerprint": self.ca_fingerprint,
            "crypto_mode": self.crypto_mode,
        }

    def approve_enrollment(self, req_id: str) -> Tuple[bool, Dict[str, Any]]:
        pending = self.db.get_pending_enrollment(req_id)
        if not pending or pending.get("status") != "pending":
            return False, {"error": "enrollment_not_pending"}
        node_id = f"node-{secrets.token_hex(8)}"
        cert_pem = ""
        cert_serial = ""
        secret_hex = ""
        ca_cert_pem = ""
        cluster_hmac = ""

        if self.crypto_mode == CRYPTO_MODE_MTLS and HAS_CRYPTOGRAPHY:
            csr_pem = str(pending.get("csr_pem") or "").encode("utf-8")
            if not csr_pem:
                return False, {"error": "missing_csr_for_mtls"}
            try:
                signed_bytes, cert_serial = sign_client_csr(self.pki_dir, csr_pem, node_id)
                cert_pem = signed_bytes.decode("utf-8")
                ca_cert_pem = (self.pki_dir / "ca.crt").read_text(encoding="utf-8")
            except Exception as exc:
                return False, {"error": f"csr_sign_failed: {exc}"}
        else:
            secret_hex = secrets.token_hex(32)
            cluster_hmac = self._cluster_hmac_hex()
            if (self.pki_dir / "server.crt").is_file():
                ca_cert_pem = (self.pki_dir / "server.crt").read_text(encoding="utf-8")

        self.db.finalize_pending_enrollment(
            req_id, approved=True, node_id=node_id,
            cert_pem=cert_pem, cert_serial=cert_serial, secret_hex=secret_hex,
        )
        self._log("fleet_node_enrolled", "info", f"Enrolled client '{pending['node_name']}' ({node_id}) via WhisperPair™ SAS {pending['sas_code']}")
        self._emit_event("node_enrolled", {"node_id": node_id, "node_name": pending["node_name"]})
        return True, {
            "status": "approved",
            "node_id": node_id,
            "server_id": self.server_id,
            "crypto_mode": self.crypto_mode,
            "ca_fingerprint": self.ca_fingerprint,
            "ca_cert_pem": ca_cert_pem,
            "client_cert_pem": cert_pem,
            "node_secret_hex": secret_hex,
            "ed25519_pub_b64": self.pki_meta.get("ed25519_pub_b64", ""),
            "cluster_hmac_key_hex": cluster_hmac,
            "merkle_roots": self.cas.get_all_roots(),
        }

    def reject_enrollment(self, req_id: str) -> bool:
        res = self.db.finalize_pending_enrollment(req_id, approved=False)
        return res is not None

    def _handle_enroll_poll(self, req_id: str) -> Tuple[int, Dict[str, Any]]:
        row = self.db.get_pending_enrollment(req_id)
        if not row:
            return 404, {"error": "not_found"}
        st = row.get("status")
        if st == "pending":
            return 202, {"status": "pending", "sas_code": row["sas_code"]}
        if st == "rejected":
            return 403, {"status": "rejected"}
        if st != "approved":
            return 410, {"status": st}
        ca_cert_pem = ""
        if self.crypto_mode == CRYPTO_MODE_MTLS and (self.pki_dir / "ca.crt").is_file():
            ca_cert_pem = (self.pki_dir / "ca.crt").read_text(encoding="utf-8")
        elif (self.pki_dir / "server.crt").is_file():
            ca_cert_pem = (self.pki_dir / "server.crt").read_text(encoding="utf-8")
        return 200, {
            "status": "approved",
            "node_id": row["issued_node_id"],
            "server_id": self.server_id,
            "crypto_mode": row["crypto_mode"],
            "ca_fingerprint": self.ca_fingerprint,
            "ca_cert_pem": ca_cert_pem,
            "client_cert_pem": row["issued_cert_pem"],
            "node_secret_hex": row["issued_secret_hex"],
            "ed25519_pub_b64": self.pki_meta.get("ed25519_pub_b64", ""),
            "cluster_hmac_key_hex": self._cluster_hmac_hex() if row["crypto_mode"] != CRYPTO_MODE_MTLS else "",
            "merkle_roots": self.cas.get_all_roots(),
        }

    # ── Heartbeat, LanRelay™ tickets & Command Dispatch ───────────────

    def _handle_heartbeat(self, node: Dict[str, Any], ip: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        nid = str(node["node_id"])
        self.db.update_node_heartbeat(nid, ip, payload)
        server_roots = self.cas.get_all_roots()
        client_roots = payload.get("merkle_roots") if isinstance(payload.get("merkle_roots"), dict) else {}

        # Issue LanRelay™ tickets for any domain where another healthy peer already holds the exact root
        relay_tickets: Dict[str, List[Dict[str, Any]]] = {}
        for dom, root in server_roots.items():
            if client_roots.get(dom) != root:
                peers = self.db.get_relay_peers(nid, dom, root, max_peers=3)
                if peers:
                    relay_tickets[dom] = [
                        {
                            "peer_ip": p["ip"],
                            "peer_port": p["port"],
                            "ticket": make_relay_ticket(self.pki_dir, dom, root, p["ip"], p["port"]),
                        }
                        for p in peers
                    ]

        commands = self.db.pop_pending_commands_for_node(nid)
        return {
            "status": "ok",
            "server_id": self.server_id,
            "server_time": int(time.time()),
            "merkle_roots": server_roots,
            "commands": commands,
            "relay_tickets": relay_tickets,
        }

    # ── Artifact Publishing (AV Hashes / Domains / YARA / Exclusions) ─

    def publish_hashes_artifact(self) -> Dict[str, Any]:
        import sqlite3
        from contextlib import closing
        custom_rows: List[Dict[str, Any]] = []
        with closing(sqlite3.connect(str(self.db.state_db))) as conn:
            conn.row_factory = sqlite3.Row
            custom_rows = [dict(r) for r in conn.execute("SELECT * FROM custom_hashes").fetchall()]
        gz = export_hashes_bundle(self.data_dir, extra_custom=custom_rows)
        counts = get_signature_counts(self.data_dir)
        ver = self.db.bump_artifact_version("hashes")
        return self.cas.publish_bytes(
            "hashes", gz, self.pki_dir, version=ver,
            content_type="application/x-sqlite3+gzip",
            metadata={"hash_count": counts["hash_count"] + len(custom_rows)},
        )

    def publish_domains_artifact(self) -> Dict[str, Any]:
        gz = export_domains_bundle(self.data_dir)
        counts = get_signature_counts(self.data_dir)
        ver = self.db.bump_artifact_version("domains")
        return self.cas.publish_bytes(
            "domains", gz, self.pki_dir, version=ver,
            content_type="application/json+gzip",
            metadata={"domain_count": counts["domain_count"]},
        )

    def publish_yara_artifact(self) -> Dict[str, Any]:
        gz = export_yara_bundle(self.data_dir)
        counts = get_signature_counts(self.data_dir)
        ver = self.db.bump_artifact_version("yara")
        return self.cas.publish_bytes(
            "yara", gz, self.pki_dir, version=ver,
            content_type="application/json+gzip",
            metadata={"yara_count": counts["yara_count"], "yara_digest": counts["yara_digest"]},
        )

    def publish_exclusions_artifact(self) -> Dict[str, Any]:
        gz = export_exclusions_bundle(self.data_dir)
        ver = self.db.bump_artifact_version("exclusions")
        return self.cas.publish_bytes(
            "exclusions", gz, self.pki_dir, version=ver,
            content_type="application/json+gzip",
        )

    def publish_all_av_artifacts(self) -> Dict[str, str]:
        self.publish_hashes_artifact()
        self.publish_domains_artifact()
        self.publish_yara_artifact()
        self.publish_exclusions_artifact()
        return self.cas.get_all_roots()

    def add_custom_hash_and_publish(
        self,
        *,
        sha256: str = "",
        md5: str = "",
        family: str = "Fleet.CustomMalware",
        category: str = "Malware",
        severity: str = "critical",
        source: str = "FleetAdmin",
    ) -> Tuple[bool, str]:
        sha = str(sha256 or "").strip().lower()
        m5 = str(md5 or "").strip().lower()
        if not is_valid_sha256(sha) and not is_valid_md5(m5):
            return False, "Provide a valid non-trivial SHA-256 (64 hex) or MD5 (32 hex) digest."
        rec = {
            "hash_sha256": sha if is_valid_sha256(sha) else f"md5:{m5}",
            "hash_md5": m5 if is_valid_md5(m5) else "",
            "malware_family": str(family or "Fleet.CustomMalware")[:128],
            "threat_category": str(category or "Malware")[:64],
            "severity": severity if severity in ("low", "medium", "high", "critical") else "critical",
            "source": str(source or "FleetAdmin")[:64],
            "date_added": local_now_iso(timespec="seconds"),
        }
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(str(self.db.state_db))) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO custom_hashes VALUES (?, ?, ?, ?, ?, ?, ?)",
                (rec["hash_sha256"], rec["hash_md5"], rec["malware_family"], rec["threat_category"], rec["severity"], rec["source"], rec["date_added"]),
            )
            conn.commit()
        # Also insert into the Server's own local AV DB
        upsert_hash_records(self.data_dir, [rec])
        if self.av_engine is not None and hasattr(self.av_engine, "invalidate_hash_db_cache"):
            try:
                self.av_engine.invalidate_hash_db_cache()
            except Exception:
                pass
        self.publish_hashes_artifact()
        self._log("fleet_hash_published", "info", f"Published custom hash {rec['hash_sha256'][:16]}... ({rec['malware_family']}) to AlchemyMesh™")
        return True, f"Published {rec['malware_family']} ({rec['hash_sha256'][:16]}...) to fleet Merkle store."

    def upload_yara_and_publish(self, filename: str, content: bytes) -> Tuple[bool, str]:
        ok, err = validate_yara_content(filename, content)
        if not ok:
            return False, err
        r_dir = self.data_dir / "signatures" / "rules"
        r_dir.mkdir(parents=True, exist_ok=True)
        (r_dir / filename).write_bytes(content)
        if self.av_engine and hasattr(self.av_engine, "reload_yara_rules"):
            try:
                self.av_engine.reload_yara_rules()
            except Exception:
                pass
        self.publish_yara_artifact()
        return True, f"Validated and published YARA rule '{filename}' to fleet."

    # ── Remote Commands, Edits, Policies & CanaryGate™ ────────────────

    def dispatch_remote_command(
        self,
        cmd_type: str,
        payload: Dict[str, Any],
        target_node_ids: List[str],
        *,
        canary_node_ids: Optional[List[str]] = None,
        canary_hold_sec: int = 0,
        deadman_sec: int = 45,
        created_by: str = "admin",
    ) -> Tuple[bool, Dict[str, Any]]:
        ctype = str(cmd_type or "").strip().upper()
        if ctype not in ALLOWED_COMMAND_TYPES:
            return False, {"error": f"Command type not allowlisted: {ctype}"}
        if not target_node_ids:
            return False, {"error": "No target nodes selected"}
        if ctype == "CONFIG_EDIT":
            acc, rej = validate_settings_patch(payload.get("settings") or {})
            if not acc:
                return False, {"error": "No valid editable settings", "rejected": rej}
            payload = {**payload, "settings": acc}
        job = self.db.create_job(
            job_type=ctype,
            payload=payload,
            target_node_ids=target_node_ids,
            created_by=created_by,
            canary_node_ids=canary_node_ids,
            canary_hold_sec=canary_hold_sec,
            deadman_sec=deadman_sec,
        )
        return True, job

    def push_policy_pack(
        self,
        policy_id: str,
        target_node_ids: List[str],
        *,
        canary_node_ids: Optional[List[str]] = None,
        canary_hold_sec: int = 0,
        deadman_sec: int = 45,
    ) -> Tuple[bool, Dict[str, Any]]:
        pack = self.db.get_policy_pack(policy_id)
        if not pack:
            return False, {"error": "Policy pack not found"}
        for nid in target_node_ids:
            self.db.assign_policy_to_node(nid, policy_id)
        pack_payload = {
            "policy_id": pack["policy_id"],
            "name": pack["name"],
            "version": pack["version"],
            "profile_name": pack["profile_name"],
            "settings": pack["settings"],
            "firewall_rules": pack["firewall_rules"],
            "policy_digest": compute_policy_digest(pack),
        }
        return self.dispatch_remote_command(
            "POLICY_APPLY", pack_payload, target_node_ids,
            canary_node_ids=canary_node_ids, canary_hold_sec=canary_hold_sec,
            deadman_sec=deadman_sec,
        )

    def evaluate_canary_jobs(self) -> List[Dict[str, Any]]:
        actions: List[Dict[str, Any]] = []
        nodes_by_id = {n["node_id"]: n for n in self.db.list_nodes()}
        for j in self.db.list_jobs(limit=100):
            if j["status"] != "canary":
                continue
            full_j = self.db.get_job(j["job_id"])
            if not full_j:
                continue
            action, reason = evaluate_canary_health(full_j, nodes_by_id)
            if action == "promote":
                self.db.promote_canary_job(full_j["job_id"])
                actions.append({"job_id": full_j["job_id"], "action": "promote", "reason": reason})
            elif action == "halt":
                self.db.pause_or_halt_job(full_j["job_id"], "paused_regressed", reason)
                self._log("fleet_canary_halted", "warning", f"CanaryGate™ halted job {full_j['job_id']}: {reason}")
                actions.append({"job_id": full_j["job_id"], "action": "halt", "reason": reason})
        return actions

    def _execute_herdpulse_inoculation(self, ioc_rec: Dict[str, Any]) -> Dict[str, Any]:
        nodes = [n["node_id"] for n in self.db.list_nodes() if n.get("effective_status") in ("online", "drifted")]
        ioc_type = str(ioc_rec.get("ioc_type") or "")
        ioc_val = str(ioc_rec.get("ioc_value") or "")
        reason = str(ioc_rec.get("family_or_reason") or "HerdPulse™ Threat")
        sev = str(ioc_rec.get("severity") or "critical")
        if ioc_type == "sha256":
            self.add_custom_hash_and_publish(sha256=ioc_val, family=reason, category="HerdPulse.IOC", severity=sev, source="HerdPulse")
            return {"action": "hash_published", "targets": len(nodes)}
        if ioc_type == "md5":
            self.add_custom_hash_and_publish(md5=ioc_val, family=reason, category="HerdPulse.IOC", severity=sev, source="HerdPulse")
            return {"action": "hash_published", "targets": len(nodes)}
        if ioc_type == "ip" and nodes:
            ok, job = self.dispatch_remote_command("BLOCK_IP", {"ip": ioc_val, "reason": f"HerdPulse: {reason}"}, nodes)
            return {"action": "block_ip_job", "ok": ok, "job_id": job.get("job_id")}
        if ioc_type == "domain":
            from backend.fleet.sync_adapters import apply_domains_bundle
            gz = gzip.compress(json.dumps({"domains": [{"domain": ioc_val, "threat_type": "herdpulse", "malware_family": reason, "source": "HerdPulse", "confidence": 95}]}).encode("utf-8"))
            apply_domains_bundle(self.data_dir, gz)
            self.publish_domains_artifact()
            return {"action": "domain_published", "targets": len(nodes)}
        return {"action": "noop"}

    # ── Status & Visualization Helpers ────────────────────────────────

    def get_fleet_overview(self) -> Dict[str, Any]:
        nodes = self.db.list_nodes()
        counts = get_signature_counts(self.data_dir)
        online = sum(1 for n in nodes if n.get("effective_status") == "online")
        drifted = sum(1 for n in nodes if n.get("effective_status") == "drifted")
        offline = sum(1 for n in nodes if n.get("effective_status") == "offline")
        tamper = sum(1 for n in nodes if n.get("log_tamper_flag"))
        return {
            "role": "server",
            "running": self.is_running,
            "server_id": self.server_id,
            "port": self.bound_port,
            "crypto_mode": self.crypto_mode,
            "tls_enabled": self.tls_enabled,
            "ca_fingerprint": self.ca_fingerprint,
            "node_count": len(nodes),
            "online_count": online,
            "drifted_count": drifted,
            "offline_count": offline,
            "log_tamper_alerts": tamper,
            "pending_enrollments": len(self.db.list_pending_enrollments()),
            "herdpulse_candidates": len(self.db.list_herdpulse_iocs("candidate")),
            "server_hashes": counts["hash_count"],
            "server_domains": counts["domain_count"],
            "server_yara": counts["yara_count"],
            "merkle_roots": self.cas.get_all_roots(),
        }

    def get_constellation_snapshot(self) -> List[Dict[str, Any]]:
        """Lightweight read-only payload for ALCHEMAP™ Gibson 3D Map Fleet Constellation overlay."""
        nodes = self.db.list_nodes()
        return [
            {
                "node_id": n["node_id"],
                "name": n["display_name"],
                "ip": n["ip_address"],
                "status": n["effective_status"],
                "panic": bool(n.get("panic_mode")),
                "tamper": bool(n.get("log_tamper_flag")),
                "hashes": int(n.get("hash_count") or 0),
                "profile": n.get("active_profile") or "",
            }
            for n in nodes
            if n.get("effective_status") != "revoked"
        ]
