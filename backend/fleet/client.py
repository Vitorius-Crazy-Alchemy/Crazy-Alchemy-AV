"""
Crazy Alchemy - AlchemyMesh™ FleetClientAgent

Runs on Managed Client endpoints (inside CoreServiceDaemon when service is
installed, or inside main_win.py otherwise). Implements:
  - WhisperPair™ enrollment + bootstrap token shredding
  - Periodic Merkle-Lane heartbeat (0 bytes synced when roots match)
  - LanRelay™ peer-first chunk fetch with automatic Server fallback
  - Deadman Rollback™ atomic remote firewall & profile edits
  - LedgerLog™ tamper-evident hash-chained shipping of security_events.jsonl
  - HerdPulse™ candidate IOC reporting
  - Single-quota Abuse.ch proxy enforcement with configurable offline fallback
"""

from __future__ import annotations

import gzip
import hashlib
import json
import logging
import os
import platform
import secrets
import socket
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from backend.fleet.config import (
    FleetPolicy,
    get_fleet_data_dir,
    harden_private_dir,
    load_client_bootstrap,
    shred_client_bootstrap,
)
from backend.fleet.crypto import (
    CRYPTO_MODE_MTLS,
    HAS_CRYPTOGRAPHY,
    build_client_ssl_context,
    generate_client_key_and_csr,
    sign_hmac_request,
)
from backend.fleet.merkle import ContentAddressedStore
from backend.fleet.policy import compute_policy_digest, evaluate_node_drift
from backend.fleet.protocol import (
    DEADMAN_PROTECTED_COMMANDS,
    PROTECTED_CONTROL_PLANE_RULES,
    sanitize_node_name,
    validate_settings_patch,
)
from backend.fleet.relay import LanRelayServer, fetch_chunk_from_peer
from backend.fleet.server_db import GENESIS_LOG_HASH, compute_log_chain_hash
from backend.fleet.sync_adapters import (
    apply_domains_bundle,
    apply_exclusions_bundle,
    apply_hashes_bundle,
    apply_yara_bundle,
    build_redacted_config_snapshot,
    get_signature_counts,
    list_quarantine_metadata,
    upsert_hash_records,
)
from backend.time_utils import local_now_iso

logger = logging.getLogger("crazyalchemy.fleet.client")


class FleetClientAgent:
    """Managed endpoint agent communicating with an AlchemyMesh™ Server Hub."""

    def __init__(
        self,
        data_dir: Path,
        policy: FleetPolicy,
        *,
        fw_core: Any = None,
        av_engine: Any = None,
        av_updater: Any = None,
        profiles: Any = None,
        fw_logger: Any = None,
        on_status_change: Optional[Callable[[Dict[str, Any]], None]] = None,
    ):
        self.data_dir = Path(data_dir)
        self.policy = policy
        self.fleet_dir = get_fleet_data_dir(self.data_dir)
        harden_private_dir(self.fleet_dir)
        self.pki_dir = self.fleet_dir / "pki"
        self.pki_dir.mkdir(parents=True, exist_ok=True)
        self.cas = ContentAddressedStore(self.fleet_dir / "cas")
        self.state_db = self.fleet_dir / "fleet_client_state.db"

        self.fw_core = fw_core
        self.av_engine = av_engine
        self.av_updater = av_updater
        self.profiles = profiles
        self.fw_logger = fw_logger
        self.on_status_change = on_status_change

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._relay: Optional[LanRelayServer] = None
        self._connected = False
        self._last_error = ""
        self._last_sas = ""
        self._applied_policy: Optional[Dict[str, Any]] = None
        self._init_state_db()
        try:
            saved_pol = self._kv_get("applied_policy")
            if saved_pol:
                self._applied_policy = json.loads(saved_pol)
        except Exception:
            self._applied_policy = None
        self._recover_interrupted_deadman_tx()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.state_db), timeout=10.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_state_db(self) -> None:
        with self._lock, closing(self._connect()) as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS client_kv (
                    key TEXT PRIMARY KEY,
                    value TEXT
                );
                CREATE TABLE IF NOT EXISTS pending_deadman_tx (
                    tx_id TEXT PRIMARY KEY,
                    command_id TEXT,
                    snapshot_json TEXT NOT NULL,
                    deadline_epoch REAL NOT NULL
                );
            """)
            conn.commit()

    def _kv_get(self, key: str, default: str = "") -> str:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute("SELECT value FROM client_kv WHERE key = ?", (key,)).fetchone()
            return str(row["value"]) if row else default

    def _kv_set(self, key: str, value: str) -> None:
        with self._lock, closing(self._connect()) as conn:
            conn.execute("INSERT OR REPLACE INTO client_kv (key, value) VALUES (?, ?)", (key, str(value)))
            conn.commit()

    def is_enrolled(self) -> bool:
        return bool(self._kv_get("node_id") and self._kv_get("server_host"))

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def get_status(self) -> Dict[str, Any]:
        counts = get_signature_counts(self.data_dir)
        return {
            "role": "client",
            "running": self.is_running,
            "enrolled": self.is_enrolled(),
            "connected": self._connected,
            "node_id": self._kv_get("node_id"),
            "server_host": self._kv_get("server_host") or self.policy.fleet_server_host,
            "server_port": int(self._kv_get("server_port") or self.policy.fleet_port),
            "crypto_mode": self._kv_get("crypto_mode"),
            "managed_lock": bool(self.policy.fleet_managed_lock),
            "last_error": self._last_error,
            "last_sas": self._last_sas,
            "last_contact_epoch": float(self._kv_get("last_contact_epoch") or 0),
            "hash_count": counts["hash_count"],
            "domain_count": counts["domain_count"],
            "yara_count": counts["yara_count"],
            "relay_active": bool(self._relay and self._relay.is_running),
            "relay_chunks_served": int(self._relay.chunks_served) if self._relay else 0,
            "internet_fallback_active": self.should_allow_internet_signature_fallback(),
        }

    def should_allow_internet_signature_fallback(self) -> bool:
        """
        Enforces single Abuse.ch quota across the LAN: Clients skip direct internet
        full-exports while Server is reachable, falling back only if offline > threshold.
        """
        if not self.is_enrolled():
            return True
        if not self.policy.fleet_allow_internet_fallback:
            return False
        last_ok = float(self._kv_get("last_contact_epoch") or 0)
        if last_ok <= 0:
            return False
        return (time.time() - last_ok) >= (int(self.policy.fleet_internet_fallback_hours) * 3600)

    def _base_url(self, host: str, port: int, use_tls: bool) -> str:
        scheme = "https" if use_tls else "http"
        return f"{scheme}://{host}:{int(port)}"

    def _ssl_ctx(self, enroll_only: bool = False):
        use_tls = self._kv_get("tls_enabled", "1") == "1"
        if not use_tls and not enroll_only:
            return None
        ca_p = self.pki_dir / "ca.crt"
        cli_c = self.pki_dir / "client.crt"
        cli_k = self.pki_dir / "client.key"
        return build_client_ssl_context(
            ca_cert_path=ca_p if ca_p.is_file() else None,
            client_cert_path=cli_c if cli_c.is_file() else None,
            client_key_path=cli_k if cli_k.is_file() else None,
            insecure_enroll_only=enroll_only,
        )

    def _request_raw(
        self,
        method: str,
        path: str,
        *,
        body: Optional[bytes] = None,
        authenticated: bool = True,
        host: str = "",
        port: int = 0,
        use_tls: Optional[bool] = None,
        timeout: float = 10.0,
        headers: Optional[Dict[str, str]] = None,
        enroll_only: bool = False,
    ) -> Tuple[int, bytes]:
        srv_h = host or self._kv_get("server_host") or self.policy.fleet_server_host
        srv_p = int(port or self._kv_get("server_port") or self.policy.fleet_port)
        tls_flag = (self._kv_get("tls_enabled", "1") == "1") if use_tls is None else bool(use_tls)
        url = self._base_url(srv_h, srv_p, tls_flag) + path
        raw_body = body or b""
        hdrs = dict(headers or {})
        if authenticated:
            mode = self._kv_get("crypto_mode")
            if mode != CRYPTO_MODE_MTLS:
                nid = self._kv_get("node_id")
                sec = self._kv_get("node_secret_hex")
                if sec and nid:
                    hdrs.update(sign_hmac_request(sec, method, path, raw_body, nid))
        req = urllib.request.Request(url, data=raw_body if method != "GET" else None, headers=hdrs, method=method)
        ctx = self._ssl_ctx(enroll_only=enroll_only) if tls_flag else None
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
                return int(resp.status), resp.read()
        except urllib.error.HTTPError as err:
            try:
                err_body = err.read()
            except Exception:
                err_body = b""
            return int(err.code), err_body

    # ── WhisperPair™ Enrollment ───────────────────────────────────────

    def pair_with_server(
        self,
        server_host: str,
        server_port: int,
        enroll_token: str,
        *,
        node_name: str = "",
        use_tls: Optional[bool] = None,
        wait_approval_sec: float = 120.0,
        on_sas: Optional[Callable[[str], None]] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        srv_host = str(server_host or "").strip()
        srv_port = int(server_port or self.policy.fleet_port)
        if not srv_host or not enroll_token:
            return False, {"error": "Server host and enrollment token are required."}

        # Auto-detect HTTPS vs loopback dev HTTP cleanly if not explicitly specified.
        # Never silently downgrade non-loopback hosts to plaintext HTTP on probe failure.
        if use_tls is None:
            is_loopback_srv = srv_host.lower() in ("127.0.0.1", "::1", "localhost")
            if is_loopback_srv:
                try:
                    code, pub_raw = self._request_raw(
                        "GET", "/api/v1/health-public", authenticated=False,
                        host=srv_host, port=srv_port, use_tls=True, enroll_only=True, timeout=4.0,
                    )
                    use_tls = (code == 200)
                except Exception:
                    use_tls = False
            else:
                use_tls = True

        # Generate local ECDSA-P256 keypair + CSR when cryptography is available
        cli_key_pem, csr_pem = generate_client_key_and_csr(node_name or self.policy.fleet_node_name)
        payload = {
            "token": str(enroll_token).strip(),
            "node_name": sanitize_node_name(node_name or self.policy.fleet_node_name, "CLIENT"),
            "hostname": socket.gethostname(),
            "os_version": f"{platform.system()} {platform.release()}",
            "app_version": "4.3.1",
            "hw_id": hashlib.sha256(f"{socket.gethostname()}|{platform.machine()}".encode("utf-8")).hexdigest()[:32],
            "csr_pem": csr_pem.decode("utf-8") if csr_pem else "",
            "client_nonce": secrets.token_hex(16),
        }
        code, raw = self._request_raw(
            "POST", "/api/v1/enroll",
            body=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            authenticated=False, host=srv_host, port=srv_port,
            use_tls=use_tls, enroll_only=True, timeout=10.0,
        )
        try:
            resp = json.loads(raw.decode("utf-8")) if raw else {}
        except Exception:
            resp = {"error": f"http_{code}"}

        if code == 202 and resp.get("req_id"):
            self._last_sas = str(resp.get("sas_code") or "")
            if on_sas:
                on_sas(self._last_sas)
            deadline = time.monotonic() + max(5.0, float(wait_approval_sec))
            req_id = str(resp["req_id"])
            while time.monotonic() < deadline and not self._stop_event.is_set():
                time.sleep(1.0)
                pc, praw = self._request_raw(
                    "GET", f"/api/v1/enroll/{req_id}",
                    authenticated=False, host=srv_host, port=srv_port,
                    use_tls=use_tls, enroll_only=True, timeout=5.0,
                )
                try:
                    pobj = json.loads(praw.decode("utf-8")) if praw else {}
                except Exception:
                    pobj = {}
                if pc == 200 and pobj.get("status") == "approved":
                    resp = pobj
                    code = 200
                    break
                if pc in (403, 404, 410):
                    return False, {"error": pobj.get("status") or pobj.get("error") or "enrollment_rejected"}

        if code != 200 or resp.get("status") != "approved":
            self._last_error = str(resp.get("error") or f"enroll_failed_{code}")
            return False, resp

        # Persist verified cluster identity (never stores enroll token)
        if resp.get("ca_cert_pem"):
            (self.pki_dir / "ca.crt").write_text(str(resp["ca_cert_pem"]), encoding="utf-8")
        if resp.get("client_cert_pem") and cli_key_pem:
            (self.pki_dir / "client.crt").write_text(str(resp["client_cert_pem"]), encoding="utf-8")
            (self.pki_dir / "client.key").write_bytes(cli_key_pem)
            if os.name != "nt":
                try:
                    os.chmod(self.pki_dir / "client.key", 0o600)
                except OSError:
                    pass

        self._kv_set("node_id", str(resp["node_id"]))
        self._kv_set("server_id", str(resp.get("server_id") or ""))
        self._kv_set("server_host", srv_host)
        self._kv_set("server_port", str(srv_port))
        self._kv_set("tls_enabled", "1" if use_tls else "0")
        self._kv_set("crypto_mode", str(resp.get("crypto_mode") or ""))
        self._kv_set("ca_fingerprint", str(resp.get("ca_fingerprint") or ""))
        self._kv_set("node_secret_hex", str(resp.get("node_secret_hex") or ""))
        self._kv_set("ed25519_pub_b64", str(resp.get("ed25519_pub_b64") or ""))
        self._kv_set("cluster_hmac_key_hex", str(resp.get("cluster_hmac_key_hex") or ""))
        self._kv_set("last_contact_epoch", str(time.time()))
        self._last_sas = str(resp.get("sas_code") or self._last_sas)
        self._connected = True
        self._last_error = ""
        shred_client_bootstrap(self.data_dir)
        if self._relay is not None:
            self._relay.ed25519_pub_b64 = self._kv_get("ed25519_pub_b64")
            self._relay.cluster_hmac_key_hex = self._kv_get("cluster_hmac_key_hex")
            self._relay.expected_mode = self._kv_get("crypto_mode")
        return True, {"node_id": resp["node_id"], "sas_code": self._last_sas, "crypto_mode": resp.get("crypto_mode")}

    def unpair(self) -> None:
        self.stop()
        with self._lock, closing(self._connect()) as conn:
            conn.execute("DELETE FROM client_kv")
            conn.commit()
        for fn in ("ca.crt", "client.crt", "client.key"):
            (self.pki_dir / fn).unlink(missing_ok=True)
        self._connected = False

    # ── Lifecycle & Heartbeat Loop ────────────────────────────────────

    def start(self) -> None:
        if self.is_running:
            return
        self._stop_event.clear()
        if self.policy.fleet_lan_relay_enabled and self.is_enrolled():
            self._start_relay()
        self._thread = threading.Thread(target=self._run_loop, daemon=True, name="alchemymesh-client")
        self._thread.start()

    def _start_relay(self) -> None:
        if not self.is_enrolled():
            return
        if self._relay and self._relay.is_running:
            self._relay.ed25519_pub_b64 = self._kv_get("ed25519_pub_b64")
            self._relay.cluster_hmac_key_hex = self._kv_get("cluster_hmac_key_hex")
            self._relay.expected_mode = self._kv_get("crypto_mode")
            return
        try:
            self._relay = LanRelayServer(
                self.cas,
                bind_host="0.0.0.0" if self._kv_get("tls_enabled", "1") == "1" else "127.0.0.1",
                port=self.policy.fleet_relay_port,
                ed25519_pub_b64=self._kv_get("ed25519_pub_b64"),
                cluster_hmac_key_hex=self._kv_get("cluster_hmac_key_hex"),
                expected_mode=self._kv_get("crypto_mode"),
            )
            self._relay.start()
        except Exception as exc:
            logger.debug(f"LanRelay start notice: {exc}")
            self._relay = None

    def stop(self) -> None:
        self._stop_event.set()
        if self._relay:
            self._relay.stop()
            self._relay = None
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                if not self.is_enrolled():
                    boot = load_client_bootstrap(self.data_dir)
                    if boot:
                        ok, _ = self.pair_with_server(
                            boot["server_host"], int(boot["server_port"]),
                            boot["enroll_token"], node_name=boot.get("node_name", ""),
                            wait_approval_sec=30.0,
                        )
                        if ok and self.policy.fleet_lan_relay_enabled:
                            self._start_relay()
                if self.is_enrolled():
                    self.sync_once()
            except Exception as exc:
                self._connected = False
                self._last_error = str(exc)
                logger.debug(f"Fleet client sync notice: {exc}")
            self._stop_event.wait(timeout=self.policy.fleet_heartbeat_interval_sec)

    def sync_once(self) -> Dict[str, Any]:
        """Executes one heartbeat + Merkle diff sync + command execution + LedgerLog ship."""
        if not self.is_enrolled():
            return {"ok": False, "error": "not_enrolled"}

        counts = get_signature_counts(self.data_dir)
        local_roots = json.loads(self._kv_get("merkle_roots", "{}"))
        drift_status = "online"
        if self._applied_policy and self.profiles is not None:
            raw_s = getattr(self.profiles, "_config", {}).get("settings", {})
            cur_p = self.profiles.get_active_profile() if hasattr(self.profiles, "get_active_profile") else ""
            drift_status = evaluate_node_drift(raw_s, cur_p, self._applied_policy)["status"]

        hb_payload = {
            "hostname": socket.gethostname(),
            "os_version": f"{platform.system()} {platform.release()}",
            "app_version": "4.3.1",
            "hash_count": counts["hash_count"],
            "domain_count": counts["domain_count"],
            "yara_digest": counts["yara_digest"],
            "active_profile": self.profiles.get_active_profile() if self.profiles and hasattr(self.profiles, "get_active_profile") else "",
            "panic_mode": bool(self.fw_core.get_panic_mode()) if self.fw_core and hasattr(self.fw_core, "get_panic_mode") else False,
            "config_rev": int(self._kv_get("config_rev") or 0),
            "merkle_roots": local_roots,
            "drift_status": drift_status,
            "relay_enabled": bool(self._relay and self._relay.is_running),
            "relay_port": int(self._relay.port) if (self._relay and self._relay.is_running) else 0,
            "managed_lock": bool(self.policy.fleet_managed_lock),
            "health": {"service_crashed": False, "aegismind_fp_spike": 0, "winerror_10013_detected": False},
        }
        code, raw = self._request_raw(
            "POST", "/api/v1/heartbeat",
            body=json.dumps(hb_payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        if code != 200:
            self._connected = False
            self._last_error = f"heartbeat_http_{code}"
            return {"ok": False, "error": self._last_error}

        resp = json.loads(raw.decode("utf-8"))
        self._connected = True
        self._last_error = ""
        self._kv_set("last_contact_epoch", str(time.time()))

        synced_domains: Dict[str, Any] = {}
        srv_roots = resp.get("merkle_roots") or {}
        relay_tickets = resp.get("relay_tickets") or {}
        for dom in ("hashes", "domains", "yara", "exclusions"):
            if srv_roots.get(dom) and local_roots.get(dom) != srv_roots[dom]:
                ok, stats = self._sync_artifact_domain(dom, relay_tickets.get(dom) or [])
                synced_domains[dom] = stats
                if ok:
                    local_roots[dom] = srv_roots[dom]
                    self._kv_set("merkle_roots", json.dumps(local_roots))

        cmd_results = []
        for cmd in resp.get("commands") or []:
            cmd_results.append(self._execute_remote_command(cmd))

        log_res = self.ship_pending_logs()

        if self.on_status_change:
            try:
                self.on_status_change(self.get_status())
            except Exception:
                pass

        return {"ok": True, "synced": synced_domains, "commands": cmd_results, "logs": log_res}

    def _sync_artifact_domain(self, domain: str, peer_tickets: List[Dict[str, Any]]) -> Tuple[bool, Dict[str, Any]]:
        code, raw = self._request_raw("GET", f"/api/v1/artifacts/{domain}/manifest")
        if code != 200:
            return False, {"error": f"manifest_http_{code}"}
        signed_man = json.loads(raw.decode("utf-8"))

        def _server_fetch(digest: str) -> Optional[bytes]:
            c, body = self._request_raw("GET", f"/api/v1/artifacts/chunks/{digest}", timeout=10.0)
            return body if c == 200 else None

        def _peer_first_fetch(digest: str) -> Optional[bytes]:
            for pt in peer_tickets:
                got = fetch_chunk_from_peer(
                    pt["peer_ip"], int(pt["peer_port"]), digest, pt["ticket"], timeout_sec=2.5
                )
                if got is not None:
                    return got
            return None

        payload, stats = self.cas.assemble_manifest(
            signed_man,
            _peer_first_fetch if peer_tickets else _server_fetch,
            ed25519_pub_b64=self._kv_get("ed25519_pub_b64"),
            cluster_hmac_key_hex=self._kv_get("cluster_hmac_key_hex"),
            expected_mode=self._kv_get("crypto_mode"),
            fallback_fetcher=_server_fetch if peer_tickets else None,
        )
        if payload is None:
            return False, stats

        if domain == "hashes":
            stats["merged_rows"] = apply_hashes_bundle(self.data_dir, payload, av_engine=self.av_engine)
        elif domain == "domains":
            ins, rej = apply_domains_bundle(self.data_dir, payload)
            stats["inserted"], stats["rejected"] = ins, rej
        elif domain == "yara":
            app_cnt, errs = apply_yara_bundle(self.data_dir, payload, av_engine=self.av_engine)
            stats["applied_rules"], stats["errors"] = app_cnt, errs
        elif domain == "exclusions":
            stats["added_exclusions"] = apply_exclusions_bundle(self.data_dir, payload, av_engine=self.av_engine)

        return True, stats

    # ── Deadman Rollback™ Remote Execution ────────────────────────────

    def _snapshot_state_for_deadman(self) -> Dict[str, Any]:
        snap: Dict[str, Any] = {}
        if self.profiles is not None:
            raw_cfg = getattr(self.profiles, "_config", {})
            snap["settings"] = dict(raw_cfg.get("settings") or {}) if isinstance(raw_cfg, dict) else {}
            snap["active_profile"] = self.profiles.get_active_profile() if hasattr(self.profiles, "get_active_profile") else ""
        if self.fw_core is not None and hasattr(self.fw_core, "get_panic_mode"):
            try:
                snap["panic_mode"] = bool(self.fw_core.get_panic_mode())
            except Exception:
                pass
        return snap

    def _restore_deadman_snapshot(self, snapshot: Dict[str, Any], cmd_type: str, payload: Dict[str, Any]) -> None:
        if self.fw_core is not None:
            if cmd_type == "SET_PANIC" and "panic_mode" in snapshot and hasattr(self.fw_core, "set_panic_mode"):
                self.fw_core.set_panic_mode(bool(snapshot["panic_mode"]))
            elif cmd_type == "BLOCK_IP" and payload.get("ip") and hasattr(self.fw_core, "unblock_ip"):
                self.fw_core.unblock_ip(str(payload["ip"]))
            elif cmd_type == "UNBLOCK_IP" and payload.get("ip") and hasattr(self.fw_core, "block_ip"):
                self.fw_core.block_ip(str(payload["ip"]))
            elif cmd_type == "ADD_PORT_RULE" and payload.get("port") and hasattr(self.fw_core, "remove_port_rule"):
                self.fw_core.remove_port_rule(
                    port=str(payload["port"]),
                    protocol=str(payload.get("protocol") or "TCP"),
                    direction=str(payload.get("direction") or "in"),
                    rule_name=payload.get("rule_name"),
                )
            elif cmd_type == "REMOVE_PORT_RULE" and payload.get("port") and hasattr(self.fw_core, "add_port_rule"):
                self.fw_core.add_port_rule(
                    port=str(payload["port"]),
                    protocol=str(payload.get("protocol") or "TCP"),
                    action=str(payload.get("fw_action") or "allow"),
                    direction=str(payload.get("direction") or "in"),
                    rule_name=payload.get("rule_name"),
                )
            elif cmd_type == "BLOCK_APP" and payload.get("app_name") and hasattr(self.fw_core, "unblock_app"):
                self.fw_core.unblock_app(str(payload["app_name"]), str(payload.get("exec_path") or ""))
            elif cmd_type == "UNBLOCK_APP" and payload.get("app_name") and payload.get("exec_path") and hasattr(self.fw_core, "block_app"):
                self.fw_core.block_app(str(payload["app_name"]), str(payload["exec_path"]))
            elif cmd_type == "TOGGLE_RULE" and payload.get("rule_name") and hasattr(self.fw_core, "toggle_rule_enabled"):
                self.fw_core.toggle_rule_enabled(str(payload["rule_name"]), not bool(payload.get("enabled", True)))
            elif cmd_type == "SET_ICMP" and hasattr(self.fw_core, "block_icmp"):
                self.fw_core.block_icmp(not bool(payload.get("block", True)))
        if self.profiles is not None:
            if isinstance(snapshot.get("settings"), dict):
                if hasattr(self.profiles, "update_settings"):
                    self.profiles.update_settings(snapshot["settings"])
                elif hasattr(self.profiles, "set_setting"):
                    for k, v in snapshot["settings"].items():
                        self.profiles.set_setting(k, v)
            prev_prof = str(snapshot.get("active_profile") or "").strip()
            if prev_prof and cmd_type in ("SWITCH_PROFILE", "POLICY_APPLY"):
                if hasattr(self.profiles, "apply_profile"):
                    self.profiles.apply_profile(prev_prof)
                elif hasattr(self.profiles, "set_active_profile"):
                    self.profiles.set_active_profile(prev_prof)
        if self.fw_logger and hasattr(self.fw_logger, "log_event"):
            self.fw_logger.log_event(
                "fleet_deadman_rollback", "warning",
                f"Deadman Rollback™ reverted '{cmd_type}' because Server check-in timed out.",
            )

    def _recover_interrupted_deadman_tx(self) -> None:
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute("SELECT * FROM pending_deadman_tx").fetchall()
            for r in rows:
                try:
                    meta = json.loads(r["snapshot_json"])
                    self._restore_deadman_snapshot(meta.get("snapshot", {}), meta.get("cmd_type", ""), meta.get("payload", {}))
                except Exception:
                    pass
                conn.execute("DELETE FROM pending_deadman_tx WHERE tx_id = ?", (r["tx_id"],))
            conn.commit()

    def _execute_remote_command(self, cmd: Dict[str, Any]) -> Dict[str, Any]:
        cmd_id = str(cmd.get("command_id") or "")
        ctype = str(cmd.get("type") or "").upper()
        payload = cmd.get("payload") if isinstance(cmd.get("payload"), dict) else {}
        deadman_sec = max(5, int(cmd.get("deadman_sec") or self.policy.fleet_deadman_timeout_sec))

        use_deadman = ctype in DEADMAN_PROTECTED_COMMANDS
        tx_id = f"tx-{secrets.token_hex(8)}"
        snapshot: Dict[str, Any] = {}
        if use_deadman:
            snapshot = self._snapshot_state_for_deadman()
            with self._lock, closing(self._connect()) as conn:
                conn.execute(
                    "INSERT INTO pending_deadman_tx (tx_id, command_id, snapshot_json, deadline_epoch) VALUES (?, ?, ?, ?)",
                    (tx_id, cmd_id, json.dumps({"snapshot": snapshot, "cmd_type": ctype, "payload": payload}), time.time() + deadman_sec),
                )
                conn.commit()

        status = "ok"
        result: Dict[str, Any] = {}
        try:
            status, result = self._dispatch_command_impl(ctype, payload)
        except Exception as exc:
            status = "failed"
            result = {"error": str(exc)}

        if use_deadman and status == "ok":
            # Must successfully reach Server ACK endpoint after applying edit, else auto-rollback!
            acked = False
            try:
                ac, _ = self._request_raw(
                    "POST", f"/api/v1/tx/{tx_id}/ack",
                    body=json.dumps({"command_id": cmd_id, "type": ctype}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    timeout=min(10.0, float(deadman_sec)),
                )
                acked = (ac == 200)
            except Exception:
                acked = False
            if not acked:
                self._restore_deadman_snapshot(snapshot, ctype, payload)
                status = "rolled_back"
                result = {"reason": "deadman_server_ack_failed"}

        if use_deadman:
            with self._lock, closing(self._connect()) as conn:
                conn.execute("DELETE FROM pending_deadman_tx WHERE tx_id = ?", (tx_id,))
                conn.commit()

        try:
            self._request_raw(
                "POST", f"/api/v1/commands/{cmd_id}/result",
                body=json.dumps({"status": status, "result": result}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
        except Exception:
            pass
        return {"command_id": cmd_id, "status": status, "result": result}

    def _dispatch_command_impl(self, ctype: str, payload: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
        # Protect control-plane rules from accidental deletion/disablement
        rname = str(payload.get("rule_name") or "")
        if ctype in ("DELETE_RULE", "TOGGLE_RULE") and rname in PROTECTED_CONTROL_PLANE_RULES:
            return "failed", {"error": f"Refusing to modify protected control-plane rule '{rname}'"}

        if ctype == "CONFIG_EDIT":
            acc, rej = validate_settings_patch(payload.get("settings") or {})
            if self.profiles is None:
                return "failed", {"error": "profiles_unavailable"}
            if hasattr(self.profiles, "update_settings"):
                self.profiles.update_settings(acc)
            else:
                for k, v in acc.items():
                    self.profiles.set_setting(k, v)
            rev = int(self._kv_get("config_rev") or 0) + 1
            self._kv_set("config_rev", str(rev))
            self.upload_config_snapshot()
            return "ok", {"applied": sorted(acc.keys()), "rejected": rej, "config_rev": rev}

        if ctype == "POLICY_APPLY":
            acc, rej = validate_settings_patch(payload.get("settings") or {})
            if self.profiles is not None:
                if hasattr(self.profiles, "update_settings"):
                    self.profiles.update_settings(acc)
                else:
                    for k, v in acc.items():
                        self.profiles.set_setting(k, v)
                prof_name = str(payload.get("profile_name") or "").strip()
                if prof_name:
                    if hasattr(self.profiles, "get_profile") and self.profiles.get_profile(prof_name) is None:
                        return "failed", {"error": f"profile_not_found:{prof_name}"}
                    if hasattr(self.profiles, "apply_profile"):
                        self.profiles.apply_profile(prof_name)
                    elif hasattr(self.profiles, "set_active_profile"):
                        self.profiles.set_active_profile(prof_name)
                        if self.fw_core and hasattr(self.fw_core, "apply_profile_rules"):
                            self.fw_core.apply_profile_rules(prof_name, self.profiles.get_profile(prof_name) or {})
            self._applied_policy = dict(payload)
            self._kv_set("applied_policy", json.dumps(self._applied_policy))
            rev = int(self._kv_get("config_rev") or 0) + 1
            self._kv_set("config_rev", str(rev))
            self.upload_config_snapshot()
            return "ok", {"policy_id": payload.get("policy_id"), "applied": sorted(acc.keys()), "rejected": rej}

        if ctype == "SWITCH_PROFILE":
            pname = str(payload.get("profile_name") or "").strip()
            if self.profiles is None or not pname:
                return "failed", {"error": "invalid_profile"}
            if hasattr(self.profiles, "get_profile") and self.profiles.get_profile(pname) is None:
                return "failed", {"error": f"profile_not_found:{pname}"}
            if hasattr(self.profiles, "apply_profile"):
                self.profiles.apply_profile(pname)
            elif hasattr(self.profiles, "set_active_profile"):
                self.profiles.set_active_profile(pname)
                if self.fw_core and hasattr(self.fw_core, "apply_profile_rules"):
                    pdata = self.profiles.get_profile(pname) or {}
                    self.fw_core.apply_profile_rules(pname, pdata)
            return "ok", {"active_profile": pname}

        if ctype == "SET_PANIC" and self.fw_core:
            ok = bool(self.fw_core.set_panic_mode(bool(payload.get("enable", False))))
            return ("ok" if ok else "failed"), {"panic_mode": bool(payload.get("enable", False))}
        if ctype == "BLOCK_IP" and self.fw_core:
            ok = bool(self.fw_core.block_ip(str(payload.get("ip") or "")))
            return ("ok" if ok else "failed"), {"ip": payload.get("ip")}
        if ctype == "UNBLOCK_IP" and self.fw_core:
            ok = bool(self.fw_core.unblock_ip(str(payload.get("ip") or "")))
            return ("ok" if ok else "failed"), {"ip": payload.get("ip")}
        if ctype == "ADD_PORT_RULE" and self.fw_core:
            ok = bool(self.fw_core.add_port_rule(
                port=str(payload.get("port") or ""),
                protocol=str(payload.get("protocol") or "TCP"),
                action=str(payload.get("fw_action") or "allow"),
                direction=str(payload.get("direction") or "in"),
                rule_name=payload.get("rule_name"),
            ))
            return ("ok" if ok else "failed"), {}
        if ctype == "REMOVE_PORT_RULE" and self.fw_core:
            ok = bool(self.fw_core.remove_port_rule(
                port=str(payload.get("port") or ""),
                protocol=str(payload.get("protocol") or "TCP"),
                direction=str(payload.get("direction") or "in"),
                rule_name=payload.get("rule_name"),
            ))
            return ("ok" if ok else "failed"), {}
        if ctype == "BLOCK_APP" and self.fw_core:
            ok = bool(self.fw_core.block_app(str(payload.get("app_name") or ""), str(payload.get("exec_path") or "")))
            return ("ok" if ok else "failed"), {}
        if ctype == "UNBLOCK_APP" and self.fw_core:
            ok = bool(self.fw_core.unblock_app(str(payload.get("app_name") or ""), str(payload.get("exec_path") or "")))
            return ("ok" if ok else "failed"), {}
        if ctype == "ALLOW_APP" and self.fw_core:
            ok = bool(self.fw_core.allow_app(str(payload.get("app_name") or ""), str(payload.get("exec_path") or "")))
            return ("ok" if ok else "failed"), {}
        if ctype == "DELETE_RULE" and self.fw_core:
            ok = bool(self.fw_core.delete_rule_by_name(rname))
            return ("ok" if ok else "failed"), {"rule_name": rname}
        if ctype == "TOGGLE_RULE" and self.fw_core:
            ok = bool(self.fw_core.toggle_rule_enabled(rname, bool(payload.get("enabled", True))))
            return ("ok" if ok else "failed"), {"rule_name": rname}
        if ctype == "SET_ICMP" and self.fw_core:
            ok = bool(self.fw_core.block_icmp(bool(payload.get("block", True))))
            return ("ok" if ok else "failed"), {}
        if ctype == "AV_ADD_HASH":
            ins, rej = upsert_hash_records(self.data_dir, [payload])
            return "ok", {"inserted": ins, "rejected": rej}
        if ctype == "AV_RELOAD_YARA" and self.av_engine:
            if hasattr(self.av_engine, "reload_yara_rules"):
                self.av_engine.reload_yara_rules()
            return "ok", {"reloaded": True}
        if ctype == "AV_SCAN" and self.av_engine:
            target = str(payload.get("path") or "")
            if not target or ".." in target:
                return "failed", {"error": "invalid_scan_path"}
            hits = self.av_engine.scan_directory(target) if Path(target).is_dir() else ([self.av_engine.scan_file(target)] if Path(target).is_file() else [])
            hits = [h for h in hits if h is not None]
            return "ok", {"threats_found": len(hits)}
        if ctype == "QUARANTINE_LIST":
            return "ok", {"items": list_quarantine_metadata(self.data_dir)}
        if ctype == "REQUEST_CONFIG_SNAPSHOT":
            self.upload_config_snapshot()
            return "ok", {"uploaded": True}
        if ctype == "SET_MANAGED_LOCK":
            self.policy.fleet_managed_lock = bool(payload.get("enabled", False))
            return "ok", {"managed_lock": self.policy.fleet_managed_lock}
        return "failed", {"error": f"handler_unavailable_for_{ctype}"}

    def upload_config_snapshot(self) -> bool:
        if not self.is_enrolled() or self.profiles is None:
            return False
        snap = build_redacted_config_snapshot(self.profiles, int(self._kv_get("config_rev") or 0))
        code, _ = self._request_raw(
            "POST", "/api/v1/config/snapshot",
            body=json.dumps(snap).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        return code == 200

    # ── LedgerLog™ Hash-Chained Shipping ──────────────────────────────

    def ship_pending_logs(self, max_batch: int = 200) -> Dict[str, Any]:
        if not self.is_enrolled() or self.fw_logger is None:
            return {"shipped": 0}
        log_file = Path(getattr(self.fw_logger, "log_file", ""))
        if not log_file.is_file():
            return {"shipped": 0}

        offset = int(self._kv_get("log_file_offset") or 0)
        file_size = log_file.stat().st_size
        # Detect local truncation / deletion!
        if file_size < offset:
            offset = 0
        if file_size == offset:
            return {"shipped": 0}

        seq = int(self._kv_get("last_log_seq") or 0)
        prev_hash = self._kv_get("last_log_hash") or GENESIS_LOG_HASH
        batch: List[Dict[str, Any]] = []
        new_offset = offset

        with open(log_file, "rb") as fh:
            fh.seek(offset)
            while len(batch) < max_batch:
                line = fh.readline()
                if not line:
                    break
                new_offset = fh.tell()
                text = line.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                try:
                    entry = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if not isinstance(entry, dict):
                    continue
                seq += 1
                rec_hash = compute_log_chain_hash(prev_hash, entry)
                batch.append({
                    "seq": seq,
                    "prev_hash": prev_hash,
                    "record_hash": rec_hash,
                    "entry": entry,
                })
                prev_hash = rec_hash

        if not batch:
            self._kv_set("log_file_offset", str(new_offset))
            return {"shipped": 0}

        body = gzip.compress(json.dumps({"events": batch}).encode("utf-8"))
        code, raw = self._request_raw(
            "POST", "/api/v1/logs/batch",
            body=body,
            headers={"Content-Type": "application/json", "Content-Encoding": "gzip"},
        )
        if code == 200:
            self._kv_set("log_file_offset", str(new_offset))
            self._kv_set("last_log_seq", str(seq))
            self._kv_set("last_log_hash", prev_hash)
            return {"shipped": len(batch), "server": json.loads(raw.decode("utf-8"))}
        return {"shipped": 0, "error": f"log_ship_http_{code}"}

    # ── HerdPulse™ IOC Reporting ──────────────────────────────────────

    def report_ioc(
        self,
        ioc_type: str,
        ioc_value: str,
        family_or_reason: str = "",
        severity: str = "high",
        confirmed_malicious: bool = False,
    ) -> bool:
        if not self.is_enrolled():
            return False
        payload = {
            "ioc_type": ioc_type,
            "ioc_value": ioc_value,
            "family_or_reason": family_or_reason,
            "severity": severity,
            "confirmed_malicious": bool(confirmed_malicious),
        }
        try:
            code, _ = self._request_raw(
                "POST", "/api/v1/herdpulse/ioc",
                body=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            return code == 200
        except Exception:
            return False
