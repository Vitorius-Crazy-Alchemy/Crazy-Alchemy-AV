"""
Crazy Alchemy - LanRelay™ Authenticated Peer-Assisted Signature Fan-Out

Allows already-synced LAN Clients to serve immutable, content-addressed 64 KB
chunks to nearby siblings using short-lived Server-signed swarm tickets.
Every chunk is SHA-256 verified against the Server's signed Merkle root by the
receiving Client — a compromised peer CANNOT inject or corrupt a single byte.
"""

from __future__ import annotations

import base64
import json
import logging
import socketserver
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, Optional

from backend.fleet.crypto import verify_relay_ticket
from backend.fleet.merkle import ContentAddressedStore
from backend.fleet.protocol import is_allowed_lan_peer_ip

logger = logging.getLogger("crazyalchemy.fleet.relay")


class _ThreadedRelayHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class LanRelayServer:
    """Lightweight read-only CAS chunk server gated by Server-signed swarm tickets."""

    def __init__(
        self,
        cas_store: ContentAddressedStore,
        *,
        bind_host: str = "0.0.0.0",
        port: int = 49402,
        ed25519_pub_b64: str = "",
        cluster_hmac_key_hex: str = "",
        expected_mode: str = "",
        ssl_context=None,
    ):
        self.cas_store = cas_store
        self.bind_host = bind_host
        self.port = int(port)
        self.ed25519_pub_b64 = ed25519_pub_b64
        self.cluster_hmac_key_hex = cluster_hmac_key_hex
        self.expected_mode = expected_mode
        self.ssl_context = ssl_context
        self._httpd: Optional[_ThreadedRelayHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.chunks_served = 0

    @property
    def is_running(self) -> bool:
        return self._httpd is not None and self._thread is not None and self._thread.is_alive()

    def start(self) -> int:
        if self.is_running:
            return self.port
        relay = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send(self, code: int, body: bytes, ctype: str = "application/octet-stream") -> None:
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                client_ip = str(self.client_address[0])
                if not is_allowed_lan_peer_ip(client_ip):
                    self._send(403, b"forbidden", "text/plain")
                    return
                if not self.path.startswith("/relay/chunks/"):
                    self._send(404, b"not_found", "text/plain")
                    return
                digest = self.path.split("/relay/chunks/", 1)[1].split("?", 1)[0].strip().lower()
                raw_ticket = self.headers.get("X-Relay-Ticket", "")
                if not raw_ticket:
                    self._send(401, b"missing_ticket", "text/plain")
                    return
                try:
                    ticket = json.loads(base64.b64decode(raw_ticket).decode("utf-8"))
                except Exception:
                    self._send(400, b"bad_ticket", "text/plain")
                    return
                ok, err = verify_relay_ticket(
                    ticket,
                    ed25519_pub_b64=relay.ed25519_pub_b64,
                    cluster_hmac_key_hex=relay.cluster_hmac_key_hex,
                    expected_mode=relay.expected_mode,
                )
                if not ok:
                    self._send(403, err.encode("utf-8"), "text/plain")
                    return
                data = relay.cas_store.get_chunk(digest)
                if data is None:
                    self._send(404, b"chunk_not_found", "text/plain")
                    return
                relay.chunks_served += 1
                self._send(200, data)

        httpd = _ThreadedRelayHTTPServer((self.bind_host, self.port), Handler)
        if self.ssl_context is not None:
            httpd.socket = self.ssl_context.wrap_socket(httpd.socket, server_side=True)
        self._httpd = httpd
        self.port = int(httpd.server_address[1])
        self._thread = threading.Thread(target=httpd.serve_forever, daemon=True, name="lanrelay-server")
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:
                pass
            self._httpd = None
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)


def fetch_chunk_from_peer(
    peer_ip: str,
    peer_port: int,
    digest: str,
    ticket_bundle: Dict[str, Any],
    *,
    ssl_context=None,
    timeout_sec: float = 3.0,
) -> Optional[bytes]:
    """Downloads one verified chunk from an authorized LanRelay™ peer."""
    if not is_allowed_lan_peer_ip(peer_ip):
        return None
    scheme = "https" if ssl_context is not None else "http"
    url = f"{scheme}://{peer_ip}:{int(peer_port)}/relay/chunks/{digest}"
    ticket_b64 = base64.b64encode(json.dumps(ticket_bundle).encode("utf-8")).decode("ascii")
    req = urllib.request.Request(url, headers={"X-Relay-Ticket": ticket_b64}, method="GET")
    try:
        with urllib.request.urlopen(req, context=ssl_context, timeout=timeout_sec) as resp:
            if resp.status == 200:
                return resp.read(256 * 1024)
    except Exception as exc:
        logger.debug(f"LanRelay peer fetch notice ({peer_ip}:{peer_port}): {exc}")
    return None
