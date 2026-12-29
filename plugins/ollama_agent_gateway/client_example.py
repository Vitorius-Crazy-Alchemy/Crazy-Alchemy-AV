#!/usr/bin/env python3
"""
Reference TLS 1.2+/1.3 (+ optional mTLS & HMAC-SHA256) client for the
Crazy Alchemy Ollama Encrypted AI Agent Gateway plugin.

Usage examples:
  python client_example.py --url https://127.0.0.1:49410 --ca ca.crt --token cagw_... status
  python client_example.py --url https://127.0.0.1:49410 --ca ca.crt --token cagw_... models
  python client_example.py --url https://127.0.0.1:49410 --ca ca.crt --token cagw_... tools
  python client_example.py --url https://127.0.0.1:49410 --ca ca.crt --token cagw_... call get_posture
  python client_example.py --url https://127.0.0.1:49410 --ca ca.crt --token cagw_... chat "Run a threat hunt and summarize"
  python client_example.py --url https://192.168.1.10:49410 --ca ca.crt --cert agent.crt --key agent.key --token cagw_... --key-id k_... --hmac-secret ... status
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional, Tuple


def sign_hmac(hmac_secret_hex: str, method: str, path: str, body: bytes, key_id: str) -> Dict[str, str]:
    ts = int(time.time())
    nonce = secrets.token_hex(16)
    bh = hashlib.sha256(body or b"").hexdigest()
    msg = f"{method.upper()}\n{path}\n{ts}\n{nonce}\n{key_id}\n{bh}".encode("utf-8")
    sig = hmac.new(bytes.fromhex(hmac_secret_hex), msg, hashlib.sha256).hexdigest()
    return {
        "X-CA-Key-Id": key_id,
        "X-CA-Timestamp": str(ts),
        "X-CA-Nonce": nonce,
        "X-CA-Signature": sig,
    }


def build_ssl_context(ca_path: str, cert_path: str = "", key_path: str = "") -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=str(Path(ca_path)))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if cert_path and key_path:
        ctx.load_cert_chain(certfile=str(Path(cert_path)), keyfile=str(Path(key_path)))
    return ctx


def request_gateway(
    *,
    base_url: str,
    method: str,
    path: str,
    token: str,
    ssl_ctx: ssl.SSLContext,
    payload: Optional[Dict[str, Any]] = None,
    key_id: str = "",
    hmac_secret: str = "",
    extra_headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Any]:
    body = json.dumps(payload).encode("utf-8") if payload is not None else b""
    headers = {
        "Accept": "application/json",
        "Authorization": f"Bearer {token}",
    }
    if payload is not None:
        headers["Content-Type"] = "application/json"
    if key_id and hmac_secret:
        headers.update(sign_hmac(hmac_secret, method, path, body, key_id))
    if extra_headers:
        headers.update(extra_headers)
    url = base_url.rstrip("/") + path
    req = urllib.request.Request(url, data=(body if method.upper() == "POST" else None), headers=headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, context=ssl_ctx, timeout=90.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, {"error": raw}


def main() -> int:
    parser = argparse.ArgumentParser(description="Crazy Alchemy Ollama Encrypted Gateway Client")
    parser.add_argument("--url", default="https://127.0.0.1:49410")
    parser.add_argument("--ca", required=True, help="Path to gateway ca.crt")
    parser.add_argument("--cert", default="", help="Optional mTLS client certificate")
    parser.add_argument("--key", default="", help="Optional mTLS client private key")
    parser.add_argument("--token", required=True, help="Bearer token (cagw_...)")
    parser.add_argument("--key-id", default="", help="Key ID (required when HMAC mode is enabled)")
    parser.add_argument("--hmac-secret", default="", help="HMAC secret hex (required when HMAC mode is enabled)")
    parser.add_argument("--model", default="", help="Optional Ollama model override")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    sub.add_parser("models")
    sub.add_parser("tools")
    sub.add_parser("events")
    p_call = sub.add_parser("call")
    p_call.add_argument("tool")
    p_call.add_argument("args_json", nargs="?", default="{}")
    p_chat = sub.add_parser("chat")
    p_chat.add_argument("message")
    p_oai = sub.add_parser("openai")
    p_oai.add_argument("prompt")
    args = parser.parse_args()

    ssl_ctx = build_ssl_context(args.ca, args.cert, args.key)
    common = dict(base_url=args.url, token=args.token, ssl_ctx=ssl_ctx, key_id=args.key_id, hmac_secret=args.hmac_secret)
    if args.cmd == "status":
        code, data = request_gateway(method="GET", path="/v1/status", **common)
    elif args.cmd == "models":
        code, data = request_gateway(method="GET", path="/v1/models", **common)
    elif args.cmd == "tools":
        code, data = request_gateway(method="GET", path="/v1/tools", **common)
    elif args.cmd == "events":
        code, data = request_gateway(method="GET", path="/v1/events?limit=20", **common)
    elif args.cmd == "call":
        code, data = request_gateway(
            method="POST",
            path="/v1/tools/call",
            payload={"tool": args.tool, "args": json.loads(args.args_json)},
            **common,
        )
    elif args.cmd == "chat":
        code, data = request_gateway(
            method="POST",
            path="/v1/agent/chat",
            payload={"message": args.message, "model": args.model},
            **common,
        )
    else:
        code, data = request_gateway(
            method="POST",
            path="/v1/chat/completions",
            payload={"model": f"aegismind:{args.model}" if args.model else "aegismind", "messages": [{"role": "user", "content": args.prompt}], "stream": False},
            **common,
        )
    print(f"HTTP {code}")
    print(json.dumps(data, indent=2))
    return 0 if 200 <= code < 300 else 1


if __name__ == "__main__":
    sys.exit(main())
