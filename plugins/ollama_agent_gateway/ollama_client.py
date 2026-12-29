"""
Safe, bounded stdlib HTTP/HTTPS client for Ollama and OpenAI-compatible Ollama endpoints.
Handles Ollama 0.40+ thinking models (gemma4, qwen3.5, qwen3.8), model-tier auto-routing,
and strict request/response size caps without silently disabling TLS verification.
"""

from __future__ import annotations

import ipaddress
import json
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

MAX_UPSTREAM_RESPONSE_BYTES = 8 * 1024 * 1024
_THINK_TAG_RE = re.compile(r"<think>(.*?)</think>", re.DOTALL | re.IGNORECASE)
_SIZE_B_RE = re.compile(r"[:_-](\d+(?:\.\d+)?)b\b", re.IGNORECASE)
_OLLAMA_CACHE_LOCK = threading.Lock()
_HEALTH_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}
_TAGS_CACHE: Dict[str, Tuple[float, List[str], Optional[Dict[str, Any]], int]] = {}
_VER_CACHE: Dict[str, Tuple[float, Optional[Dict[str, Any]], int]] = {}
_PS_CACHE: Dict[str, Tuple[float, List[str], int]] = {}


def validate_ollama_url(url: str) -> Tuple[bool, str, bool]:
    """
    Validates an Ollama base URL.
    Returns (ok, message_or_normalized_url, is_remote_plaintext_http).
    """
    raw = str(url or "").strip().rstrip("/")
    if not raw:
        return False, "Ollama URL cannot be empty.", False
    try:
        parsed = urllib.parse.urlparse(raw)
    except Exception:
        return False, "Invalid Ollama URL syntax.", False
    if parsed.scheme not in ("http", "https"):
        return False, "Ollama URL must use http:// or https://.", False
    if not parsed.hostname:
        return False, "Ollama URL is missing a hostname.", False
    if parsed.username or parsed.password:
        return False, "Embedded credentials in Ollama URL are forbidden; use the API Key setting instead.", False

    host_low = parsed.hostname.lower()
    is_local = host_low == "localhost"
    if not is_local:
        try:
            is_local = ipaddress.ip_address(host_low).is_loopback
        except ValueError:
            is_local = False

    is_remote_plain = (parsed.scheme == "http") and (not is_local)
    norm = f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"
    return True, norm, is_remote_plain


def _build_ssl_context(ca_cert_path: str = "") -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ca_p = str(ca_cert_path or "").strip()
    if ca_p:
        p = Path(ca_p)
        if not p.is_file():
            raise FileNotFoundError(f"Ollama CA certificate not found: {ca_p}")
        ctx.load_verify_locations(cafile=str(p))
    return ctx


def _estimate_model_billions(name: str, size_bytes: int = 0) -> float:
    m = _SIZE_B_RE.search(str(name or ""))
    if m:
        try:
            return float(m.group(1))
        except ValueError:
            pass
    if size_bytes > 0:
        return round(size_bytes / (1024.0 ** 3) * 1.4, 1)
    return 8.0


def recommend_model_tiers(
    models: List[str],
    raw_models: Optional[List[Dict[str, Any]]] = None,
    running_models: Optional[List[str]] = None,
) -> Dict[str, str]:
    """
    Auto-selects fast / deep / court models from installed Ollama models.
    Prefers 2B-7B for fast JSON routing, reuses an already-loaded <=16B model in VRAM
    to eliminate swap stutter, and otherwise picks 7B-16B for deep/court synthesis.
    """
    if not models:
        return {"fast": "", "deep": "", "court": ""}
    size_map: Dict[str, int] = {}
    for item in (raw_models or []):
        if isinstance(item, dict) and item.get("name"):
            size_map[str(item["name"])] = int(item.get("size") or 0)

    non_embed = [m for m in models if "embed" not in m.lower() and "bge" not in m.lower() and "nomic" not in m.lower()]
    pool = non_embed or list(models)
    scored = sorted(((_estimate_model_billions(m, size_map.get(m, 0)), m) for m in pool), key=lambda x: (x[0], x[1]))

    fast = scored[0][1]
    warm = [
        m for m in (running_models or [])
        if m in pool and _estimate_model_billions(m, size_map.get(m, 0)) <= 16.5
    ]
    if warm:
        deep = warm[0]
        court = warm[0]
        return {"fast": fast, "deep": deep, "court": court}
    # Pick mid-weight model (7B-16B) for deep/court; fallback to largest <= 20B, else smallest
    mid = [m for b, m in scored if 7.0 <= b <= 16.5]
    if mid:
        deep = mid[-1]
        court = mid[-1]
    else:
        under_20 = [m for b, m in scored if b <= 20.0]
        deep = under_20[-1] if under_20 else scored[0][1]
        court = deep
    return {"fast": fast, "deep": deep, "court": court}


def extract_message_parts(resp: Optional[Dict[str, Any]]) -> Tuple[str, str, List[Dict[str, Any]]]:
    """
    Extracts (clean_content, thinking_text, tool_calls) from an Ollama /api/chat response.
    Handles both native `message.thinking` (Ollama 0.40+ gemma4/qwen3.x) and inline `<think>` tags.
    """
    if not isinstance(resp, dict):
        return "", "", []
    ai_msg = resp.get("message") if isinstance(resp.get("message"), dict) else {}
    raw_content = str(ai_msg.get("content") or "")
    thinking_parts: List[str] = []
    native_thinking = str(ai_msg.get("thinking") or "").strip()
    if native_thinking:
        thinking_parts.append(native_thinking)

    def _strip_think(match: re.Match[str]) -> str:
        inner = match.group(1).strip()
        if inner:
            thinking_parts.append(inner)
        return ""

    clean_content = _THINK_TAG_RE.sub(_strip_think, raw_content).strip()
    # Handle unclosed <think> tag if model truncated mid-reasoning
    if "<think>" in clean_content.lower():
        idx = clean_content.lower().find("<think>")
        tail = clean_content[idx + 7:].strip()
        if tail:
            thinking_parts.append(tail)
        clean_content = clean_content[:idx].strip()

    raw_calls = ai_msg.get("tool_calls")
    tool_calls = list(raw_calls) if isinstance(raw_calls, list) else []
    return clean_content, "\n".join(thinking_parts).strip(), tool_calls


class OllamaClient:
    """Bounded, TLS-verifying client for Ollama native & OpenAI-compatible APIs."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:11434",
        api_key: str = "",
        ca_cert_path: str = "",
        timeout_sec: float = 150.0,
    ):
        self.base_url = str(base_url or "http://127.0.0.1:11434").strip().rstrip("/")
        self.api_key = str(api_key or "").strip()
        self.ca_cert_path = str(ca_cert_path or "").strip()
        self.timeout_sec = max(2.0, min(300.0, float(timeout_sec or 150.0)))

    def _request_json(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
    ) -> Tuple[Optional[Dict[str, Any]], int, str]:
        ok, norm_or_err, _ = validate_ollama_url(self.base_url)
        if not ok:
            return None, 0, norm_or_err
        url = f"{norm_or_err}{path}"
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        data: Optional[bytes] = None
        if payload is not None:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
        ssl_ctx = None
        if url.startswith("https://"):
            try:
                ssl_ctx = _build_ssl_context(self.ca_cert_path)
            except Exception as exc:
                return None, 0, f"Ollama TLS configuration error: {exc}"

        try:
            with urllib.request.urlopen(req, timeout=timeout or self.timeout_sec, context=ssl_ctx) as resp:
                status = int(getattr(resp, "status", 200) or 200)
                raw = resp.read(MAX_UPSTREAM_RESPONSE_BYTES + 1)
                if len(raw) > MAX_UPSTREAM_RESPONSE_BYTES:
                    return None, 502, "Ollama response exceeded safety size cap (8 MB)."
                decoded = raw.decode("utf-8", errors="replace")
                obj = json.loads(decoded) if decoded.strip() else {}
                return obj, status, ""
        except urllib.error.HTTPError as exc:
            try:
                err_body = exc.read(4096).decode("utf-8", errors="replace")
            except Exception:
                err_body = ""
            return None, int(exc.code), f"Ollama HTTP {exc.code}: {err_body[:300] or exc.reason}"
        except urllib.error.URLError as exc:
            return None, 502, f"Cannot reach Ollama at {norm_or_err}: {exc.reason}"
        except TimeoutError:
            return None, 504, f"Ollama request timed out after {timeout or self.timeout_sec:.1f}s."
        except json.JSONDecodeError as exc:
            return None, 502, f"Invalid JSON from Ollama: {exc}"
        except Exception as exc:
            return None, 502, f"Ollama request error: {exc}"

    def get_version(self, *, cache_ttl_s: float = 60.0) -> Tuple[Optional[Dict[str, Any]], int, str]:
        ck = self.base_url
        now = time.monotonic()
        with _OLLAMA_CACHE_LOCK:
            hit = _VER_CACHE.get(ck)
            if hit is not None and (now - hit[0]) < cache_ttl_s:
                return hit[1], hit[2], ""
        data, status, err = self._request_json("GET", "/api/version", timeout=6.0)
        if not err and data is not None:
            with _OLLAMA_CACHE_LOCK:
                _VER_CACHE[ck] = (now, data, status)
        return data, status, err

    def get_running_models(self, *, cache_ttl_s: float = 10.0) -> Tuple[List[str], int, str]:
        ck = self.base_url
        now = time.monotonic()
        with _OLLAMA_CACHE_LOCK:
            hit = _PS_CACHE.get(ck)
            if hit is not None and (now - hit[0]) < cache_ttl_s:
                return list(hit[1]), hit[2], ""
        data, status, err = self._request_json("GET", "/api/ps", timeout=5.0)
        if err or not isinstance(data, dict):
            return [], status, err
        names = [
            str(m.get("name") or "").strip()
            for m in (data.get("models") or [])
            if isinstance(m, dict) and str(m.get("name") or "").strip()
        ]
        with _OLLAMA_CACHE_LOCK:
            _PS_CACHE[ck] = (now, list(names), status)
        return names, status, ""

    def list_models(self, *, cache_ttl_s: float = 60.0) -> Tuple[List[str], Optional[Dict[str, Any]], int, str]:
        ck = self.base_url
        now = time.monotonic()
        with _OLLAMA_CACHE_LOCK:
            hit = _TAGS_CACHE.get(ck)
            if hit is not None and (now - hit[0]) < cache_ttl_s:
                return list(hit[1]), hit[2], hit[3], ""
        data, status, err = self._request_json("GET", "/api/tags", timeout=8.0)
        if err or data is None:
            return [], None, status, err
        names = [
            str(m.get("name") or "").strip()
            for m in (data.get("models") or [])
            if isinstance(m, dict) and str(m.get("name") or "").strip()
        ]
        with _OLLAMA_CACHE_LOCK:
            _TAGS_CACHE[ck] = (now, list(names), data, status)
        return names, data, status, ""

    def health(self, *, force_refresh: bool = False) -> Dict[str, Any]:
        ck = self.base_url
        now = time.monotonic()
        if not force_refresh:
            with _OLLAMA_CACHE_LOCK:
                hit = _HEALTH_CACHE.get(ck)
                if hit is not None and (now - hit[0]) < 15.0:
                    return dict(hit[1])
        ver_data, status, ver_err = self.get_version(cache_ttl_s=0.0 if force_refresh else 60.0)
        names, raw_tags, tags_status, tags_err = self.list_models(cache_ttl_s=0.0 if force_refresh else 60.0)
        running, _, _ = self.get_running_models(cache_ttl_s=0.0 if force_refresh else 10.0)
        reachable = (ver_err == "" or tags_err == "")
        raw_models = (raw_tags or {}).get("models") if isinstance(raw_tags, dict) else []
        res = {
            "reachable": reachable,
            "base_url": self.base_url,
            "version": (ver_data or {}).get("version", "") if ver_data else "",
            "model_count": len(names),
            "models": names[:50],
            "running_models": running[:10],
            "recommended_tiers": recommend_model_tiers(names, raw_models, running_models=running),
            "error": "" if reachable else (ver_err or tags_err),
            "http_status": status if reachable else (tags_status or status),
        }
        if reachable:
            with _OLLAMA_CACHE_LOCK:
                _HEALTH_CACHE[ck] = (now, dict(res))
        return res

    def chat(
        self,
        model: str,
        messages: List[Dict[str, Any]],
        *,
        tools: Optional[List[Dict[str, Any]]] = None,
        options: Optional[Dict[str, Any]] = None,
        keep_alive: Optional[Any] = None,
        format_spec: Optional[Any] = None,
        think: Optional[bool] = None,
    ) -> Tuple[Optional[Dict[str, Any]], int, str]:
        body: Dict[str, Any] = {
            "model": model,
            "messages": messages,
            "stream": False,
        }
        if tools:
            body["tools"] = tools
        if isinstance(options, dict) and options:
            body["options"] = options
        if keep_alive is not None:
            body["keep_alive"] = keep_alive
        if format_spec is not None:
            body["format"] = format_spec
        if think is not None:
            body["think"] = bool(think)
        resp, status, err = self._request_json("POST", "/api/chat", payload=body)
        # Older Ollama versions or models that reject the `think` flag fall back cleanly
        if err and think is not None and status == 400 and "think" in err.lower():
            body.pop("think", None)
            return self._request_json("POST", "/api/chat", payload=body)
        return resp, status, err

    def generate(self, payload: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], int, str]:
        body = dict(payload or {})
        body["stream"] = False
        return self._request_json("POST", "/api/generate", payload=body)

    def embed(self, payload: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], int, str]:
        data, status, err = self._request_json("POST", "/api/embed", payload=dict(payload or {}))
        if status == 404:
            return self._request_json("POST", "/api/embeddings", payload=dict(payload or {}))
        return data, status, err

    def openai_chat_completions(self, payload: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], int, str]:
        body = dict(payload or {})
        body["stream"] = False
        return self._request_json("POST", "/v1/chat/completions", payload=body)
