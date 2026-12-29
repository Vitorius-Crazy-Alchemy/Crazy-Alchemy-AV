"""
Crazy Alchemy Plugin API v1 Entry Module: Ollama Encrypted AI Agent Gateway.

Hosts a TLS 1.2+/1.3 encrypted HTTPS gateway port that connects external AI agents
to Ollama and the full AegisMind™ Agent tool registry (all 27 tools), protected by:
  - Self-hosted ECDSA-P256 Root CA + server TLS certificates
  - Scoped Bearer tokens (`read` and `admin`), stored as salted SHA-256 hashes
  - Optional HMAC-SHA256 request signing + nonce replay cache
  - Toggleable strict mutual TLS (mTLS) client certificate enforcement & revocation
  - Rate limiting, temporary brute-force auth bans, and bounded request/response sizes
"""

from __future__ import annotations

import logging
import os
import threading
from pathlib import Path
from typing import Any, Dict, Tuple

from backend.plugins import CrazyAlchemyPlugin, PluginContext

from .crypto_auth import _atomic_write_bytes, harden_private_dir
from .server import DEFAULT_BIND_HOST, DEFAULT_PORT, EncryptedOllamaGatewayServer

logger = logging.getLogger("crazyalchemy.plugin.ollama_gateway")

DEFAULT_CONFIG: Dict[str, Any] = {
    "auto_start": True,
    "bind_host": DEFAULT_BIND_HOST,
    "port": DEFAULT_PORT,
    "ollama_url": "http://127.0.0.1:11434",
    "ollama_ca_cert": "",
    "ollama_timeout_sec": 150.0,
    "default_model": "",
    "fast_model": "",
    "court_model": "",
    "mtls_required": False,
    "require_hmac": False,
    "allow_mutating_tools": True,
    "disabled_tools": [],
    "rate_limit_rpm": 60,
}


class Plugin(CrazyAlchemyPlugin):
    """Encrypted Ollama + AegisMind™ AI Agent Gateway plugin for Crazy Alchemy."""

    def __init__(self) -> None:
        self.ctx: Any = None
        self.gateway: Any = None
        self._cfg_lock = threading.RLock()
        self._cfg: Dict[str, Any] = dict(DEFAULT_CONFIG)
        self._ollama_key_path: Path = Path(".")

    def on_load(self, context: PluginContext) -> None:
        self.ctx = context
        merged = dict(DEFAULT_CONFIG)
        if isinstance(context.config, dict):
            for k in DEFAULT_CONFIG:
                if k in context.config:
                    merged[k] = context.config[k]
        # Strip any legacy plaintext API key if someone edited plugins_state.json manually
        legacy_key = str((context.config or {}).get("ollama_api_key") or "").strip()
        self._cfg = merged

        secrets_dir = Path(context.data_dir) / "secrets"
        secrets_dir.mkdir(parents=True, exist_ok=True)
        harden_private_dir(secrets_dir)
        self._ollama_key_path = secrets_dir / "ollama_api_key.txt"
        if legacy_key and not self._ollama_key_path.exists():
            self.set_ollama_api_key(legacy_key)

        self.gateway = EncryptedOllamaGatewayServer(
            plugin_ctx=context,
            data_dir=Path(context.data_dir),
            config_getter=self.get_effective_config,
        )

        context.register_hook("on_startup", self._on_startup)
        context.register_hook("on_shutdown", self._on_shutdown)
        context.register_hook("on_aegismind_event", self._on_aegismind_event)
        context.register_hook("on_threat_detected", self._on_threat_detected)
        context.register_hook("on_profile_changed", self._on_profile_changed)
        context.register_hook("on_config_changed", self._on_config_changed)
        context.register_hook("on_symbiosis_mission", self._on_symbiosis_mission)
        context.log(
            "info",
            f"Ollama Encrypted AI Agent Gateway loaded (default target https://{merged['bind_host']}:{merged['port']})",
        )

    def get_ollama_api_key(self) -> str:
        try:
            if self._ollama_key_path and self._ollama_key_path.is_file():
                return self._ollama_key_path.read_text(encoding="utf-8").strip()
        except OSError:
            pass
        return ""

    def set_ollama_api_key(self, api_key: str) -> None:
        clean = str(api_key or "").strip()
        if not self._ollama_key_path:
            return
        try:
            if not clean:
                if self._ollama_key_path.exists():
                    self._ollama_key_path.unlink()
            else:
                _atomic_write_bytes(self._ollama_key_path, clean.encode("utf-8"))
        except OSError as exc:
            logger.debug(f"Could not save Ollama API key: {exc}")

    def get_effective_config(self) -> Dict[str, Any]:
        with self._cfg_lock:
            out = dict(self._cfg)
        out["ollama_api_key"] = self.get_ollama_api_key()
        return out

    def update_config(self, updates: Dict[str, Any], *, restart_if_running: bool = False) -> Tuple[bool, str]:
        safe_updates: Dict[str, Any] = {}
        ollama_key_update: Any = None
        for k, v in (updates or {}).items():
            if k == "ollama_api_key":
                ollama_key_update = v
                continue
            if k in DEFAULT_CONFIG:
                safe_updates[k] = v

        if ollama_key_update is not None:
            self.set_ollama_api_key(str(ollama_key_update))

        if safe_updates:
            with self._cfg_lock:
                self._cfg.update(safe_updates)
            if self.ctx is not None:
                self.ctx.save_config(safe_updates)
            if self.gateway is not None and "rate_limit_rpm" in safe_updates:
                try:
                    self.gateway.rate_guard.set_rpm_limit(int(safe_updates["rate_limit_rpm"]))
                except Exception:
                    pass

        if restart_if_running and self.gateway is not None and self.gateway.is_running():
            return self.gateway.restart()
        return True, "Settings saved."

    def _on_startup(self) -> None:
        if self.gateway is None:
            return
        if not bool(self.get_effective_config().get("auto_start", True)):
            return
        ok, msg = self.gateway.start()
        if not ok and self.ctx is not None:
            self.ctx.log("warning", f"Gateway failed to auto-start: {msg}")

    def _on_shutdown(self) -> None:
        if self.gateway is not None:
            self.gateway.stop()

    def _on_aegismind_event(self, evt: Any) -> None:
        if self.gateway is None or evt is None:
            return
        sig = str(getattr(evt, "signal_type", "") or getattr(evt, "event_type", "") or "signal")
        proc = str(getattr(evt, "process_name", "") or getattr(evt, "exe_name", "") or "")
        sev = str(getattr(evt, "severity", "") or "info")
        summary = f"{sig}{f' ({proc})' if proc else ''}"
        self.gateway.record_app_event(
            "aegismind_event",
            summary,
            {
                "signal_type": sig,
                "process_name": proc,
                "severity": sev,
                "pid": int(getattr(evt, "pid", 0) or 0),
                "cluster_id": str(getattr(evt, "cluster_id", "") or ""),
            },
        )

    def _on_threat_detected(self, threat: Any) -> None:
        if self.gateway is None or threat is None:
            return
        if isinstance(threat, dict):
            summary = str(threat.get("title") or threat.get("threat") or threat.get("name") or "Threat detected")
            details = {k: str(v)[:160] for k, v in list(threat.items())[:10]}
        else:
            summary = str(threat)[:240]
            details = {}
        self.gateway.record_app_event("threat_detected", summary, details)

    def _on_profile_changed(self, profile_name: Any) -> None:
        if self.gateway is not None:
            self.gateway.record_app_event("profile_changed", f"Firewall profile changed to '{profile_name}'", {"profile": str(profile_name)})

    def _on_config_changed(self, updates: Any) -> None:
        if self.gateway is not None and isinstance(updates, dict):
            keys = sorted(str(k) for k in updates.keys())[:12]
            self.gateway.record_app_event("config_changed", f"Configuration updated: {', '.join(keys)}", {"keys": keys})

    def _on_symbiosis_mission(self, mission: Any) -> None:
        if self.gateway is not None and isinstance(mission, dict):
            self.gateway.record_app_event(
                "symbiosis_mission",
                f"[{mission.get('priority', 'P2')}] {mission.get('mission_type', '')}: {mission.get('title', '')}",
                {"mission_id": str(mission.get("mission_id") or "")},
            )

    def on_unload(self) -> None:
        if self.gateway is not None:
            self.gateway.stop()
        if self.ctx is not None:
            self.ctx.log("info", "Ollama Encrypted AI Agent Gateway unloaded cleanly.")

    def create_widget(self, parent: Any = None) -> Any:
        from .widget import OllamaGatewayWidget
        return OllamaGatewayWidget(self, parent=parent)
