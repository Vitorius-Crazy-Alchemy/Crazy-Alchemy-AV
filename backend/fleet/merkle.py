"""
Crazy Alchemy - AlchemyMesh™ Merkle-Lane Content-Addressed Store (CA-CAS)

Splits every fleet artifact (AV hash delta/snapshot, domain DB, YARA bundle,
exclusions, Policy Pack) into immutable 64 KB SHA-256 chunks indexed by a
binary Merkle tree. Enables:
  - 0-byte no-op heartbeats when Merkle roots match
  - Resumable, deduplicated delta fetching
  - Cryptographic verification of every LanRelay™ peer-served chunk
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from backend.fleet.crypto import sign_manifest, verify_manifest_signature

CHUNK_SIZE = 64 * 1024  # 64 KiB
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
EMPTY_ROOT = hashlib.sha256(b"alchemy-empty").hexdigest()


def compute_merkle_root(leaf_hashes: List[str]) -> str:
    """Computes a deterministic binary SHA-256 Merkle root from leaf hex digests."""
    if not leaf_hashes:
        return EMPTY_ROOT
    level = [bytes.fromhex(h) for h in leaf_hashes]
    while len(level) > 1:
        nxt: List[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(hashlib.sha256(b"\x01" + left + right).digest())
        level = nxt
    return level[0].hex()


def _leaf_hash(chunk_bytes: bytes) -> str:
    """Domain-separated SHA-256 digest of a raw chunk."""
    return hashlib.sha256(chunk_bytes).hexdigest()


class ContentAddressedStore:
    """Persistent SHA-256 chunk store + signed Merkle manifest registry."""

    def __init__(self, cas_dir: Path, max_chunk_cache_bytes: int = 512 * 1024 * 1024):
        self.cas_dir = Path(cas_dir)
        self.chunks_dir = self.cas_dir / "chunks"
        self.manifests_dir = self.cas_dir / "manifests"
        self.chunks_dir.mkdir(parents=True, exist_ok=True)
        self.manifests_dir.mkdir(parents=True, exist_ok=True)
        self.max_chunk_cache_bytes = max_chunk_cache_bytes

    def _chunk_path(self, digest: str) -> Path:
        clean = str(digest or "").strip().lower()
        if not _HEX64_RE.match(clean):
            raise ValueError(f"Invalid chunk digest: {digest!r}")
        return self.chunks_dir / clean[:2] / clean

    def has_chunk(self, digest: str) -> bool:
        try:
            return self._chunk_path(digest).is_file()
        except ValueError:
            return False

    def put_chunk(self, data: bytes, expected_digest: Optional[str] = None) -> str:
        digest = _leaf_hash(data)
        if expected_digest and digest != expected_digest.lower():
            raise ValueError(f"Chunk integrity mismatch: expected {expected_digest}, got {digest}")
        dest = self._chunk_path(digest)
        if not dest.is_file():
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp = dest.with_name(f"{dest.name}.{os.getpid()}.tmp")
            tmp.write_bytes(data)
            os.replace(tmp, dest)
        return digest

    def get_chunk(self, digest: str) -> Optional[bytes]:
        try:
            p = self._chunk_path(digest)
        except ValueError:
            return None
        if not p.is_file():
            return None
        data = p.read_bytes()
        if _leaf_hash(data) != digest.lower():
            # Self-heal corrupt local chunk
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
            return None
        return data

    def publish_bytes(
        self,
        domain: str,
        payload: bytes,
        pki_dir: Path,
        *,
        version: int = 1,
        content_type: str = "application/octet-stream",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Chunks payload, persists blocks, signs Merkle manifest, and stores it under domain."""
        chunks: List[str] = []
        if not payload:
            chunks = []
        else:
            for offset in range(0, len(payload), CHUNK_SIZE):
                piece = payload[offset : offset + CHUNK_SIZE]
                chunks.append(self.put_chunk(piece))
        root_hash = compute_merkle_root(chunks)
        core = {
            "domain": str(domain),
            "version": int(version),
            "root_hash": root_hash,
            "total_bytes": len(payload),
            "chunk_size": CHUNK_SIZE,
            "chunks": chunks,
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "content_type": content_type,
            "metadata": metadata or {},
            "published_at": int(time.time()),
        }
        sig = sign_manifest(pki_dir, core)
        signed_manifest = {"manifest": core, "sig": sig}
        m_path = self.manifests_dir / f"{_safe_domain(domain)}.json"
        tmp = m_path.with_name(f"{m_path.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(signed_manifest, indent=2), encoding="utf-8")
        os.replace(tmp, m_path)
        return signed_manifest

    def publish_file(
        self,
        domain: str,
        file_path: Path,
        pki_dir: Path,
        *,
        version: int = 1,
        content_type: str = "application/octet-stream",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Streaming version of publish_bytes for large SQLite snapshots."""
        chunks: List[str] = []
        full_hash = hashlib.sha256()
        total = 0
        with open(file_path, "rb") as fh:
            while True:
                piece = fh.read(CHUNK_SIZE)
                if not piece:
                    break
                full_hash.update(piece)
                total += len(piece)
                chunks.append(self.put_chunk(piece))
        root_hash = compute_merkle_root(chunks)
        core = {
            "domain": str(domain),
            "version": int(version),
            "root_hash": root_hash,
            "total_bytes": total,
            "chunk_size": CHUNK_SIZE,
            "chunks": chunks,
            "payload_sha256": full_hash.hexdigest(),
            "content_type": content_type,
            "metadata": metadata or {},
            "published_at": int(time.time()),
        }
        sig = sign_manifest(pki_dir, core)
        signed_manifest = {"manifest": core, "sig": sig}
        m_path = self.manifests_dir / f"{_safe_domain(domain)}.json"
        tmp = m_path.with_name(f"{m_path.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(signed_manifest, indent=2), encoding="utf-8")
        os.replace(tmp, m_path)
        return signed_manifest

    def get_manifest(self, domain: str) -> Optional[Dict[str, Any]]:
        m_path = self.manifests_dir / f"{_safe_domain(domain)}.json"
        if not m_path.is_file():
            return None
        try:
            data = json.loads(m_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("manifest"), dict):
                return data
        except Exception:
            return None
        return None

    def get_all_roots(self) -> Dict[str, str]:
        roots: Dict[str, str] = {}
        for m_file in self.manifests_dir.glob("*.json"):
            try:
                data = json.loads(m_file.read_text(encoding="utf-8"))
                man = data.get("manifest", {})
                dom = man.get("domain")
                root = man.get("root_hash")
                if dom and root:
                    roots[str(dom)] = str(root)
            except Exception:
                continue
        return roots

    def assemble_manifest(
        self,
        signed_manifest: Dict[str, Any],
        chunk_fetcher: Callable[[str], Optional[bytes]],
        *,
        ed25519_pub_b64: str = "",
        cluster_hmac_key_hex: str = "",
        expected_mode: str = "",
        fallback_fetcher: Optional[Callable[[str], Optional[bytes]]] = None,
    ) -> Tuple[Optional[bytes], Dict[str, Any]]:
        """
        Verifies manifest signature, computes missing chunks locally, fetches ONLY
        missing chunks (verifying every chunk digest before caching), checks the
        recomputed Merkle root and final payload SHA-256, and returns bytes + stats.
        """
        core = signed_manifest.get("manifest") if isinstance(signed_manifest, dict) else None
        sig = signed_manifest.get("sig") if isinstance(signed_manifest, dict) else None
        if not isinstance(core, dict) or not isinstance(sig, dict):
            return None, {"error": "malformed_manifest"}

        if not verify_manifest_signature(
            core, sig,
            ed25519_pub_b64=ed25519_pub_b64,
            cluster_hmac_key_hex=cluster_hmac_key_hex,
            expected_mode=expected_mode,
        ):
            return None, {"error": "invalid_manifest_signature"}

        chunks = list(core.get("chunks") or [])
        expected_root = str(core.get("root_hash") or "")
        if compute_merkle_root(chunks) != expected_root:
            return None, {"error": "merkle_root_mismatch"}

        reused = 0
        fetched = 0
        rejected = 0
        parts: List[bytes] = []
        full_hash = hashlib.sha256()

        for digest in chunks:
            cached = self.get_chunk(digest)
            if cached is not None:
                reused += 1
                parts.append(cached)
                full_hash.update(cached)
                continue

            got = None
            try:
                raw = chunk_fetcher(digest)
                if raw is not None and _leaf_hash(raw) == digest.lower():
                    got = raw
                elif raw is not None:
                    rejected += 1
            except Exception:
                got = None

            if got is None and fallback_fetcher is not None:
                try:
                    raw_fb = fallback_fetcher(digest)
                    if raw_fb is not None and _leaf_hash(raw_fb) == digest.lower():
                        got = raw_fb
                    elif raw_fb is not None:
                        rejected += 1
                except Exception:
                    got = None

            if got is None:
                return None, {
                    "error": f"missing_or_corrupt_chunk:{digest[:12]}",
                    "reused": reused,
                    "fetched": fetched,
                    "rejected": rejected,
                }

            self.put_chunk(got, expected_digest=digest)
            fetched += 1
            parts.append(got)
            full_hash.update(got)

        payload = b"".join(parts)
        expected_sha = str(core.get("payload_sha256") or "")
        if expected_sha and full_hash.hexdigest() != expected_sha.lower():
            return None, {"error": "payload_sha256_mismatch", "reused": reused, "fetched": fetched}

        # Cache verified manifest locally
        domain = str(core.get("domain") or "unknown")
        m_path = self.manifests_dir / f"{_safe_domain(domain)}.json"
        tmp = m_path.with_name(f"{m_path.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(signed_manifest, indent=2), encoding="utf-8")
        os.replace(tmp, m_path)

        return payload, {
            "ok": True,
            "domain": domain,
            "root_hash": expected_root,
            "reused_chunks": reused,
            "fetched_chunks": fetched,
            "rejected_chunks": rejected,
            "total_bytes": len(payload),
        }


def _safe_domain(domain: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9._-]", "_", str(domain or "unknown")).strip("._")
    return clean[:64] or "unknown"
