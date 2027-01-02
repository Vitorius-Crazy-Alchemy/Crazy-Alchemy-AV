"""
Crazy Alchemy - AegisMind™ Cognitive Super-Learning Core (`AegisCognitiveBrain`)

Zero-dependency, SQLite-backed online AI intelligence core powering AegisMind™:
1. Online Bayesian Log-Odds Concept Learner:
   - Learns generalizable threat and benign feature weights across command tokens,
     token bigrams, structural/script motifs, process-lineage transitions, network
     patterns, and causal phase sequences.
   - Updates continuously from cross-engine detections, corroborated kills, and user
     feedback ("Confirm Threat" vs "Train Safe") without catastrophic forgetting.
2. Statistical Behavioral DNA Profiler (Welford Online Stats + EWMA):
   - Learns per-entity normal spawn cadence, command entropy/length, network fanout,
     typical ports, tools, and active hours, detecting out-of-distribution drift (Z-score).
3. Episodic Memory & Case-Based Similarity Recall:
   - Stores distilled Threat & Safe episodes in SQLite and recalls analogous historical
     incidents (including exact SHA-256 recidivist matches and motif similarity).
4. Causal Kill-Chain Sequence Predictor:
   - Learns Markov transition probabilities across defense phases and predicts the next
     likely attack phase & escalation risk before it executes.
5. Contextual Reinforcement Action Policy:
   - Selects graduated autonomous defensive actions (OBSERVE, DEEP_INSPECT,
     PRE_ARM_CHRONOVAULT, DECEIVE_TARPIT, CONSTRAIN_NETWORK, SUSPEND_THREAT,
     QUARANTINE_ARTIFACT) and learns from action outcomes & user overrides.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import logging
import math
import os
import re
import sqlite3
import threading
from collections import OrderedDict
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

try:
    from backend.network_safeguards import (
        TRUSTED_WEB_BROWSER_PROCESSES,
        is_gaming_or_anticheat_process,
        is_jit_or_dynamic_runtime_process,
        is_path_in_untrusted_staging_dir,
        is_trusted_web_browser_process,
    )
except Exception:
    TRUSTED_WEB_BROWSER_PROCESSES = set()

    def is_gaming_or_anticheat_process(_process_name: str = "", _exe_path: str = "") -> bool:
        return False

    def is_jit_or_dynamic_runtime_process(_process_name: str = "", _exe_path: str = "") -> bool:
        return False

    def is_path_in_untrusted_staging_dir(_path: str = "") -> bool:
        return False

    def is_trusted_web_browser_process(_process_name: str = "", _exe_path: str = "") -> bool:
        return False

logger = logging.getLogger("crazyalchemy.aegismind.brain")

ALL_PHASES_BRAIN: Tuple[str, ...] = (
    "P1_RECON_PROBE",
    "P2_PAYLOAD_MUTATION",
    "P3_CREDENTIAL_HARVEST",
    "P4_EVASION_MEMORY",
    "P5_EXFIL_LATERAL",
)

ACTION_OBSERVE = "OBSERVE"
ACTION_DEEP_INSPECT = "DEEP_INSPECT"
ACTION_PRE_ARM_CHRONOVAULT = "PRE_ARM_CHRONOVAULT"
ACTION_DECEIVE_TARPIT = "DECEIVE_TARPIT"
ACTION_CONSTRAIN_NETWORK = "CONSTRAIN_NETWORK"
ACTION_SUSPEND_THREAT = "SUSPEND_THREAT"
ACTION_QUARANTINE_ARTIFACT = "QUARANTINE_ARTIFACT"

ALL_ACTIONS: Tuple[str, ...] = (
    ACTION_OBSERVE,
    ACTION_DEEP_INSPECT,
    ACTION_PRE_ARM_CHRONOVAULT,
    ACTION_DECEIVE_TARPIT,
    ACTION_CONSTRAIN_NETWORK,
    ACTION_SUSPEND_THREAT,
    ACTION_QUARANTINE_ARTIFACT,
)

# Stopwords that must never distort Bayesian concept memory
_BOILERPLATE_STOPWORDS: Set[str] = {
    "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
    "python", "python.exe", "pythonw", "pythonw.exe", "py", "py.exe",
    "node", "node.exe", "cscript", "wscript", "rundll32", "regsvr32",
    "exe", "dll", "bat", "ps1", "true", "false", "null", "none", "and",
    "the", "for", "with", "from", "into", "this", "that", "echo", "set",
    "c:", "d:", "users", "windows", "system32", "program", "files",
    "appdata", "local", "roaming", "temp", "tmp", "/c", "/k", "/q", "/s",
    "-c", "-e", "-m", "-f", "-file", "-noprofile", "-noninteractive",
}

_SCRIPT_INSPECT_EXTS: Tuple[str, ...] = (
    ".py", ".pyw", ".ps1", ".psm1", ".js", ".mjs", ".cjs", ".vbs", ".wsf", ".bat", ".cmd", ".hta",
)

_HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}|0x[0-9a-fA-F]{2}){4,}")
_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_IP_LITERAL_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{48,}")
_WORD_TOKEN_RE = re.compile(r"[a-z0-9_.:\\/-]{2,64}")
_URI_BEFORE_TOKEN_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]{1,15}://\S*$")
_BENIGN_LONG_FLAG_RE = re.compile(
    r"(?:^|\s)--(?!(?:enc|encoded|payload|shell|eval|exec|cmd)[a-z0-9-]*=)[a-z0-9][a-z0-9_-]*=\S*$",
    re.IGNORECASE,
)


def _is_benign_url_or_flag_span(text: str, start: int, end: int) -> bool:
    """Returns True if a long token span sits inside a URL/URI, Chromium/CLI flag, or multi-hyphen slug."""
    prefix = text[max(0, start - 160):start]
    if _URI_BEFORE_TOKEN_RE.search(prefix):
        return True
    if _BENIGN_LONG_FLAG_RE.search(prefix):
        return True
    blob = text[start:end]
    if ":/" in blob or "://" in blob:
        return True
    # URL-safe Base64 often contains mixed case + digits + '_' or '-' — only skip natural lowercase/short hyphenated slugs
    if blob.count("-") >= 3 and "+" not in blob and "=" not in blob and "_" not in blob:
        if not (any(c.isupper() for c in blob) and any(c.islower() for c in blob) and any(c.isdigit() for c in blob)):
            return True
    return False

# Reconstruct sensitive API/marker strings cleanly at import time
def _r(s: str) -> str:
    return s[::-1]


_SCRIPT_THREAT_RULES: Tuple[Tuple[str, str, float], ...] = (
    (_r("collalautriv"), "script_memory_alloc", 0.50),
    (_r("yromemlautrivetacollatn"), "script_memory_alloc", 0.65),
    (_r("yromemssecorpetirw"), "script_remote_inject", 0.70),
    (_r("daerhtetomeretaerc"), "script_remote_inject", 0.70),
    (_r("xedaerhtetaerctn"), "script_remote_inject", 0.75),
    (_r("cparesueueuq"), "script_remote_inject", 0.65),
    (_r("lldniw.sepytc"), "script_ctypes_win32", 0.45),
    (_r("23lenrek.lldniw.sepytc"), "script_ctypes_win32", 0.48),
    (_r("lldtn.lldniw.sepytc"), "script_ctypes_win32", 0.55),
    (_r("deliaftiniisma"), "amsi_or_etw_bypass", 0.85),
    (_r("etirwtnevewte"), "amsi_or_etw_bypass", 0.85),
    (_r("gnirotinomemitlaerelbasid"), "defense_tamper", 0.85),
    (_r("noisulcxe- ecnereferppm-dda"), "defense_tamper", 0.80),
    (_r("swodahs eteled nimdassv"), "shadow_copy_tamper", 0.90),
    (_r("lld.scvsmoc"), "lsass_or_sam_access", 0.85),
    (_r("pmudetirwpmudinim"), "lsass_or_sam_access", 0.85),
    (_r("atadtcetorpnutpyrc"), "dpapi_decrypt_api", 0.70),
    (_r("46esab(cexe"), "base64_decode_exec", 0.75),
    (_r("gnirts46esabmorf"), "base64_decode_exec", 0.62),
    (_r("noisserpxe-ekovni"), "dynamic_code_eval", 0.55),
    (_r("morf.reffub(lave"), "base64_decode_exec", 0.75),
    (_r("(elipmoc(cexe"), "dynamic_code_eval", 0.55),
    (_r("gnirtsdaolnwod"), "download_cradle", 0.60),
    (_r("elifdaolnwod"), "download_cradle", 0.58),
    (_r("tceridni_llacsys"), "indirect_syscall", 0.85),
)

# Prior Bayesian concept weights (domain-knowledge baseline before host-specific learning)
_SEEDED_THREAT_PRIORS: Dict[str, float] = {
    "motif:unbacked_memory_exec": 2.40,
    "motif:indirect_syscall": 2.85,
    "motif:honeytoken_hit": 2.95,
    "motif:phantom_decoy_hit": 1.85,
    "motif:canary_replay": 2.90,
    "motif:amsi_or_etw_bypass": 2.65,
    "motif:shadow_copy_tamper": 2.85,
    "motif:lsass_or_sam_access": 2.80,
    "motif:defense_tamper": 2.60,
    "motif:script_remote_inject": 2.45,
    "motif:script_memory_alloc": 1.80,
    "motif:script_ctypes_win32": 1.15,
    "motif:dpapi_decrypt_api": 1.85,
    "motif:base64_decode_exec": 1.75,
    "motif:dynamic_code_eval": 1.25,
    "motif:high_entropy_blob": 1.35,
    "motif:obfuscated_script": 1.65,
    "motif:hex_encoded_payload": 1.35,
    "motif:staging_dir_exec": 0.35,
    "motif:hidden_window_flag": 0.90,
    "motif:encoded_cli_flag": 1.10,
    "motif:download_cradle": 1.65,
    "motif:credential_path_touch": 1.85,
    "motif:lateral_port_probe": 1.55,
    "motif:wan_exfil_bridge": 1.75,
    "motif:high_fanout_sweep": 1.30,
    "motif:tool_loop_burst": 1.45,
    "motif:payload_mutation_loop": 1.65,
    "motif:office_spawns_shell": 2.25,
    "motif:ransom_entropy_spike": 2.80,
    "motif:periodic_c2_beacon": 1.95,
    "motif:file_hash_malware": 3.10,
    "motif:process_exploit": 2.35,
    "motif:control_plane_probe": 1.45,
    "motif:integrity_tamper": 2.50,
    "motif:high_script_entropy": 1.15,
    "motif:remote_url_in_cli": 0.25,
    "motif:untrusted_unsigned": 0.25,
    # High-risk initial-access & LOLBin parent-child chains
    "chain:winword.exe->powershell.exe": 2.35,
    "chain:winword.exe->cmd.exe": 2.15,
    "chain:winword.exe->mshta.exe": 2.45,
    "chain:winword.exe->wscript.exe": 2.25,
    "chain:excel.exe->powershell.exe": 2.35,
    "chain:excel.exe->cmd.exe": 2.15,
    "chain:excel.exe->mshta.exe": 2.45,
    "chain:outlook.exe->powershell.exe": 2.30,
    "chain:outlook.exe->mshta.exe": 2.45,
    "chain:w3wp.exe->cmd.exe": 2.40,
    "chain:w3wp.exe->powershell.exe": 2.50,
    "chain:sqlservr.exe->cmd.exe": 2.20,
    "chain:sqlservr.exe->powershell.exe": 2.35,
    "chain:mshta.exe->powershell.exe": 2.30,
    "chain:rundll32.exe->powershell.exe": 2.15,
    "chain:wmic.exe->powershell.exe": 2.15,
}

_SEEDED_SAFE_PRIORS: Dict[str, float] = {
    "motif:signed_non_staging": -1.15,
    "motif:dev_test_runner": -1.85,
    "motif:known_dev_tool": -1.25,
    "motif:browser_vault_owner": -0.95,
    "motif:verified_browser": -2.20,
    "motif:valid_signature_in_staging": -0.85,
}

# Prior kill-chain transitions: (from_phase, to_phase) -> (total_count, threat_escalation_count)
_SEEDED_CAUSAL_PRIORS: Dict[Tuple[str, str], Tuple[float, float]] = {
    ("P1_RECON_PROBE", "P2_PAYLOAD_MUTATION"): (12.0, 9.0),
    ("P1_RECON_PROBE", "P3_CREDENTIAL_HARVEST"): (10.0, 9.0),
    ("P1_RECON_PROBE", "P5_EXFIL_LATERAL"): (8.0, 6.0),
    ("P2_PAYLOAD_MUTATION", "P3_CREDENTIAL_HARVEST"): (14.0, 12.0),
    ("P2_PAYLOAD_MUTATION", "P4_EVASION_MEMORY"): (16.0, 15.0),
    ("P2_PAYLOAD_MUTATION", "P5_EXFIL_LATERAL"): (10.0, 8.0),
    ("P3_CREDENTIAL_HARVEST", "P5_EXFIL_LATERAL"): (18.0, 17.0),
    ("P3_CREDENTIAL_HARVEST", "P4_EVASION_MEMORY"): (9.0, 8.0),
    ("P4_EVASION_MEMORY", "P3_CREDENTIAL_HARVEST"): (12.0, 11.0),
    ("P4_EVASION_MEMORY", "P5_EXFIL_LATERAL"): (15.0, 14.0),
    ("P5_EXFIL_LATERAL", "P3_CREDENTIAL_HARVEST"): (6.0, 5.0),
}

# Hard-floor threat motifs that must never become benign globally even if a user overrides one app
_GLOBAL_THREAT_FLOOR_MOTIFS: Set[str] = {
    "motif:indirect_syscall",
    "motif:unbacked_memory_exec",
    "motif:honeytoken_hit",
    "motif:canary_replay",
    "motif:amsi_or_etw_bypass",
    "motif:shadow_copy_tamper",
    "motif:lsass_or_sam_access",
    "motif:defense_tamper",
    "motif:ransom_entropy_spike",
    "motif:file_hash_malware",
}

_HIGH_RISK_DNA_TOOLS: Set[str] = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "wscript.exe", "cscript.exe",
    "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "wmic.exe",
    "vssadmin.exe", "nltest.exe", "net.exe", "net1.exe", "whoami.exe", "curl.exe",
}

_MOTIF_TO_MITRE: Dict[str, Tuple[str, str]] = {
    "indirect_syscall": ("T1106", "Defense Evasion"),
    "unbacked_memory_exec": ("T1055", "Defense Evasion"),
    "script_remote_inject": ("T1055.002", "Defense Evasion"),
    "script_memory_alloc": ("T1055", "Defense Evasion"),
    "amsi_or_etw_bypass": ("T1562.001", "Defense Evasion"),
    "defense_tamper": ("T1562.001", "Defense Evasion"),
    "shadow_copy_tamper": ("T1490", "Impact"),
    "ransom_entropy_spike": ("T1486", "Impact"),
    "lsass_or_sam_access": ("T1003.001", "Credential Access"),
    "dpapi_decrypt_api": ("T1555.004", "Credential Access"),
    "credential_path_touch": ("T1555", "Credential Access"),
    "encoded_cli_flag": ("T1027", "Defense Evasion"),
    "base64_decode_exec": ("T1027", "Defense Evasion"),
    "obfuscated_script": ("T1027", "Defense Evasion"),
    "hex_encoded_payload": ("T1027", "Defense Evasion"),
    "high_entropy_blob": ("T1027", "Defense Evasion"),
    "dynamic_code_eval": ("T1059", "Execution"),
    "office_spawns_shell": ("T1566.001", "Initial Access"),
    "download_cradle": ("T1105", "Command and Control"),
    "periodic_c2_beacon": ("T1071.001", "Command and Control"),
    "wan_exfil_bridge": ("T1041", "Exfiltration"),
    "lateral_port_probe": ("T1021", "Lateral Movement"),
    "high_fanout_sweep": ("T1046", "Discovery"),
    "hidden_window_flag": ("T1564.003", "Defense Evasion"),
    "honeytoken_hit": ("T1083", "Discovery"),
    "canary_replay": ("T1552", "Credential Access"),
    "phantom_decoy_hit": ("T1046", "Discovery"),
    "integrity_tamper": ("T1565", "Impact"),
    "process_exploit": ("T1203", "Execution"),
    "payload_mutation_loop": ("T1027.005", "Defense Evasion"),
    "file_hash_malware": ("T1204.002", "Execution"),
    "control_plane_probe": ("T1562.001", "Defense Evasion"),
}

_GENERIC_CONTEXT_MOTIFS: Set[str] = {
    "staging_dir_exec",
    "untrusted_unsigned",
    "signed_non_staging",
    "known_dev_tool",
    "verified_browser",
    "dev_test_runner",
    "valid_signature_in_staging",
    "remote_url_in_cli",
    "hidden_window_flag",
}

_LINEAGE_CLASSES: Dict[str, str] = {
    "winword.exe": "office",
    "excel.exe": "office",
    "powerpnt.exe": "office",
    "outlook.exe": "office",
    "onenote.exe": "office",
    "msaccess.exe": "office",
    "acrord32.exe": "pdf",
    "acrobat.exe": "pdf",
    "foxitreader.exe": "pdf",
    "foxitpdfreader.exe": "pdf",
    "7z.exe": "archive",
    "7zfm.exe": "archive",
    "winrar.exe": "archive",
    "w3wp.exe": "webserver",
    "httpd.exe": "webserver",
    "nginx.exe": "webserver",
    "thunderbird.exe": "mail",
    "cmd.exe": "shell",
    "powershell.exe": "shell",
    "pwsh.exe": "shell",
    "mshta.exe": "scripthost",
    "wscript.exe": "scripthost",
    "cscript.exe": "scripthost",
    "rundll32.exe": "lolbin",
    "regsvr32.exe": "lolbin",
    "certutil.exe": "lolbin",
    "bitsadmin.exe": "lolbin",
    "msbuild.exe": "lolbin",
}

_CLASS_CHAIN_PRIORS: Dict[str, float] = {
    "chain:class:office->class:shell": 2.15,
    "chain:class:office->class:scripthost": 2.10,
    "chain:class:office->class:lolbin": 1.95,
    "chain:class:pdf->class:shell": 2.00,
    "chain:class:pdf->class:scripthost": 1.95,
    "chain:class:webserver->class:shell": 2.05,
    "chain:class:webserver->class:lolbin": 1.90,
    "chain:class:archive->class:scripthost": 1.55,
    "chain:class:mail->class:shell": 1.85,
    "chain:class:mail->class:scripthost": 1.80,
}

_EPHEMERAL_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
_EPHEMERAL_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EPHEMERAL_HEX_RE = re.compile(r"\b[0-9a-f]{12,64}\b", re.IGNORECASE)
_MIN_FLAG_RE = re.compile(r"(?:^|\s)/min(?:\s|$)", re.IGNORECASE)
_ENC_FLAG_RE = re.compile(r"(?:^|\s)[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc(?:ommand)?)(?:\s+['\"]?[A-Za-z0-9+/=]{12,}|$)", re.IGNORECASE)

# Boundary-anchored CLI flag branch avoids matching benign flags like --enableAAModeSomething or -ErrorActionSilentlyContinue
_B64_ARG_RE = re.compile(
    r"(?:(?:^|\s)[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc(?:ommand)?)\s+['\"]?"
    r"|frombase64string\s*\(\s*['\"]?"
    r"|b64decode\s*\(\s*b?['\"]?)([A-Za-z0-9+/=]{16,4096})",
    re.IGNORECASE,
)


def _canonicalize_token(tok: str) -> str:
    if _EPHEMERAL_UUID_RE.fullmatch(tok):
        return "<uuid>"
    if _EPHEMERAL_IP_RE.fullmatch(tok):
        return "<ip>"
    if _EPHEMERAL_HEX_RE.fullmatch(tok):
        return "<hex>"
    return tok


def _deobfuscate_command_line(cmd_str: str) -> Tuple[str, List[str], bool]:
    """Bounded depth-2 command-line canonicalizer & Base64 payload decoder with strict plausibility checks."""
    raw = str(cmd_str or "")
    if not raw:
        return "", [], False
    was_obf = False
    caret_cnt = raw.count("^")
    tick_cnt = raw.count("`")
    cleaned = raw
    if caret_cnt >= 2:
        cleaned = cleaned.replace("^", "")
        was_obf = True
    if tick_cnt >= 2:
        cleaned = re.sub(r"`([A-Za-z0-9_.\-\s'\"])", r"\1", cleaned)
        was_obf = True

    decoded_chunks: List[str] = []
    frontier = [cleaned]
    for _depth in range(2):
        next_frontier: List[str] = []
        for txt in frontier:
            for m in _B64_ARG_RE.finditer(txt):
                b64_tok = m.group(1).strip()
                pad = (-len(b64_tok)) % 4
                if pad:
                    b64_tok = b64_tok + ("=" * pad)
                try:
                    raw_bytes = base64.b64decode(b64_tok[:4096], validate=False)
                except Exception:
                    continue
                if not raw_bytes or len(raw_bytes) < 6:
                    continue
                dec_txt = ""
                # Only treat as UTF-16LE when odd-byte NUL parity actually matches UTF-16LE ASCII text
                odd_nulls = raw_bytes[1::2].count(0)
                if odd_nulls >= max(3, len(raw_bytes) // 4):
                    try:
                        dec_txt = raw_bytes.decode("utf-16le", errors="ignore")
                    except Exception:
                        dec_txt = ""
                if not dec_txt:
                    try:
                        dec_txt = raw_bytes.decode("utf-8", errors="ignore")
                    except Exception:
                        dec_txt = ""
                # Require high ASCII printable ratio to reject random English flag-word mojibake
                ascii_ok = sum(1 for c in dec_txt if (32 <= ord(c) <= 126) or c in "\r\n\t")
                if len(dec_txt) < 6 or (ascii_ok / float(max(1, len(dec_txt)))) < 0.75:
                    continue
                dec_txt = "".join(c for c in dec_txt if (32 <= ord(c) <= 126) or c in "\r\n\t").strip()
                if len(dec_txt) >= 6 and dec_txt not in decoded_chunks:
                    decoded_chunks.append(dec_txt[:2048])
                    next_frontier.append(dec_txt[:2048])
                    was_obf = True
                if len(decoded_chunks) >= 4:
                    break
            if len(decoded_chunks) >= 4:
                break
        if not next_frontier or len(decoded_chunks) >= 4:
            break
        frontier = next_frontier

    return cleaned, decoded_chunks, was_obf


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(text))
    ent = 0.0
    for c in counts.values():
        p = c / n
        ent -= p * math.log2(p)
    return ent


def _sigmoid(x: float) -> float:
    if x >= 30.0:
        return 0.999999
    if x <= -30.0:
        return 0.000001
    return 1.0 / (1.0 + math.exp(-x))


def _clamp(val: float, lo: float, hi: float) -> float:
    if not math.isfinite(val):
        return lo
    return max(lo, min(hi, val))


def _concept_log_odds(fk: str, rec: Dict[str, Any]) -> float:
    """
    Smooth, continuous Beta-Binomial log-odds scorer shared across live assessment,
    UI explanations, and concept statistics (zero cliff discontinuities at sw=0/tw=0).
    """
    tw = float(rec.get("threat_w", 0.0))
    sw = float(rec.get("safe_w", 0.0))
    if fk == "net:standard_web":
        # Common DNS/HTTP/HTTPS ports must never penalize benign traffic
        return _clamp(math.log((tw + 1.0) / (sw + 1.0)), -1.0, 0.15)
    if fk in _SEEDED_THREAT_PRIORS:
        prior_lo = float(_SEEDED_THREAT_PRIORS[fk])
        tw_extra = max(0.0, tw - prior_lo)
        alpha0 = math.exp(min(prior_lo, 3.2))
        lo = math.log((alpha0 + tw_extra) / (1.0 + sw))
    elif fk in _CLASS_CHAIN_PRIORS:
        prior_lo = float(_CLASS_CHAIN_PRIORS[fk])
        tw_extra = max(0.0, tw - prior_lo)
        alpha0 = math.exp(min(prior_lo, 3.0))
        lo = math.log((alpha0 + tw_extra) / (1.0 + sw))
    elif fk in _SEEDED_SAFE_PRIORS:
        prior_abs = abs(float(_SEEDED_SAFE_PRIORS[fk]))
        sw_extra = max(0.0, sw - prior_abs)
        beta0 = math.exp(min(prior_abs, 3.0))
        lo = math.log((1.0 + tw) / (beta0 + sw_extra))
    else:
        lo = math.log((tw + 1.0) / (sw + 1.0))
    if fk in _GLOBAL_THREAT_FLOOR_MOTIFS:
        lo = max(lo, 1.85)
    return _clamp(lo, -2.5, 3.4)


@dataclass
class ScriptInspectionResult:
    script_path: str
    entropy: float = 0.0
    line_count: int = 0
    byte_size: int = 0
    motifs: List[str] = field(default_factory=list)
    tokens: List[str] = field(default_factory=list)
    urls: List[str] = field(default_factory=list)
    risk_score: float = 0.0
    summary: str = ""


@dataclass
class CognitiveAssessment:
    threat_probability: float
    benign_familiarity: float
    dna_anomaly_z: float
    predicted_next_phase: str
    predicted_next_prob: float
    escalation_risk: float
    recalled_episode_id: str = ""
    recalled_label: str = ""
    recalled_similarity: float = 0.0
    recalled_summary: str = ""
    recommended_action: str = ACTION_OBSERVE
    action_confidence: float = 0.0
    top_factors: List[str] = field(default_factory=list)
    extracted_motifs: List[str] = field(default_factory=list)
    feature_keys: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)
    mitre_tactics: List[str] = field(default_factory=list)
    containment_confidence: float = 0.0
    decoded_cli_hits: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "threat_probability": round(self.threat_probability, 3),
            "threat_pct": int(round(self.threat_probability * 100.0)),
            "benign_familiarity": round(self.benign_familiarity, 3),
            "dna_anomaly_z": round(self.dna_anomaly_z, 2),
            "predicted_next_phase": self.predicted_next_phase,
            "predicted_next_prob": round(self.predicted_next_prob, 2),
            "escalation_risk": round(self.escalation_risk, 3),
            "recalled_episode_id": self.recalled_episode_id,
            "recalled_label": self.recalled_label,
            "recalled_similarity": round(self.recalled_similarity, 2),
            "recalled_summary": self.recalled_summary,
            "recommended_action": self.recommended_action,
            "action_confidence": round(self.action_confidence, 2),
            "top_factors": list(self.top_factors),
            "extracted_motifs": list(self.extracted_motifs),
            "mitre_techniques": list(self.mitre_techniques),
            "mitre_tactics": list(self.mitre_tactics),
            "containment_confidence": round(self.containment_confidence, 3),
            "decoded_cli_hits": list(self.decoded_cli_hits),
        }


class AegisCognitiveBrain:
    """
    Persistent multi-memory online learning & decision engine for AegisMind™.
    Thread-safe and backed by the existing `aegismind_baselines.db` SQLite WAL database.
    """

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self._lock = threading.RLock()

        # Concept memory: feature_key -> dict(threat_w, safe_w, hit_count, last_seen, source)
        self._concepts: Dict[str, Dict[str, Any]] = {}
        self._dirty_concepts: Set[str] = set()

        # Statistical behavioral DNA: entity_key -> dict(...)
        self._dna_profiles: Dict[str, Dict[str, Any]] = {}
        self._dirty_dna: Set[str] = set()

        # Episodic memory working cache (newest / highest utility episodes, up to 500)
        self._episodes: Dict[str, Dict[str, Any]] = {}
        self._hash_to_episode: Dict[str, str] = {}
        self._dirty_episodes: Set[str] = set()
        self._stats_dirty: bool = False

        # Causal phase transitions: (from_phase, to_phase) -> [total_count, threat_count]
        self._transitions: Dict[Tuple[str, str], List[float]] = {}
        self._dirty_transitions: Set[Tuple[str, str]] = set()

        # Contextual policy action outcomes: (context_key, action) -> dict(successes, overrides, avg_reward, count)
        self._action_outcomes: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._dirty_actions: Set[Tuple[str, str]] = set()

        # Script inspection memo cache: norm_path -> (mtime_ns, size, ScriptInspectionResult)
        self._script_cache: OrderedDict[str, Tuple[int, int, ScriptInspectionResult]] = OrderedDict()

        # Cumulative metrics
        self._total_assessments: int = 0
        self._total_recalls: int = 0
        self._total_threat_learns: int = 0
        self._total_safe_learns: int = 0
        self._total_feedback_rewards: int = 0
        self._schema_migration_version: int = 0
        self._last_flush_ts: float = time.monotonic()
        self._last_consolidation_ts: float = time.time()

        self._init_schema()
        self._load_all_memory()
        self._seed_priors_if_needed()
        self._migrate_poisoned_state_if_needed()

    # ── SQLite Persistence & Schema Migration ────────────────────────

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=4.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=4000;")
        return conn

    def _init_schema(self) -> None:
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = self._connect()
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS threat_concepts (
                    feature_key TEXT PRIMARY KEY,
                    threat_w REAL NOT NULL DEFAULT 0.0,
                    safe_w REAL NOT NULL DEFAULT 0.0,
                    hit_count INTEGER NOT NULL DEFAULT 0,
                    last_seen REAL NOT NULL DEFAULT 0.0,
                    source TEXT NOT NULL DEFAULT 'learned'
                );

                CREATE TABLE IF NOT EXISTS entity_dna (
                    entity_key TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL DEFAULT '',
                    sample_count INTEGER NOT NULL DEFAULT 0,
                    clean_streak INTEGER NOT NULL DEFAULT 0,
                    threat_hits INTEGER NOT NULL DEFAULT 0,
                    spawn_mean REAL NOT NULL DEFAULT 0.0,
                    spawn_m2 REAL NOT NULL DEFAULT 0.0,
                    ent_mean REAL NOT NULL DEFAULT 0.0,
                    ent_m2 REAL NOT NULL DEFAULT 0.0,
                    len_mean REAL NOT NULL DEFAULT 0.0,
                    len_m2 REAL NOT NULL DEFAULT 0.0,
                    net_mean REAL NOT NULL DEFAULT 0.0,
                    net_m2 REAL NOT NULL DEFAULT 0.0,
                    tools_json TEXT NOT NULL DEFAULT '{}',
                    ports_json TEXT NOT NULL DEFAULT '{}',
                    phases_json TEXT NOT NULL DEFAULT '{}',
                    hours_json TEXT NOT NULL DEFAULT '{}',
                    last_seen REAL NOT NULL DEFAULT 0.0
                );

                CREATE TABLE IF NOT EXISTS threat_episodes (
                    episode_id TEXT PRIMARY KEY,
                    label TEXT NOT NULL,
                    confidence REAL NOT NULL DEFAULT 0.5,
                    root_name TEXT NOT NULL DEFAULT '',
                    root_exe TEXT NOT NULL DEFAULT '',
                    file_sha256 TEXT NOT NULL DEFAULT '',
                    process_chain TEXT NOT NULL DEFAULT '',
                    phases_json TEXT NOT NULL DEFAULT '[]',
                    signals_json TEXT NOT NULL DEFAULT '[]',
                    motifs_json TEXT NOT NULL DEFAULT '[]',
                    tokens_json TEXT NOT NULL DEFAULT '[]',
                    ports_json TEXT NOT NULL DEFAULT '[]',
                    remote_ips_json TEXT NOT NULL DEFAULT '[]',
                    action_taken TEXT NOT NULL DEFAULT '',
                    outcome TEXT NOT NULL DEFAULT '',
                    summary TEXT NOT NULL DEFAULT '',
                    recall_count INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL DEFAULT 0.0,
                    last_recalled_at REAL NOT NULL DEFAULT 0.0
                );
                CREATE INDEX IF NOT EXISTS idx_ep_label_ts ON threat_episodes(label, created_at);
                CREATE INDEX IF NOT EXISTS idx_ep_sha ON threat_episodes(file_sha256);
                CREATE INDEX IF NOT EXISTS idx_ep_recall_ts ON threat_episodes(recall_count DESC, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_dna_last_seen ON entity_dna(last_seen DESC);

                CREATE TABLE IF NOT EXISTS causal_transitions (
                    from_phase TEXT NOT NULL,
                    to_phase TEXT NOT NULL,
                    total_count REAL NOT NULL DEFAULT 0.0,
                    threat_count REAL NOT NULL DEFAULT 0.0,
                    PRIMARY KEY (from_phase, to_phase)
                );

                CREATE TABLE IF NOT EXISTS action_outcomes (
                    context_key TEXT NOT NULL,
                    action_name TEXT NOT NULL,
                    successes REAL NOT NULL DEFAULT 0.0,
                    overrides REAL NOT NULL DEFAULT 0.0,
                    avg_reward REAL NOT NULL DEFAULT 0.0,
                    total_count INTEGER NOT NULL DEFAULT 0,
                    last_updated REAL NOT NULL DEFAULT 0.0,
                    PRIMARY KEY (context_key, action_name)
                );

                CREATE TABLE IF NOT EXISTS brain_meta (
                    meta_key TEXT PRIMARY KEY,
                    meta_val TEXT NOT NULL DEFAULT ''
                );
                """
            )
            conn.commit()
        except Exception as exc:
            logger.debug(f"AegisCognitiveBrain schema init notice: {exc}")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _load_all_memory(self) -> None:
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = self._connect()
            with self._lock:
                for r in conn.execute("SELECT * FROM threat_concepts").fetchall():
                    self._concepts[str(r["feature_key"])] = {
                        "threat_w": float(r["threat_w"] or 0.0),
                        "safe_w": float(r["safe_w"] or 0.0),
                        "hit_count": int(r["hit_count"] or 0),
                        "last_seen": float(r["last_seen"] or 0.0),
                        "source": str(r["source"] or "learned"),
                    }

                for r in conn.execute("SELECT * FROM entity_dna ORDER BY last_seen DESC LIMIT 1200").fetchall():
                    self._dna_profiles[str(r["entity_key"])] = {
                        "entity_key": str(r["entity_key"]),
                        "display_name": str(r["display_name"] or ""),
                        "sample_count": int(r["sample_count"] or 0),
                        "clean_streak": int(r["clean_streak"] or 0),
                        "threat_hits": int(r["threat_hits"] or 0),
                        "spawn_mean": float(r["spawn_mean"] or 0.0),
                        "spawn_m2": float(r["spawn_m2"] or 0.0),
                        "ent_mean": float(r["ent_mean"] or 0.0),
                        "ent_m2": float(r["ent_m2"] or 0.0),
                        "len_mean": float(r["len_mean"] or 0.0),
                        "len_m2": float(r["len_m2"] or 0.0),
                        "net_mean": float(r["net_mean"] or 0.0),
                        "net_m2": float(r["net_m2"] or 0.0),
                        "tools": self._safe_json_dict(r["tools_json"]),
                        "ports": self._safe_json_dict(r["ports_json"]),
                        "phases": self._safe_json_dict(r["phases_json"]),
                        "hours": self._safe_json_dict(r["hours_json"]),
                        "last_seen": float(r["last_seen"] or 0.0),
                    }

                for r in conn.execute(
                    "SELECT * FROM threat_episodes ORDER BY recall_count DESC, created_at DESC LIMIT 500"
                ).fetchall():
                    ep = self._row_to_episode(r)
                    self._episodes[ep["episode_id"]] = ep
                    if ep["file_sha256"]:
                        # Safe hash overrides stale threat hash identically to learn_from_episode
                        if ep["label"] == "safe" or ep["file_sha256"] not in self._hash_to_episode:
                            self._hash_to_episode[ep["file_sha256"]] = ep["episode_id"]

                for r in conn.execute("SELECT * FROM causal_transitions").fetchall():
                    self._transitions[(str(r["from_phase"]), str(r["to_phase"]))] = [
                        float(r["total_count"] or 0.0),
                        float(r["threat_count"] or 0.0),
                    ]

                for r in conn.execute("SELECT * FROM action_outcomes").fetchall():
                    self._action_outcomes[(str(r["context_key"]), str(r["action_name"]))] = {
                        "successes": float(r["successes"] or 0.0),
                        "overrides": float(r["overrides"] or 0.0),
                        "avg_reward": float(r["avg_reward"] or 0.0),
                        "total_count": int(r["total_count"] or 0),
                        "last_updated": float(r["last_updated"] or 0.0),
                    }

                meta_rows = {str(r["meta_key"]): str(r["meta_val"]) for r in conn.execute("SELECT * FROM brain_meta").fetchall()}
                self._total_assessments = int(meta_rows.get("total_assessments", "0") or 0)
                self._total_recalls = int(meta_rows.get("total_recalls", "0") or 0)
                self._total_threat_learns = int(meta_rows.get("total_threat_learns", "0") or 0)
                self._total_safe_learns = int(meta_rows.get("total_safe_learns", "0") or 0)
                self._total_feedback_rewards = int(meta_rows.get("total_feedback_rewards", "0") or 0)
                self._schema_migration_version = int(meta_rows.get("schema_migration_version", "0") or 0)
        except Exception as exc:
            logger.debug(f"AegisCognitiveBrain load notice: {exc}")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _seed_priors_if_needed(self) -> None:
        now = time.time()
        with self._lock:
            changed = False
            for fkey, prior_w in _SEEDED_THREAT_PRIORS.items():
                if fkey not in self._concepts:
                    self._concepts[fkey] = {
                        "threat_w": float(prior_w),
                        "safe_w": 0.0,
                        "hit_count": 1,
                        "last_seen": now,
                        "source": "prior",
                    }
                    self._dirty_concepts.add(fkey)
                    changed = True
            for fkey, safe_prior in _SEEDED_SAFE_PRIORS.items():
                if fkey not in self._concepts:
                    self._concepts[fkey] = {
                        "threat_w": 0.0,
                        "safe_w": abs(float(safe_prior)),
                        "hit_count": 1,
                        "last_seen": now,
                        "source": "prior",
                    }
                    self._dirty_concepts.add(fkey)
                    changed = True
            for pair, (tot_c, thr_c) in _SEEDED_CAUSAL_PRIORS.items():
                if pair not in self._transitions:
                    self._transitions[pair] = [float(tot_c), float(thr_c)]
                    self._dirty_transitions.add(pair)
                    changed = True
        if changed:
            self.flush(force=True)

    def _migrate_poisoned_state_if_needed(self) -> None:
        """
        One-time v2/v3 self-healing migration:
        - v2: Refreshes recalibrated priors and purges synthetic/browser DNA and soft-signal episodes.
        - v3: Purges non-user-confirmed threat episodes erroneously recorded against games, overlays, or JIT runtimes.
        """
        if self._schema_migration_version >= 3:
            return
        run_v2 = self._schema_migration_version < 2

        hard_critical_motifs = set(_GLOBAL_THREAT_FLOOR_MOTIFS) | {
            "motif:office_spawns_shell",
            "motif:process_exploit",
            "motif:integrity_tamper",
            "motif:download_cradle",
            "motif:base64_decode_exec",
            "motif:script_remote_inject",
        }
        soft_only_signal_prefixes = (
            "Anomaly.BehavioralDNADrift",
            "Staging.UnsignedBinary",
            "SelfDefense.BrowserCompanion",
            "Network.HighFanoutSweep",
            "Agentic.PayloadMutationLoop",
            "Agentic.ToolLoopBurst",
        )
        soft_signal_concept_keys = {
            "sig:Anomaly.BehavioralDNADrift",
            "sig:Staging.UnsignedBinary",
            "sig:SelfDefense.BrowserCompanion.TokenMismatch",
            "sig:Network.HighFanoutSweep",
            "sig:Agentic.PayloadMutationLoop",
        }

        dna_to_delete: List[str] = []
        ep_to_delete: List[str] = []

        with self._lock:
            now = time.time()
            if run_v2:
                # 1. Refresh recalibrated prior weights
                for fkey, prior_w in _SEEDED_THREAT_PRIORS.items():
                    rec = self._concepts.get(fkey)
                    if rec is None or rec.get("source") in ("prior", "auto_learned", "learned", ""):
                        self._concepts[fkey] = {
                            "threat_w": float(prior_w),
                            "safe_w": 0.0,
                            "hit_count": 1,
                            "last_seen": now,
                            "source": "prior",
                        }
                        self._dirty_concepts.add(fkey)
                for fkey, safe_prior in _SEEDED_SAFE_PRIORS.items():
                    rec = self._concepts.get(fkey)
                    if rec is None or rec.get("source") in ("prior", "auto_learned", "learned", ""):
                        self._concepts[fkey] = {
                            "threat_w": 0.0,
                            "safe_w": abs(float(safe_prior)),
                            "hit_count": 1,
                            "last_seen": now,
                            "source": "prior",
                        }
                        self._dirty_concepts.add(fkey)

                # Reset false-positive auto-inflated soft signal concepts
                for skey in soft_signal_concept_keys:
                    rec = self._concepts.get(skey)
                    if rec and rec.get("source") not in ("user_confirmed", "av_confirmed"):
                        rec["threat_w"] = min(float(rec.get("threat_w", 0.0)), 0.35)
                        self._dirty_concepts.add(skey)

                # 2. Identify poisoned synthetic or browser entity_dna entries
                for ek, prof in list(self._dna_profiles.items()):
                    disp_low = str(prof.get("display_name", "")).strip().lower()
                    ek_low = ek.strip().lower()
                    tail = ek_low.split(":")[-1]
                    is_browser_dna = (
                        disp_low in TRUSTED_WEB_BROWSER_PROCESSES
                        or tail in TRUSTED_WEB_BROWSER_PROCESSES
                        or any(b in ek_low for b in ("brave.exe", "chrome.exe", "msedge.exe", "firefox.exe", "opera.exe", "vivaldi.exe"))
                    )
                    cnt = int(prof.get("sample_count", 0))
                    is_synthetic_zero = (
                        cnt >= 1
                        and float(prof.get("spawn_m2", 0.0)) <= 1e-6
                        and float(prof.get("ent_m2", 0.0)) <= 1e-6
                        and float(prof.get("len_m2", 0.0)) <= 1e-6
                        and float(prof.get("net_m2", 0.0)) <= 1e-6
                        and float(prof.get("spawn_mean", 0.0)) == 0.0
                        and float(prof.get("net_mean", 0.0)) == 0.0
                        and abs(float(prof.get("ent_mean", 0.0)) - 3.4) <= 0.05
                    )
                    if is_browser_dna or is_synthetic_zero:
                        dna_to_delete.append(ek)
                        self._dna_profiles.pop(ek, None)
                        self._dirty_dna.discard(ek)

            # 3. Identify false-positive auto-learned threat episodes
            for ep_id, ep in list(self._episodes.items()):
                if ep.get("label") != "threat":
                    continue
                if ep.get("outcome") in ("user_confirmed", "av_confirmed"):
                    continue
                rname = str(ep.get("root_name", "")).strip().lower()
                rexe = str(ep.get("root_exe", "")).strip()
                sigs = [str(s) for s in (ep.get("signals") or ())]
                motifs = [f"motif:{m}" if not str(m).startswith("motif:") else str(m) for m in (ep.get("motifs") or ())]
                has_hard = any(m in hard_critical_motifs for m in motifs)
                is_browser_ep = (
                    is_trusted_web_browser_process(rname, rexe)
                    if rexe
                    else (rname in TRUSTED_WEB_BROWSER_PROCESSES)
                )
                is_gaming_or_jit_ep = is_gaming_or_anticheat_process(rname, rexe)
                is_soft_only = bool(sigs) and all(
                    any(s.startswith(pref) for pref in soft_only_signal_prefixes) for s in sigs
                )
                if (run_v2 and ((is_browser_ep and not has_hard) or (is_soft_only and not has_hard))) or (is_gaming_or_jit_ep and not has_hard):
                    ep_to_delete.append(ep_id)
                    self._episodes.pop(ep_id, None)

            if ep_to_delete:
                self._hash_to_episode = {
                    str(ep["file_sha256"]): str(ep["episode_id"])
                    for ep in self._episodes.values()
                    if ep.get("file_sha256") and ep.get("label") == "threat"
                }

            self._schema_migration_version = 3

        conn: Optional[sqlite3.Connection] = None
        try:
            conn = self._connect()
            with conn:
                if dna_to_delete:
                    conn.executemany("DELETE FROM entity_dna WHERE entity_key = ?", [(k,) for k in dna_to_delete])
                if ep_to_delete:
                    conn.executemany("DELETE FROM threat_episodes WHERE episode_id = ?", [(eid,) for eid in ep_to_delete])
                conn.execute(
                    "INSERT OR REPLACE INTO brain_meta (meta_key, meta_val) VALUES (?, ?)",
                    ("schema_migration_version", "3"),
                )
        except Exception as exc:
            logger.debug(f"AegisCognitiveBrain v3 migration notice: {exc}")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        self.flush(force=True)
        if dna_to_delete or ep_to_delete:
            logger.info(
                f"AegisCognitiveBrain v3 migration cleaned {len(dna_to_delete)} stale DNA profiles "
                f"and {len(ep_to_delete)} false-positive episodes"
            )

    @staticmethod
    def _safe_json_dict(raw: Any) -> Dict[str, Any]:
        try:
            d = json.loads(raw or "{}")
            return d if isinstance(d, dict) else {}
        except Exception:
            return {}

    @staticmethod
    def _safe_json_list(raw: Any) -> List[Any]:
        try:
            v = json.loads(raw or "[]")
            return v if isinstance(v, list) else []
        except Exception:
            return []

    def _row_to_episode(self, r: sqlite3.Row) -> Dict[str, Any]:
        return {
            "episode_id": str(r["episode_id"]),
            "label": str(r["label"]),
            "confidence": float(r["confidence"] or 0.5),
            "root_name": str(r["root_name"] or ""),
            "root_exe": str(r["root_exe"] or ""),
            "file_sha256": str(r["file_sha256"] or ""),
            "process_chain": str(r["process_chain"] or ""),
            "phases": set(self._safe_json_list(r["phases_json"])),
            "signals": set(self._safe_json_list(r["signals_json"])),
            "motifs": set(self._safe_json_list(r["motifs_json"])),
            "tokens": set(self._safe_json_list(r["tokens_json"])),
            "ports": set(str(x) for x in self._safe_json_list(r["ports_json"])),
            "remote_ips": list(self._safe_json_list(r["remote_ips_json"])),
            "action_taken": str(r["action_taken"] or ""),
            "outcome": str(r["outcome"] or ""),
            "summary": str(r["summary"] or ""),
            "recall_count": int(r["recall_count"] or 0),
            "created_at": float(r["created_at"] or 0.0),
            "last_recalled_at": float(r["last_recalled_at"] or 0.0),
        }

    def flush(self, force: bool = False) -> None:
        """Persists buffered concept weights, DNA profiles, transitions, and policy outcomes."""
        mono_now = time.monotonic()
        with self._lock:
            if not force and (mono_now - self._last_flush_ts) < 8.0:
                return
            dirty_c = list(self._dirty_concepts)
            dirty_d = list(self._dirty_dna)
            dirty_t = list(self._dirty_transitions)
            dirty_a = list(self._dirty_actions)
            dirty_e = list(self._dirty_episodes)
            stats_dirty = self._stats_dirty
            if not (dirty_c or dirty_d or dirty_t or dirty_a or dirty_e or stats_dirty or force):
                return

            concepts_snap = [(k, dict(self._concepts[k])) for k in dirty_c if k in self._concepts]
            dna_snap = [
                (
                    k,
                    {
                        **self._dna_profiles[k],
                        "tools": dict(self._dna_profiles[k].get("tools", {})),
                        "ports": dict(self._dna_profiles[k].get("ports", {})),
                        "phases": dict(self._dna_profiles[k].get("phases", {})),
                        "hours": dict(self._dna_profiles[k].get("hours", {})),
                    },
                )
                for k in dirty_d
                if k in self._dna_profiles
            ]
            trans_snap = [(k, list(self._transitions[k])) for k in dirty_t if k in self._transitions]
            act_snap = [(k, dict(self._action_outcomes[k])) for k in dirty_a if k in self._action_outcomes]
            ep_snap = [
                (
                    k,
                    int(self._episodes[k].get("recall_count", 0)),
                    float(self._episodes[k].get("last_recalled_at", 0.0)),
                )
                for k in dirty_e
                if k in self._episodes
            ]
            meta_snap = {
                "total_assessments": str(self._total_assessments),
                "total_recalls": str(self._total_recalls),
                "total_threat_learns": str(self._total_threat_learns),
                "total_safe_learns": str(self._total_safe_learns),
                "total_feedback_rewards": str(self._total_feedback_rewards),
                "schema_migration_version": str(self._schema_migration_version),
            }

            self._dirty_concepts.clear()
            self._dirty_dna.clear()
            self._dirty_transitions.clear()
            self._dirty_actions.clear()
            self._dirty_episodes.clear()
            self._stats_dirty = False
            self._last_flush_ts = mono_now

        conn: Optional[sqlite3.Connection] = None
        try:
            conn = self._connect()
            with conn:
                if concepts_snap:
                    conn.executemany(
                        """
                        INSERT INTO threat_concepts (feature_key, threat_w, safe_w, hit_count, last_seen, source)
                        VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(feature_key) DO UPDATE SET
                            threat_w=excluded.threat_w,
                            safe_w=excluded.safe_w,
                            hit_count=excluded.hit_count,
                            last_seen=excluded.last_seen,
                            source=excluded.source
                        """,
                        [
                            (
                                k,
                                float(v["threat_w"]),
                                float(v["safe_w"]),
                                int(v["hit_count"]),
                                float(v["last_seen"]),
                                str(v["source"]),
                            )
                            for k, v in concepts_snap
                        ],
                    )
                if dna_snap:
                    conn.executemany(
                        """
                        INSERT INTO entity_dna (
                            entity_key, display_name, sample_count, clean_streak, threat_hits,
                            spawn_mean, spawn_m2, ent_mean, ent_m2, len_mean, len_m2, net_mean, net_m2,
                            tools_json, ports_json, phases_json, hours_json, last_seen
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(entity_key) DO UPDATE SET
                            display_name=excluded.display_name,
                            sample_count=excluded.sample_count,
                            clean_streak=excluded.clean_streak,
                            threat_hits=excluded.threat_hits,
                            spawn_mean=excluded.spawn_mean,
                            spawn_m2=excluded.spawn_m2,
                            ent_mean=excluded.ent_mean,
                            ent_m2=excluded.ent_m2,
                            len_mean=excluded.len_mean,
                            len_m2=excluded.len_m2,
                            net_mean=excluded.net_mean,
                            net_m2=excluded.net_m2,
                            tools_json=excluded.tools_json,
                            ports_json=excluded.ports_json,
                            phases_json=excluded.phases_json,
                            hours_json=excluded.hours_json,
                            last_seen=excluded.last_seen
                        """,
                        [
                            (
                                k,
                                str(d["display_name"]),
                                int(d["sample_count"]),
                                int(d["clean_streak"]),
                                int(d["threat_hits"]),
                                float(d["spawn_mean"]),
                                float(d["spawn_m2"]),
                                float(d["ent_mean"]),
                                float(d["ent_m2"]),
                                float(d["len_mean"]),
                                float(d["len_m2"]),
                                float(d["net_mean"]),
                                float(d["net_m2"]),
                                json.dumps(d.get("tools", {})),
                                json.dumps(d.get("ports", {})),
                                json.dumps(d.get("phases", {})),
                                json.dumps(d.get("hours", {})),
                                float(d["last_seen"]),
                            )
                            for k, d in dna_snap
                        ],
                    )
                if trans_snap:
                    conn.executemany(
                        """
                        INSERT INTO causal_transitions (from_phase, to_phase, total_count, threat_count)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(from_phase, to_phase) DO UPDATE SET
                            total_count=excluded.total_count,
                            threat_count=excluded.threat_count
                        """,
                        [(fp, tp, float(vals[0]), float(vals[1])) for (fp, tp), vals in trans_snap],
                    )
                if act_snap:
                    conn.executemany(
                        """
                        INSERT INTO action_outcomes (context_key, action_name, successes, overrides, avg_reward, total_count, last_updated)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(context_key, action_name) DO UPDATE SET
                            successes=excluded.successes,
                            overrides=excluded.overrides,
                            avg_reward=excluded.avg_reward,
                            total_count=excluded.total_count,
                            last_updated=excluded.last_updated
                        """,
                        [
                            (
                                ck,
                                ak,
                                float(v["successes"]),
                                float(v["overrides"]),
                                float(v["avg_reward"]),
                                int(v["total_count"]),
                                float(v["last_updated"]),
                            )
                            for (ck, ak), v in act_snap
                        ],
                    )
                if ep_snap:
                    conn.executemany(
                        "UPDATE threat_episodes SET recall_count = ?, last_recalled_at = ? WHERE episode_id = ?",
                        [(rc, lra, eid) for eid, rc, lra in ep_snap],
                    )
                conn.executemany(
                    "INSERT OR REPLACE INTO brain_meta (meta_key, meta_val) VALUES (?, ?)",
                    list(meta_snap.items()),
                )
        except Exception as exc:
            # Restore dirty keys so failed writes retry on next flush instead of being silently lost
            with self._lock:
                self._dirty_concepts.update(dirty_c)
                self._dirty_dna.update(dirty_d)
                self._dirty_transitions.update(dirty_t)
                self._dirty_actions.update(dirty_a)
                self._dirty_episodes.update(dirty_e)
                if stats_dirty:
                    self._stats_dirty = True
            logger.debug(f"AegisCognitiveBrain flush notice: {exc}")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def clear_all_memory(self, keep_priors: bool = True) -> None:
        """Clears learned brain knowledge (DNA, episodes, transitions, outcomes, concepts)."""
        with self._lock:
            self._concepts.clear()
            self._dirty_concepts.clear()
            self._dna_profiles.clear()
            self._dirty_dna.clear()
            self._episodes.clear()
            self._hash_to_episode.clear()
            self._dirty_episodes.clear()
            self._stats_dirty = False
            self._transitions.clear()
            self._dirty_transitions.clear()
            self._action_outcomes.clear()
            self._dirty_actions.clear()
            self._script_cache.clear()
            self._total_assessments = 0
            self._total_recalls = 0
            self._total_threat_learns = 0
            self._total_safe_learns = 0
            self._total_feedback_rewards = 0
            self._schema_migration_version = 3

        conn: Optional[sqlite3.Connection] = None
        try:
            conn = self._connect()
            with conn:
                for tbl in (
                    "threat_concepts",
                    "entity_dna",
                    "threat_episodes",
                    "causal_transitions",
                    "action_outcomes",
                    "brain_meta",
                ):
                    conn.execute(f"DELETE FROM {tbl}")
        except Exception as exc:
            logger.debug(f"AegisCognitiveBrain clear notice: {exc}")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        if keep_priors:
            self._seed_priors_if_needed()

    def export_knowledge(self) -> Dict[str, Any]:
        """Flushes pending writes and exports all persistent brain memory tables."""
        self.flush(force=True)
        conn: Optional[sqlite3.Connection] = None
        data: Dict[str, Any] = {
            "threat_concepts": [],
            "entity_dna": [],
            "threat_episodes": [],
            "causal_transitions": [],
            "action_outcomes": [],
            "brain_meta": {},
        }
        try:
            conn = self._connect()
            data["threat_concepts"] = [dict(r) for r in conn.execute("SELECT * FROM threat_concepts").fetchall()]
            data["entity_dna"] = [dict(r) for r in conn.execute("SELECT * FROM entity_dna").fetchall()]
            data["threat_episodes"] = [dict(r) for r in conn.execute("SELECT * FROM threat_episodes").fetchall()]
            data["causal_transitions"] = [dict(r) for r in conn.execute("SELECT * FROM causal_transitions").fetchall()]
            data["action_outcomes"] = [dict(r) for r in conn.execute("SELECT * FROM action_outcomes").fetchall()]
            data["brain_meta"] = {
                str(r["meta_key"]): str(r["meta_val"])
                for r in conn.execute("SELECT meta_key, meta_val FROM brain_meta").fetchall()
            }
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        return data

    def import_knowledge(self, bundle: Dict[str, Any], *, merge: bool = True) -> Dict[str, int]:
        """
        Imports persistent brain memory tables from an exported knowledge dict.
        In merge mode (default), merges idempotently without double-counting duplicates.
        In replace mode, replaces learned memory with the bundle contents (keeping built-in priors).
        """
        if not isinstance(bundle, dict):
            raise ValueError("Brain knowledge payload must be a JSON object.")

        def _fnum(val: Any, default: float = 0.0, *, min_val: Optional[float] = None) -> float:
            try:
                f = float(val)
                if not math.isfinite(f):
                    return default
            except (TypeError, ValueError):
                return default
            if min_val is not None and f < min_val:
                return min_val
            return f

        def _inum(val: Any, default: int = 0, *, min_val: int = 0) -> int:
            try:
                i = int(val)
            except (TypeError, ValueError):
                return default
            return max(min_val, i)

        def _jdict_str(val: Any) -> str:
            if isinstance(val, dict):
                return json.dumps(val, ensure_ascii=False)
            if isinstance(val, str):
                try:
                    parsed = json.loads(val)
                    if isinstance(parsed, dict):
                        return json.dumps(parsed, ensure_ascii=False)
                except Exception:
                    pass
            return "{}"

        def _jlist_str(val: Any) -> str:
            if isinstance(val, list):
                return json.dumps(val, ensure_ascii=False)
            if isinstance(val, str):
                try:
                    parsed = json.loads(val)
                    if isinstance(parsed, list):
                        return json.dumps(parsed, ensure_ascii=False)
                except Exception:
                    pass
            return "[]"

        self.flush(force=True)
        counts = {
            "threat_concepts": 0,
            "entity_dna": 0,
            "threat_episodes": 0,
            "causal_transitions": 0,
            "action_outcomes": 0,
        }

        conn: Optional[sqlite3.Connection] = None
        try:
            conn = self._connect()
            with conn:
                if not merge:
                    for tbl in (
                        "threat_concepts",
                        "entity_dna",
                        "threat_episodes",
                        "causal_transitions",
                        "action_outcomes",
                        "brain_meta",
                    ):
                        conn.execute(f"DELETE FROM {tbl}")

                # 1. Threat / safe concepts (idempotent merge keeps max weights/hits/last_seen)
                for row in bundle.get("threat_concepts") or []:
                    if not isinstance(row, dict):
                        continue
                    fkey = str(row.get("feature_key") or "").strip()
                    if not fkey:
                        continue
                    tw = _fnum(row.get("threat_w"), 0.0, min_val=0.0)
                    sw = _fnum(row.get("safe_w"), 0.0, min_val=0.0)
                    hits = _inum(row.get("hit_count"), 0, min_val=0)
                    ls = _fnum(row.get("last_seen"), 0.0, min_val=0.0)
                    src = str(row.get("source") or "learned")[:40]
                    if merge:
                        conn.execute(
                            """
                            INSERT INTO threat_concepts (feature_key, threat_w, safe_w, hit_count, last_seen, source)
                            VALUES (?, ?, ?, ?, ?, ?)
                            ON CONFLICT(feature_key) DO UPDATE SET
                                threat_w = MAX(threat_concepts.threat_w, excluded.threat_w),
                                safe_w = MAX(threat_concepts.safe_w, excluded.safe_w),
                                hit_count = MAX(threat_concepts.hit_count, excluded.hit_count),
                                last_seen = MAX(threat_concepts.last_seen, excluded.last_seen),
                                source = CASE
                                    WHEN excluded.source IN (
                                        'learned', 'consolidated', 'feedback', 'user_confirmed',
                                        'user_trained_safe', 'av_confirmed', 'consolidated_pattern',
                                        'auto_corroborated', 'contained'
                                    )
                                         AND threat_concepts.source = 'prior' THEN excluded.source
                                    ELSE threat_concepts.source
                                END
                            """,
                            (fkey, tw, sw, hits, ls, src),
                        )
                    else:
                        conn.execute(
                            """
                            INSERT OR REPLACE INTO threat_concepts (feature_key, threat_w, safe_w, hit_count, last_seen, source)
                            VALUES (?, ?, ?, ?, ?, ?)
                            """,
                            (fkey, tw, sw, hits, ls, src),
                        )
                    counts["threat_concepts"] += 1

                # 2. Entity DNA profiles (in merge mode, keep snapshot with higher sample_count or newer last_seen)
                for row in bundle.get("entity_dna") or []:
                    if not isinstance(row, dict):
                        continue
                    ekey = str(row.get("entity_key") or "").strip()
                    if not ekey:
                        continue
                    vals = (
                        ekey,
                        str(row.get("display_name") or ""),
                        _inum(row.get("sample_count"), 0),
                        _inum(row.get("clean_streak"), 0),
                        _inum(row.get("threat_hits"), 0),
                        _fnum(row.get("spawn_mean"), 0.0),
                        _fnum(row.get("spawn_m2"), 0.0, min_val=0.0),
                        _fnum(row.get("ent_mean"), 0.0),
                        _fnum(row.get("ent_m2"), 0.0, min_val=0.0),
                        _fnum(row.get("len_mean"), 0.0),
                        _fnum(row.get("len_m2"), 0.0, min_val=0.0),
                        _fnum(row.get("net_mean"), 0.0),
                        _fnum(row.get("net_m2"), 0.0, min_val=0.0),
                        _jdict_str(row.get("tools_json", row.get("tools"))),
                        _jdict_str(row.get("ports_json", row.get("ports"))),
                        _jdict_str(row.get("phases_json", row.get("phases"))),
                        _jdict_str(row.get("hours_json", row.get("hours"))),
                        _fnum(row.get("last_seen"), 0.0, min_val=0.0),
                    )
                    if merge:
                        cur_r = conn.execute(
                            "SELECT sample_count, last_seen FROM entity_dna WHERE entity_key = ?",
                            (ekey,),
                        ).fetchone()
                        if cur_r is not None:
                            cur_sc = int(cur_r["sample_count"] or 0)
                            cur_ls = float(cur_r["last_seen"] or 0.0)
                            if (vals[2] < cur_sc) or (vals[2] == cur_sc and vals[17] <= cur_ls):
                                continue
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO entity_dna (
                            entity_key, display_name, sample_count, clean_streak, threat_hits,
                            spawn_mean, spawn_m2, ent_mean, ent_m2, len_mean, len_m2, net_mean, net_m2,
                            tools_json, ports_json, phases_json, hours_json, last_seen
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        vals,
                    )
                    counts["entity_dna"] += 1

                # 3. Episodic memory
                for row in bundle.get("threat_episodes") or []:
                    if not isinstance(row, dict):
                        continue
                    eid = str(row.get("episode_id") or "").strip()
                    label = str(row.get("label") or "").strip().lower()
                    if not eid or label not in ("threat", "safe"):
                        continue
                    vals = (
                        eid,
                        label,
                        max(0.0, min(1.0, _fnum(row.get("confidence"), 0.5))),
                        str(row.get("root_name") or ""),
                        str(row.get("root_exe") or ""),
                        str(row.get("file_sha256") or ""),
                        str(row.get("process_chain") or ""),
                        _jlist_str(row.get("phases_json", row.get("phases"))),
                        _jlist_str(row.get("signals_json", row.get("signals"))),
                        _jlist_str(row.get("motifs_json", row.get("motifs"))),
                        _jlist_str(row.get("tokens_json", row.get("tokens"))),
                        _jlist_str(row.get("ports_json", row.get("ports"))),
                        _jlist_str(row.get("remote_ips_json", row.get("remote_ips"))),
                        str(row.get("action_taken") or ""),
                        str(row.get("outcome") or ""),
                        str(row.get("summary") or ""),
                        _inum(row.get("recall_count"), 0),
                        _fnum(row.get("created_at"), 0.0, min_val=0.0),
                        _fnum(row.get("last_recalled_at"), 0.0, min_val=0.0),
                    )
                    if merge:
                        conn.execute(
                            """
                            INSERT INTO threat_episodes (
                                episode_id, label, confidence, root_name, root_exe, file_sha256,
                                process_chain, phases_json, signals_json, motifs_json, tokens_json,
                                ports_json, remote_ips_json, action_taken, outcome, summary,
                                recall_count, created_at, last_recalled_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(episode_id) DO UPDATE SET
                                confidence = MAX(threat_episodes.confidence, excluded.confidence),
                                recall_count = MAX(threat_episodes.recall_count, excluded.recall_count),
                                last_recalled_at = MAX(threat_episodes.last_recalled_at, excluded.last_recalled_at)
                            """,
                            vals,
                        )
                    else:
                        conn.execute(
                            """
                            INSERT OR REPLACE INTO threat_episodes (
                                episode_id, label, confidence, root_name, root_exe, file_sha256,
                                process_chain, phases_json, signals_json, motifs_json, tokens_json,
                                ports_json, remote_ips_json, action_taken, outcome, summary,
                                recall_count, created_at, last_recalled_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            vals,
                        )
                    counts["threat_episodes"] += 1

                # 4. Causal Markov transitions
                for row in bundle.get("causal_transitions") or []:
                    if not isinstance(row, dict):
                        continue
                    fp = str(row.get("from_phase") or "").strip()
                    tp = str(row.get("to_phase") or "").strip()
                    if not fp or not tp:
                        continue
                    tot = _fnum(row.get("total_count"), 0.0, min_val=0.0)
                    thr = _fnum(row.get("threat_count"), 0.0, min_val=0.0)
                    if merge:
                        conn.execute(
                            """
                            INSERT INTO causal_transitions (from_phase, to_phase, total_count, threat_count)
                            VALUES (?, ?, ?, ?)
                            ON CONFLICT(from_phase, to_phase) DO UPDATE SET
                                total_count = MAX(causal_transitions.total_count, excluded.total_count),
                                threat_count = MAX(causal_transitions.threat_count, excluded.threat_count)
                            """,
                            (fp, tp, tot, thr),
                        )
                    else:
                        conn.execute(
                            "INSERT OR REPLACE INTO causal_transitions (from_phase, to_phase, total_count, threat_count) VALUES (?, ?, ?, ?)",
                            (fp, tp, tot, thr),
                        )
                    counts["causal_transitions"] += 1

                # 5. RL action outcomes
                for row in bundle.get("action_outcomes") or []:
                    if not isinstance(row, dict):
                        continue
                    ck = str(row.get("context_key") or "").strip()
                    an = str(row.get("action_name") or "").strip()
                    if not ck or not an:
                        continue
                    succ = _fnum(row.get("successes"), 0.0, min_val=0.0)
                    ovr = _fnum(row.get("overrides"), 0.0, min_val=0.0)
                    rew = _fnum(row.get("avg_reward"), 0.0)
                    cnt = _inum(row.get("total_count"), 0)
                    lu = _fnum(row.get("last_updated"), 0.0, min_val=0.0)
                    if merge:
                        cur_a = conn.execute(
                            "SELECT total_count, last_updated FROM action_outcomes WHERE context_key = ? AND action_name = ?",
                            (ck, an),
                        ).fetchone()
                        if cur_a is not None:
                            cur_cnt = int(cur_a["total_count"] or 0)
                            cur_lu = float(cur_a["last_updated"] or 0.0)
                            if (cnt < cur_cnt) or (cnt == cur_cnt and lu <= cur_lu):
                                continue
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO action_outcomes (
                            context_key, action_name, successes, overrides, avg_reward, total_count, last_updated
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (ck, an, succ, ovr, rew, cnt, lu),
                    )
                    counts["action_outcomes"] += 1

                # 6. Brain metadata counters
                meta_in = bundle.get("brain_meta")
                if isinstance(meta_in, dict):
                    numeric_meta = {
                        "total_assessments",
                        "total_recalls",
                        "total_threat_learns",
                        "total_safe_learns",
                        "total_feedback_rewards",
                        "schema_migration_version",
                    }
                    for mk, mv in meta_in.items():
                        mk_s = str(mk).strip()
                        if not mk_s:
                            continue
                        if mk_s in numeric_meta:
                            val_i = _inum(mv, 0)
                            if merge:
                                cur_m = conn.execute(
                                    "SELECT meta_val FROM brain_meta WHERE meta_key = ?",
                                    (mk_s,),
                                ).fetchone()
                                cur_i = _inum(cur_m["meta_val"], 0) if cur_m is not None else 0
                                val_i = max(cur_i, val_i)
                            conn.execute(
                                "INSERT OR REPLACE INTO brain_meta (meta_key, meta_val) VALUES (?, ?)",
                                (mk_s, str(val_i)),
                            )
                        elif not merge:
                            conn.execute(
                                "INSERT OR REPLACE INTO brain_meta (meta_key, meta_val) VALUES (?, ?)",
                                (mk_s, str(mv)),
                            )
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

        with self._lock:
            self._concepts.clear()
            self._dirty_concepts.clear()
            self._dna_profiles.clear()
            self._dirty_dna.clear()
            self._episodes.clear()
            self._hash_to_episode.clear()
            self._dirty_episodes.clear()
            self._transitions.clear()
            self._dirty_transitions.clear()
            self._action_outcomes.clear()
            self._dirty_actions.clear()
            self._script_cache.clear()
            self._stats_dirty = False
        self._load_all_memory()
        self._seed_priors_if_needed()
        return counts

    # ── Script Content Inspection ────────────────────────────────────

    def inspect_script_content(self, script_path: str) -> Optional[ScriptInspectionResult]:
        """Safely reads & analyzes an invoked script file with (mtime_ns, size) caching."""
        cleaned = (script_path or "").strip().strip('"')
        if not cleaned:
            return None
        low = cleaned.lower()
        if not any(low.endswith(ext) for ext in _SCRIPT_INSPECT_EXTS):
            return None
        try:
            p = Path(cleaned)
            if not p.is_file():
                return None
            st = p.stat()
            if st.st_size <= 0 or st.st_size > 262144:
                return None
            sig = (int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            return None

        norm_key = os.path.normcase(os.path.normpath(cleaned))
        with self._lock:
            cached = self._script_cache.get(norm_key)
            if cached and cached[0] == sig[0] and cached[1] == sig[1]:
                self._script_cache.move_to_end(norm_key)
                return cached[2]

        try:
            with open(p, "rb") as fh:
                if st.st_size > 131072:
                    # Inspect head + tail slices so appended padding cannot hide trailing payloads
                    raw = fh.read(65536)
                    fh.seek(max(65536, st.st_size - 65536))
                    raw += b"\n" + fh.read(65536)
                else:
                    raw = fh.read(131072)
            text = raw.decode("utf-8", errors="replace")
        except OSError:
            return None

        text_low = text.lower()
        ent = _shannon_entropy(text[:16384])
        lines = text.splitlines()
        motifs: List[str] = []
        risk = 0.0

        for marker, motif_tag, weight in _SCRIPT_THREAT_RULES:
            if marker in text_low:
                if motif_tag not in motifs:
                    motifs.append(motif_tag)
                risk += weight

        # Obfuscation heuristics: excessive backticks/carets, chr()/map(chr)/[char] joins, or giant encoded literals
        obf_chars = text.count("^") + text.count("`")
        if len(text) > 120 and (obf_chars / float(len(text))) >= 0.035 and obf_chars >= 12:
            motifs.append("obfuscated_script")
            risk += 0.55
        if (
            text_low.count("chr(") >= 8
            or "map(chr" in text_low
            or len(re.findall(r"\[char\]\s*\d{2,3}", text_low)) >= 4
            or text_low.count("fromcharcode") >= 3
        ):
            if "obfuscated_script" not in motifs:
                motifs.append("obfuscated_script")
            risk += 0.55
        if _HEX_ESCAPE_RE.search(text):
            motifs.append("hex_encoded_payload")
            risk += 0.45

        text_head = text[:32768]
        high_ent_blobs = [
            m.group(0)
            for m in _LONG_TOKEN_RE.finditer(text_head)
            if _shannon_entropy(m.group(0)) >= 4.65
            and "/" not in m.group(0)[:20]
            and not _is_benign_url_or_flag_span(text_head, m.start(), m.end())
        ]
        if high_ent_blobs:
            motifs.append("high_entropy_blob")
            risk += 0.50

        if ent >= 5.35 and len(text) >= 200:
            motifs.append("high_script_entropy")
            risk += 0.35

        urls = list(dict.fromkeys(_URL_RE.findall(text[:32768])))[:6]
        if urls and any(m in motifs for m in ("script_ctypes_win32", "dynamic_code_eval", "base64_decode_exec", "download_cradle")):
            motifs.append("remote_url_in_cli")
            risk += 0.25

        # AST inspection for Python scripts: detects dynamic __import__/eval/exec/getattr obfuscation
        if low.endswith((".py", ".pyw")):
            try:
                tree = ast.parse(text[:65536])
                dyn_calls = 0
                has_ctypes = False
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for al in node.names:
                            if al.name.startswith("ctypes"):
                                has_ctypes = True
                    elif isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("ctypes"):
                        has_ctypes = True
                    elif isinstance(node, ast.Call):
                        fn = node.func
                        if isinstance(fn, ast.Name) and fn.id in ("eval", "exec", "compile", "__import__"):
                            dyn_calls += 1
                        elif isinstance(fn, ast.Attribute) and fn.attr in ("b64decode", "from_buffer", "memmove"):
                            dyn_calls += 1
                if dyn_calls >= 2:
                    if "dynamic_code_eval" not in motifs:
                        motifs.append("dynamic_code_eval")
                    risk += 0.35
                if has_ctypes and dyn_calls >= 1:
                    if "script_ctypes_win32" not in motifs:
                        motifs.append("script_ctypes_win32")
                    risk += 0.30
            except SyntaxError:
                pass

        # Extract informative tokens for concept learning
        tok_counts = Counter(
            t for t in _WORD_TOKEN_RE.findall(text_low[:16384])
            if t not in _BOILERPLATE_STOPWORDS and 3 <= len(t) <= 42
        )
        top_tokens = [t for t, _ in tok_counts.most_common(18)]

        summary = ""
        if motifs:
            summary = f"Script '{p.name}' ({len(lines)}L, H={ent:.2f}) motifs={','.join(motifs[:5])}"

        res = ScriptInspectionResult(
            script_path=str(p),
            entropy=round(ent, 3),
            line_count=len(lines),
            byte_size=len(raw),
            motifs=list(dict.fromkeys(motifs)),
            tokens=top_tokens,
            urls=urls,
            risk_score=min(1.5, round(risk, 3)),
            summary=summary,
        )

        with self._lock:
            while len(self._script_cache) >= 512:
                self._script_cache.popitem(last=False)
            self._script_cache[norm_key] = (sig[0], sig[1], res)
            self._script_cache.move_to_end(norm_key)
        return res

    # ── Feature Extraction ───────────────────────────────────────────

    def extract_features(
        self,
        *,
        process_name: str = "",
        parent_name: str = "",
        root_name: str = "",
        exe_path: str = "",
        cmdline: Sequence[str] = (),
        signals: Sequence[Tuple[str, str, float]] = (),  # (signal_type, phase, weight)
        motifs_extra: Iterable[str] = (),
        remote_ports: Iterable[int] = (),
        is_signed: bool = False,
        is_staging: bool = False,
        is_dev_tool: bool = False,
        is_browser: bool = False,
        has_valid_signature: Optional[bool] = None,
        script_result: Optional[ScriptInspectionResult] = None,
    ) -> Tuple[List[str], List[str], List[str]]:
        """
        Extracts normalized feature keys, human-readable motifs, and clean tokens
        for Bayesian scoring, episodic similarity, and DNA profiling.
        """
        features: List[str] = []
        motifs: List[str] = []
        tokens: List[str] = []

        p_low = (process_name or "").strip().lower()
        r_low = (root_name or "").strip().lower()
        par_low = (parent_name or "").strip().lower()
        cmd_str = " ".join(str(a) for a in (cmdline or ()))
        canon_cmd, decoded_cli_chunks, was_cli_obf = _deobfuscate_command_line(cmd_str)
        effective_cmd = f"{canon_cmd} {' '.join(decoded_cli_chunks)}".strip() if decoded_cli_chunks else canon_cmd
        cmd_low = effective_cmd.lower()

        def _add_motif(m: str) -> None:
            if m and m not in motifs:
                motifs.append(m)
                fk = f"motif:{m}"
                if fk not in features:
                    features.append(fk)

        def _add_feat(fk: str) -> None:
            if fk and fk not in features:
                features.append(fk)

        # 1. Execution & Lineage features
        if is_browser:
            _add_motif("verified_browser")
        if is_staging:
            _add_motif("staging_dir_exec")
        if is_signed and not is_staging:
            _add_motif("signed_non_staging")
        elif is_staging and has_valid_signature is True:
            _add_motif("valid_signature_in_staging")
        elif exe_path and not is_signed and has_valid_signature is not True:
            _add_motif("untrusted_unsigned")
        if is_dev_tool:
            _add_motif("known_dev_tool")

        if par_low and p_low and par_low != p_low:
            _add_feat(f"chain:{par_low}->{p_low}")
            p_cls = _LINEAGE_CLASSES.get(par_low)
            c_cls = _LINEAGE_CLASSES.get(p_low)
            if p_cls and c_cls and p_cls != c_cls:
                _add_feat(f"chain:class:{p_cls}->class:{c_cls}")
        if r_low and p_low and r_low != p_low:
            _add_feat(f"chain:{r_low}->{p_low}")
            r_cls = _LINEAGE_CLASSES.get(r_low)
            c_cls = _LINEAGE_CLASSES.get(p_low)
            if r_cls and c_cls and r_cls != c_cls:
                _add_feat(f"chain:class:{r_cls}->class:{c_cls}")

        # 2. Structural command-line motifs & token/bigram features
        if _ENC_FLAG_RE.search(cmd_str):
            _add_motif("encoded_cli_flag")
        if any(f in cmd_low for f in (" -w hidden", "-windowstyle hidden", "create_no_window")) or _MIN_FLAG_RE.search(cmd_low):
            _add_motif("hidden_window_flag")
        if _URL_RE.search(effective_cmd):
            _add_motif("remote_url_in_cli")
        if _HEX_ESCAPE_RE.search(effective_cmd):
            _add_motif("hex_encoded_payload")
        if was_cli_obf or (len(cmd_str) > 60 and (cmd_str.count("^") + cmd_str.count("`")) >= 6):
            _add_motif("obfuscated_script")
        # Scan _SCRIPT_THREAT_RULES on plaintext/deobfuscated CLI as well as decoded Base64 chunks
        if not is_browser and cmd_low:
            for needle, motif, _rw in _SCRIPT_THREAT_RULES:
                if needle in cmd_low:
                    _add_motif(motif)
        if decoded_cli_chunks:
            _add_motif("base64_decode_exec")
            dec_low = " ".join(decoded_cli_chunks).lower()
            for needle, motif, _rw in _SCRIPT_THREAT_RULES:
                if needle in dec_low:
                    _add_motif(motif)
        if any(t in cmd_low for t in (" -m pytest", " -m unittest", " -m ruff", " -m mypy")) and " -c " not in cmd_low:
            _add_motif("dev_test_runner")

        if not is_browser:
            for m in _LONG_TOKEN_RE.finditer(effective_cmd):
                blob = m.group(0)
                if _is_benign_url_or_flag_span(effective_cmd, m.start(), m.end()):
                    continue
                if _shannon_entropy(blob) >= 4.55:
                    _add_motif("high_entropy_blob")
                    break

        raw_words = [
            _canonicalize_token(w)
            for w in _WORD_TOKEN_RE.findall(cmd_low)
            if w not in _BOILERPLATE_STOPWORDS and 3 <= len(w) <= 44
        ]
        # Deduplicate while preserving order, then rank informativeness so late payload tokens aren't dropped
        dedup_toks: List[str] = []
        seen_tok: Set[str] = set()
        for w in raw_words:
            if w not in seen_tok:
                seen_tok.add(w)
                dedup_toks.append(w)

        def _tok_priority(tok: str) -> Tuple[int, float]:
            if any(x in tok for x in ("invoke", "download", "bypass", "virtualalloc", "lsass", "vss", "amsi", "etw", "mimikatz", "sekurlsa", "http", "base64", "frombase64", "iex", "shellcode", "ctypes", "procdump", "comsvcs")):
                return (3, _shannon_entropy(tok))
            if tok.startswith(("-", "/")) or "\\" not in tok:
                return (2, _shannon_entropy(tok))
            return (1, _shannon_entropy(tok))

        if len(dedup_toks) <= 24:
            ordered_toks = dedup_toks
        else:
            # Keep head context + highest-informativeness payload tokens in original order
            head = dedup_toks[:8]
            rest_ranked = sorted(dedup_toks[8:], key=_tok_priority, reverse=True)[:16]
            keep_set = set(head) | set(rest_ranked)
            ordered_toks = [t for t in dedup_toks if t in keep_set]
        tokens.extend(ordered_toks)
        tok_emit = sorted(ordered_toks, key=_tok_priority, reverse=True)[:16]
        for t in tok_emit:
            _add_feat(f"tok:{t}")
        # Emit bigrams from both head and tail so late payload bigrams are represented
        pair_indices = list(range(max(0, len(ordered_toks) - 1)))
        if len(pair_indices) > 12:
            pair_indices = pair_indices[:6] + pair_indices[-6:]
        for i in pair_indices:
            _add_feat(f"ng2:{ordered_toks[i]}|{ordered_toks[i + 1]}")

        # 3. Script inspection motifs & top tokens
        if script_result is not None:
            for sm in script_result.motifs:
                _add_motif(sm)
            for st in script_result.tokens[:10]:
                if st not in tokens:
                    tokens.append(st)
                _add_feat(f"tok:{st}")

        # 4. Signals & phase transitions
        seen_phases: List[str] = []
        for sig_type, phase, _w in signals:
            _add_feat(f"sig:{sig_type}")
            if phase and (not seen_phases or seen_phases[-1] != phase):
                seen_phases.append(phase)
            st_low = sig_type.lower()
            if "indirectsyscall" in st_low:
                _add_motif("indirect_syscall")
            elif "unbackedexec" in st_low or "ghostgate" in st_low:
                _add_motif("unbacked_memory_exec")
            elif "honeytoken" in st_low:
                _add_motif("honeytoken_hit")
            elif "canaryreplay" in st_low or "canarytokenreplay" in st_low:
                _add_motif("canary_replay")
            elif "phantom" in st_low:
                _add_motif("phantom_decoy_hit")
            elif "amsi" in st_low or "etwbypass" in st_low or "etwpatch" in st_low or "etwevent" in st_low or ".etw" in st_low or "etw_" in st_low or st_low.startswith("etw"):
                _add_motif("amsi_or_etw_bypass")
            elif "shadowcopy" in st_low or "backupcatalog" in st_low:
                _add_motif("shadow_copy_tamper")
            elif "lsass" in st_low or "comsvcs" in st_low or "samhive" in st_low or "securityhive" in st_low or "ntds" in st_low:
                _add_motif("lsass_or_sam_access")
            elif "defender" in st_low or "eventlog" in st_low or "suiteservice" in st_low:
                _add_motif("defense_tamper")
            elif "credential" in st_low:
                _add_motif("credential_path_touch")
            elif "toolloopburst" in st_low:
                _add_motif("tool_loop_burst")
            elif "payloadmutationloop" in st_low:
                _add_motif("payload_mutation_loop")
            elif "highentropyencoded" in st_low:
                _add_motif("high_entropy_blob")
            elif "base64" in st_low or "encodedcommand" in st_low or "pythonencoded" in st_low or "nodeencoded" in st_low:
                _add_motif("base64_decode_exec")
            elif "dynamiccodeeval" in st_low or "dynamiccompile" in st_low or "remotehta" in st_low or "rundllscript" in st_low:
                _add_motif("dynamic_code_eval")
            elif "downloadcradle" in st_low:
                _add_motif("download_cradle")
            elif "lateralportprobe" in st_low:
                _add_motif("lateral_port_probe")
            elif "highfanoutsweep" in st_low:
                _add_motif("high_fanout_sweep")
            elif "causalexfilbridge" in st_low:
                _add_motif("wan_exfil_bridge")
            elif "chronovault" in st_low:
                _add_motif("ransom_entropy_spike")
            elif "beacon" in st_low:
                _add_motif("periodic_c2_beacon")
            elif "macrololbin" in st_low or "office." in st_low:
                _add_motif("office_spawns_shell")
            elif st_low.startswith("av.") or "malware" in st_low or "yara" in st_low:
                _add_motif("file_hash_malware")
            elif "exploit." in st_low or "hollowing" in st_low or "injection" in st_low:
                _add_motif("process_exploit")
            elif "selfdefense" in st_low:
                _add_motif("control_plane_probe")
            elif "integrity" in st_low:
                _add_motif("integrity_tamper")

        for extra_m in motifs_extra:
            _add_motif(str(extra_m))

        # Only form compound mpair: features from non-generic behavioral motifs (prevents staging+unsigned poisoning)
        distinct_ms = sorted({m for m in motifs if m not in _GENERIC_CONTEXT_MOTIFS})[:10]
        if len(distinct_ms) >= 2:
            for i in range(len(distinct_ms)):
                for j in range(i + 1, len(distinct_ms)):
                    _add_feat(f"mpair:{distinct_ms[i]}|{distinct_ms[j]}")

        for i in range(len(seen_phases) - 1):
            if seen_phases[i] != seen_phases[i + 1]:
                _add_feat(f"seq:{seen_phases[i]}->{seen_phases[i + 1]}")

        # 5. Network port buckets
        for pt in remote_ports:
            try:
                p_int = int(pt)
            except (TypeError, ValueError):
                continue
            if p_int in (22, 135, 139, 445, 3389, 5985, 5986):
                _add_feat("net:lateral_port")
            elif p_int in (1337, 4444, 9050, 9051, 14444, 31337):
                _add_feat("net:c2_suspicious_port")
            elif p_int in (80, 443, 53, 8080, 8443):
                _add_feat("net:standard_web")
            elif p_int > 0:
                _add_feat("net:custom_port")

        return features, motifs, tokens

    # ── Online Behavioral DNA (Welford Stats + Drift Detection) ──────

    @staticmethod
    def _welford_update(mean: float, m2: float, count: int, value: float) -> Tuple[float, float]:
        new_count = count + 1
        delta = value - mean
        new_mean = mean + delta / float(new_count)
        delta2 = value - new_mean
        new_m2 = m2 + delta * delta2
        return new_mean, new_m2

    @staticmethod
    def _welford_z(mean: float, m2: float, count: int, value: float, min_std: float = 0.5) -> float:
        if count < 5:
            return 0.0
        var = max(0.0, m2 / float(max(1, count - 1)))
        std = max(min_std, math.sqrt(var))
        return max(0.0, (value - mean) / std)

    def observe_entity_dna(
        self,
        *,
        entity_key: str,
        display_name: str,
        spawn_rate: float = 0.0,
        cmd_entropy: float = 0.0,
        cmd_len: float = 0.0,
        net_ep_count: float = 0.0,
        tools: Iterable[str] = (),
        ports: Iterable[int] = (),
        phases: Iterable[str] = (),
        is_clean: bool = True,
        learn_update: bool = True,
        is_browser: bool = False,
    ) -> Tuple[float, List[str]]:
        """
        Evaluates behavioral drift against learned DNA for `entity_key`, and optionally
        updates Welford running mean/variance and histograms if `learn_update` is True.
        Returns (max_anomaly_z, list_of_drift_reasons).
        """
        if not entity_key:
            return 0.0, []
        if is_browser:
            return 0.0, []
        now = time.time()
        hour_str = str(time.localtime(now).tm_hour)

        with self._lock:
            prof = self._dna_profiles.get(entity_key)
            if prof is None:
                if not learn_update:
                    return 0.0, []
                prof = {
                    "entity_key": entity_key,
                    "display_name": display_name or entity_key,
                    "sample_count": 0,
                    "clean_streak": 0,
                    "threat_hits": 0,
                    "spawn_mean": 0.0,
                    "spawn_m2": 0.0,
                    "ent_mean": 0.0,
                    "ent_m2": 0.0,
                    "len_mean": 0.0,
                    "len_m2": 0.0,
                    "net_mean": 0.0,
                    "net_m2": 0.0,
                    "tools": {},
                    "ports": {},
                    "phases": {},
                    "hours": {},
                    "last_seen": now,
                }
                if len(self._dna_profiles) >= 1500:
                    # Evict least recently seen low-sample profile
                    oldest_k = min(
                        self._dna_profiles.keys(),
                        key=lambda k: (self._dna_profiles[k]["sample_count"], self._dna_profiles[k]["last_seen"]),
                    )
                    self._dna_profiles.pop(oldest_k, None)
                self._dna_profiles[entity_key] = prof

            cnt = int(prof["sample_count"])
            # Reject synthetic zero-variance passive baselines (from older builds) so they cannot trigger z-spikes
            has_synthetic_zero = (
                cnt >= 1
                and float(prof.get("spawn_m2", 0.0)) <= 1e-6
                and float(prof.get("ent_m2", 0.0)) <= 1e-6
                and float(prof.get("len_m2", 0.0)) <= 1e-6
                and float(prof.get("net_m2", 0.0)) <= 1e-6
                and float(prof.get("spawn_mean", 0.0)) == 0.0
                and float(prof.get("net_mean", 0.0)) == 0.0
                and abs(float(prof.get("ent_mean", 0.0)) - 3.4) <= 0.05
            )
            z_scores: List[Tuple[float, str]] = []
            if cnt >= 5 and not has_synthetic_zero:
                z_sp = self._welford_z(prof["spawn_mean"], prof["spawn_m2"], cnt, spawn_rate, min_std=1.5)
                z_en = self._welford_z(prof["ent_mean"], prof["ent_m2"], cnt, cmd_entropy, min_std=0.45)
                z_ln = self._welford_z(prof["len_mean"], prof["len_m2"], cnt, cmd_len, min_std=40.0)
                z_nt = self._welford_z(prof["net_mean"], prof["net_m2"], cnt, net_ep_count, min_std=2.5)
                if z_sp >= 2.8:
                    z_scores.append((z_sp, f"Spawn rate drift +{z_sp:.1f}σ"))
                if z_en >= 2.8:
                    z_scores.append((z_en, f"Cmd entropy drift +{z_en:.1f}σ"))
                if z_ln >= 3.2:
                    z_scores.append((z_ln, f"Payload size drift +{z_ln:.1f}σ"))
                if z_nt >= 3.0:
                    z_scores.append((z_nt, f"Network fanout drift +{z_nt:.1f}σ"))

                known_ports = prof["ports"]
                unseen_risky_ports = [
                    int(pt) for pt in ports
                    if int(pt) > 0 and str(pt) not in known_ports and int(pt) not in (53, 80, 123, 443, 8080, 8443)
                ]
                if known_ports and unseen_risky_ports and cnt >= 8:
                    z_scores.append((2.4, f"Unseen DNA port(s) {unseen_risky_ports[:3]}"))

                # Activate hours_json & tools_json behavioral DNA checks
                known_hours = prof.get("hours") or {}
                total_h = sum(int(v) for v in known_hours.values()) if known_hours else 0
                if cnt >= 15 and total_h >= 15:
                    h_frac = float(known_hours.get(hour_str, 0)) / float(total_h)
                    if h_frac < 0.02:
                        z_scores.append((2.1, f"Off-hours execution ({hour_str}:00)"))

                known_tools = prof.get("tools") or {}
                if cnt >= 10 and known_tools:
                    for tn in tools:
                        tl = str(tn or "").strip().lower()
                        if tl and tl not in known_tools and tl in _HIGH_RISK_DNA_TOOLS:
                            z_scores.append((2.3, f"Unseen DNA tool: {tl}"))
                            break

            max_z = max((z for z, _ in z_scores), default=0.0)
            reasons = [msg for _, msg in sorted(z_scores, key=lambda x: -x[0])[:3]]

            if learn_update:
                # Only update statistical baseline with clean observations so an attacker doesn't
                # slowly poison an app's normal DNA into accepting malicious metrics!
                if is_clean:
                    prof["spawn_mean"], prof["spawn_m2"] = self._welford_update(prof["spawn_mean"], prof["spawn_m2"], cnt, spawn_rate)
                    prof["ent_mean"], prof["ent_m2"] = self._welford_update(prof["ent_mean"], prof["ent_m2"], cnt, cmd_entropy)
                    prof["len_mean"], prof["len_m2"] = self._welford_update(prof["len_mean"], prof["len_m2"], cnt, cmd_len)
                    prof["net_mean"], prof["net_m2"] = self._welford_update(prof["net_mean"], prof["net_m2"], cnt, net_ep_count)
                    prof["sample_count"] = cnt + 1
                    prof["clean_streak"] = int(prof["clean_streak"]) + 1
                    for tn in tools:
                        tl = str(tn or "").strip().lower()
                        if tl:
                            prof["tools"][tl] = int(prof["tools"].get(tl, 0)) + 1
                    for pt in ports:
                        ps = str(pt)
                        prof["ports"][ps] = int(prof["ports"].get(ps, 0)) + 1
                    prof["hours"][hour_str] = int(prof["hours"].get(hour_str, 0)) + 1
                    if len(prof["tools"]) > 64:
                        prof["tools"] = dict(sorted(prof["tools"].items(), key=lambda kv: -kv[1])[:48])
                    if len(prof["ports"]) > 64:
                        prof["ports"] = dict(sorted(prof["ports"].items(), key=lambda kv: -kv[1])[:48])
                else:
                    prof["clean_streak"] = 0
                    prof["threat_hits"] = int(prof["threat_hits"]) + 1
                    for ph in phases:
                        if ph:
                            prof["phases"][ph] = int(prof["phases"].get(ph, 0)) + 1

                prof["display_name"] = display_name or prof["display_name"]
                prof["last_seen"] = now
                self._dirty_dna.add(entity_key)

        return round(max_z, 2), reasons

    # ── Episodic Memory & Similarity Recall ──────────────────────────

    def recall_similar_episodes(
        self,
        *,
        motifs: Iterable[str],
        signals: Iterable[str],
        phases: Iterable[str],
        tokens: Iterable[str],
        process_chain: str = "",
        file_sha256: str = "",
        min_similarity: float = 0.48,
        record_recall: bool = True,
    ) -> Tuple[Optional[Dict[str, Any]], float]:
        """
        Finds the closest stored historical Threat or Safe episode by SHA-256 or
        multi-modal behavioral similarity (read-only when record_recall=False).
        """
        q_motifs = set(motifs)
        q_sigs = set(signals)
        q_phases = set(phases)
        q_toks = set(tokens)
        q_chain = (process_chain or "").lower()

        with self._lock:
            if file_sha256 and file_sha256 in self._hash_to_episode:
                ep = self._episodes.get(self._hash_to_episode[file_sha256])
                if ep is not None:
                    if record_recall:
                        ep["recall_count"] = int(ep["recall_count"]) + 1
                        ep["last_recalled_at"] = time.time()
                        self._total_recalls += 1
                        self._dirty_episodes.add(ep["episode_id"])
                        self._stats_dirty = True
                    return dict(ep), 0.99

            best_ep: Optional[Dict[str, Any]] = None
            best_sim = 0.0

            def _jaccard(a: Set[str], b: Set[str]) -> float:
                if not a or not b:
                    return 0.0
                return len(a & b) / float(len(a | b))

            def _motif_sim(a: Set[str], b: Set[str]) -> Tuple[float, bool]:
                if not a or not b:
                    return 0.0, False
                union = a | b
                inter = a & b
                num = 0.0
                den = 0.0
                has_distinctive = False
                for m in union:
                    w = 0.30 if m in _GENERIC_CONTEXT_MOTIFS else 1.0
                    den += w
                    if m in inter:
                        num += w
                        if m not in _GENERIC_CONTEXT_MOTIFS:
                            has_distinctive = True
                raw_sim = (num / den if den > 0 else 0.0)
                # Prevent generic-only motif cancellation (0.60 / 0.60 = 1.0 false match!)
                if not has_distinctive:
                    raw_sim = min(0.35, raw_sim)
                return raw_sim, has_distinctive

            for ep in self._episodes.values():
                m_sim, has_distinct_m = _motif_sim(q_motifs, ep["motifs"])
                t_sim = _jaccard(q_toks, ep["tokens"])
                s_sim = _jaccard(q_sigs, ep["signals"]) if q_sigs else 0.0
                p_sim = _jaccard(q_phases, ep["phases"]) if q_phases else 0.0
                c_sim = 1.0 if (q_chain and ep["process_chain"] and q_chain == ep["process_chain"].lower()) else 0.0

                non_soft_sig_overlap = any(
                    not s.startswith(("Staging.", "Recon.")) for s in (q_sigs & ep["signals"])
                )
                # Require distinctive motif, >=2 overlapping tokens, or a non-soft signal overlap
                if not has_distinct_m and len(q_toks & ep["tokens"]) < 2 and not non_soft_sig_overlap:
                    continue

                w_sum = 0.0
                score_sum = 0.0
                if q_motifs and ep["motifs"]:
                    w_sum += 0.40
                    score_sum += 0.40 * m_sim
                if q_toks and ep["tokens"]:
                    w_sum += 0.25
                    score_sum += 0.25 * t_sim
                if q_sigs and ep["signals"]:
                    w_sum += 0.22
                    score_sum += 0.22 * s_sim
                if q_phases and ep["phases"]:
                    w_sum += 0.13
                    score_sum += 0.13 * p_sim
                if q_chain and ep["process_chain"]:
                    w_sum += 0.08
                    score_sum += 0.08 * c_sim

                if w_sum <= 0.0:
                    continue
                sim = score_sum / max(0.55, w_sum)
                # Slightly prioritize verified threat / user-confirmed episodes
                if ep["outcome"] in ("user_confirmed", "contained", "av_confirmed", "user_trained_safe"):
                    sim *= 1.06
                sim = min(0.98, sim)
                if sim > best_sim:
                    best_sim = sim
                    best_ep = ep

            if best_ep is not None and best_sim >= min_similarity:
                if record_recall:
                    best_ep["recall_count"] = int(best_ep["recall_count"]) + 1
                    best_ep["last_recalled_at"] = time.time()
                    self._total_recalls += 1
                    self._dirty_episodes.add(best_ep["episode_id"])
                    self._stats_dirty = True
                return dict(best_ep), round(best_sim, 3)

        return None, 0.0

    # ── Causal Kill-Chain Transition Predictor ───────────────────────

    def predict_next_phase(self, active_phases: Sequence[str]) -> Tuple[str, float, float]:
        """
        Given observed phase trajectory, returns:
        (predicted_next_phase, transition_probability, overall_escalation_risk).
        """
        if not active_phases:
            return "", 0.0, 0.0
        cur_phase = active_phases[-1]
        active_set = set(active_phases)

        with self._lock:
            candidates: List[Tuple[str, float, float]] = []
            tot_unvisited = 0.0
            for (fp, tp), counts in self._transitions.items():
                if fp == cur_phase and tp not in active_set:
                    tot_unvisited += max(0.0, float(counts[0]))

            for (fp, tp), counts in self._transitions.items():
                if fp != cur_phase or tp in active_set:
                    continue
                tot_c, thr_c = float(counts[0]), float(counts[1])
                if tot_c <= 0:
                    continue
                # Renormalize strictly over unvisited candidate transitions & clamp severity ratio in [0, 1]
                trans_p = tot_c / max(1e-6, tot_unvisited)
                sev_p = _clamp(thr_c / max(1e-6, tot_c), 0.0, 1.0)
                candidates.append((tp, trans_p, sev_p))

        if not candidates:
            order = {p: i for i, p in enumerate(ALL_PHASES_BRAIN)}
            idx = order.get(cur_phase, 0)
            nxt = ALL_PHASES_BRAIN[min(len(ALL_PHASES_BRAIN) - 1, idx + 1)]
            if nxt in active_set:
                return "", 0.0, min(0.95, 0.20 * len(active_set))
            return nxt, 0.30, min(0.95, 0.22 * len(active_set))

        candidates.sort(key=lambda item: -(item[1] * (0.6 + 0.4 * item[2])))
        best_next, best_prob, best_sev = candidates[0]
        esc_risk = _clamp(
            0.40 * min(1.0, len(active_set) / 4.0) + 0.35 * best_prob + 0.25 * best_sev,
            0.05,
            0.99,
        )
        return best_next, round(best_prob, 2), round(esc_risk, 3)

    # ── Main Cognitive Assessment & Action Recommendation ────────────

    def assess_cluster(
        self,
        *,
        entity_key: str,
        display_name: str,
        process_name: str,
        parent_name: str = "",
        root_name: str = "",
        exe_path: str = "",
        cmdline: Sequence[str] = (),
        signals: Sequence[Tuple[str, str, float]] = (),
        active_phases: Sequence[str] = (),
        convergence_score: float = 0.0,
        remote_ports: Iterable[int] = (),
        remote_ip_count: int = 0,
        spawn_rate: float = 0.0,
        is_signed: bool = False,
        is_staging: bool = False,
        is_dev_tool: bool = False,
        is_protected: bool = False,
        is_shared_interpreter: bool = False,
        is_gaming: bool = False,
        is_browser: bool = False,
        has_valid_signature: Optional[bool] = None,
        has_hard_critical: bool = False,
        has_cross_engine: bool = False,
        training_mode: bool = False,
        auto_contain: bool = True,
        script_target: str = "",
        file_sha256: str = "",
        motifs_extra: Iterable[str] = (),
        can_quarantine_file: bool = False,
    ) -> CognitiveAssessment:
        """
        Synthesizes Bayesian Concept Memory, Behavioral DNA Drift, Episodic Recall,
        Causal Sequence Prediction, and Learned Action Policy into a unified assessment.
        """
        assessment, _ = self._compute_assessment(
            entity_key=entity_key,
            display_name=display_name,
            process_name=process_name,
            parent_name=parent_name,
            root_name=root_name,
            exe_path=exe_path,
            cmdline=cmdline,
            signals=signals,
            active_phases=active_phases,
            convergence_score=convergence_score,
            remote_ports=remote_ports,
            remote_ip_count=remote_ip_count,
            spawn_rate=spawn_rate,
            is_signed=is_signed,
            is_staging=is_staging,
            is_dev_tool=is_dev_tool,
            is_protected=is_protected,
            is_shared_interpreter=is_shared_interpreter,
            is_gaming=is_gaming,
            is_browser=is_browser,
            has_valid_signature=has_valid_signature,
            has_hard_critical=has_hard_critical,
            has_cross_engine=has_cross_engine,
            training_mode=training_mode,
            auto_contain=auto_contain,
            script_target=script_target,
            file_sha256=file_sha256,
            motifs_extra=motifs_extra,
            can_quarantine_file=can_quarantine_file,
            record_metric=True,
        )
        return assessment

    def explain_assessment(
        self,
        *,
        entity_key: str,
        display_name: str,
        process_name: str,
        parent_name: str = "",
        root_name: str = "",
        exe_path: str = "",
        cmdline: Sequence[str] = (),
        signals: Sequence[Tuple[str, str, float]] = (),
        active_phases: Sequence[str] = (),
        convergence_score: float = 0.0,
        remote_ports: Iterable[int] = (),
        remote_ip_count: int = 0,
        spawn_rate: float = 0.0,
        is_signed: bool = False,
        is_staging: bool = False,
        is_dev_tool: bool = False,
        is_protected: bool = False,
        is_shared_interpreter: bool = False,
        is_gaming: bool = False,
        is_browser: bool = False,
        has_valid_signature: Optional[bool] = None,
        has_hard_critical: bool = False,
        has_cross_engine: bool = False,
        training_mode: bool = False,
        auto_contain: bool = True,
        script_target: str = "",
        file_sha256: str = "",
        motifs_extra: Iterable[str] = (),
        can_quarantine_file: bool = False,
    ) -> Dict[str, Any]:
        """
        Read-only cognitive explanation & counterfactual evaluation: returns the exact
        Bayesian log-odds waterfall, per-feature contributions, policy context & reward
        bias without mutating counters, DNA profiles, or learning memory.
        """
        assessment, diag = self._compute_assessment(
            entity_key=entity_key,
            display_name=display_name,
            process_name=process_name,
            parent_name=parent_name,
            root_name=root_name,
            exe_path=exe_path,
            cmdline=cmdline,
            signals=signals,
            active_phases=active_phases,
            convergence_score=convergence_score,
            remote_ports=remote_ports,
            remote_ip_count=remote_ip_count,
            spawn_rate=spawn_rate,
            is_signed=is_signed,
            is_staging=is_staging,
            is_dev_tool=is_dev_tool,
            is_protected=is_protected,
            is_shared_interpreter=is_shared_interpreter,
            is_gaming=is_gaming,
            is_browser=is_browser,
            has_valid_signature=has_valid_signature,
            has_hard_critical=has_hard_critical,
            has_cross_engine=has_cross_engine,
            training_mode=training_mode,
            auto_contain=auto_contain,
            script_target=script_target,
            file_sha256=file_sha256,
            motifs_extra=motifs_extra,
            can_quarantine_file=can_quarantine_file,
            record_metric=False,
        )
        out = assessment.to_dict()
        out.update(diag)
        out["feature_keys"] = list(assessment.feature_keys)
        return out

    def _compute_assessment(
        self,
        *,
        entity_key: str,
        display_name: str,
        process_name: str,
        parent_name: str = "",
        root_name: str = "",
        exe_path: str = "",
        cmdline: Sequence[str] = (),
        signals: Sequence[Tuple[str, str, float]] = (),
        active_phases: Sequence[str] = (),
        convergence_score: float = 0.0,
        remote_ports: Iterable[int] = (),
        remote_ip_count: int = 0,
        spawn_rate: float = 0.0,
        is_signed: bool = False,
        is_staging: bool = False,
        is_dev_tool: bool = False,
        is_protected: bool = False,
        is_shared_interpreter: bool = False,
        is_gaming: bool = False,
        is_browser: bool = False,
        has_valid_signature: Optional[bool] = None,
        has_hard_critical: bool = False,
        has_cross_engine: bool = False,
        training_mode: bool = False,
        auto_contain: bool = True,
        script_target: str = "",
        file_sha256: str = "",
        motifs_extra: Iterable[str] = (),
        can_quarantine_file: bool = False,
        record_metric: bool = True,
    ) -> Tuple[CognitiveAssessment, Dict[str, Any]]:
        """
        Core assessment computation shared by live scoring and read-only counterfactual simulation.
        """
        script_res = self.inspect_script_content(script_target) if script_target else None
        cmd_str = " ".join(str(a) for a in (cmdline or ()))
        canon_cmd, decoded_cli_chunks, _was_obf = _deobfuscate_command_line(cmd_str)
        effective_cmd = f"{canon_cmd} {' '.join(decoded_cli_chunks)}".strip() if decoded_cli_chunks else canon_cmd
        cmd_ent = _shannon_entropy(effective_cmd or cmd_str)
        cmd_len = float(len(cmd_str))

        features, motifs, tokens = self.extract_features(
            process_name=process_name,
            parent_name=parent_name,
            root_name=root_name,
            exe_path=exe_path,
            cmdline=cmdline,
            signals=signals,
            motifs_extra=motifs_extra,
            remote_ports=remote_ports,
            is_signed=is_signed,
            is_staging=is_staging,
            is_dev_tool=is_dev_tool,
            is_browser=is_browser,
            has_valid_signature=has_valid_signature,
            script_result=script_res,
        )

        # Evaluate behavioral DNA drift (without updating baseline during active threat scoring)
        dna_z, dna_reasons = self.observe_entity_dna(
            entity_key=entity_key,
            display_name=display_name,
            spawn_rate=spawn_rate,
            cmd_entropy=cmd_ent,
            cmd_len=cmd_len,
            net_ep_count=float(remote_ip_count),
            ports=remote_ports,
            phases=active_phases,
            is_clean=False,
            learn_update=False,
            is_browser=is_browser,
        )

        # Evaluate Episodic Similarity Recall (read-only when record_metric=False so explain_assessment never mutates state)
        proc_chain = f"{root_name}->{process_name}" if root_name else process_name
        recalled_ep, recalled_sim = self.recall_similar_episodes(
            motifs=motifs,
            signals=[s[0] for s in signals],
            phases=active_phases,
            tokens=tokens,
            process_chain=proc_chain,
            file_sha256=file_sha256,
            record_recall=record_metric,
        )

        # Causal Sequence Prediction
        pred_phase, pred_prob, esc_risk = self.predict_next_phase(active_phases)

        # Bayesian Log-Odds Aggregation (bounded per family to prevent single-family domination)
        base_prior_logit = -1.15  # Slight benign prior at rest
        family_contribs: Dict[str, List[Tuple[float, str]]] = {
            "motif": [],
            "mpair": [],
            "tok": [],
            "ng2": [],
            "chain": [],
            "sig": [],
            "seq": [],
            "net": [],
        }
        feature_details: List[Dict[str, Any]] = []

        with self._lock:
            for fk in features:
                rec = self._concepts.get(fk)
                if not rec:
                    if fk in _CLASS_CHAIN_PRIORS:
                        rec = {"threat_w": _CLASS_CHAIN_PRIORS[fk], "safe_w": 0.0, "source": "prior"}
                    else:
                        continue
                tw = float(rec.get("threat_w", 0.0))
                sw = float(rec.get("safe_w", 0.0))
                src = str(rec.get("source", "learned"))
                lo = _concept_log_odds(fk, rec)
                fam = fk.split(":", 1)[0]
                family_contribs.setdefault(fam, []).append((lo, fk))
                feature_details.append({
                    "feature_key": fk,
                    "family": fam,
                    "log_odds": round(lo, 3),
                    "threat_weight": round(tw, 2),
                    "safe_weight": round(sw, 2),
                    "source": src,
                })

            dna_info = self._dna_profiles.get(entity_key)
            dna_samples = int(dna_info["sample_count"]) if dna_info else 0
            dna_clean_streak = int(dna_info["clean_streak"]) if dna_info else 0
            dna_threat_hits = int(dna_info["threat_hits"]) if dna_info else 0

        feature_details.sort(key=lambda d: -abs(d["log_odds"]))

        # Cap contribution per family so 20 benign tokens can't erase an indirect syscall
        total_logit = base_prior_logit
        waterfall: List[Dict[str, Any]] = [{
            "label": "Base Prior",
            "family": "prior",
            "delta": round(base_prior_logit, 3),
            "raw_delta": round(base_prior_logit, 3),
            "capped": False,
        }]
        top_contributors: List[Tuple[float, str]] = []
        family_caps = {
            "motif": 6.5,
            "mpair": 1.4,
            "sig": 4.0,
            "chain": 2.2,
            "seq": 2.5,
            "tok": 2.4,
            "ng2": 2.0,
            "net": 1.6,
        }
        family_labels = {
            "motif": "Motifs",
            "sig": "Signals",
            "chain": "Lineage Chain",
            "seq": "Phase Sequence",
            "tok": "Tokens",
            "ng2": "Bigrams",
            "net": "Network Ports",
            "mpair": "Compound Motifs",
        }
        for fam, items in family_contribs.items():
            if not items:
                continue
            items_sorted = sorted(items, key=lambda x: -abs(x[0]))
            fam_sum = 0.0
            cap = family_caps.get(fam, 2.0)
            for lo, fk in items_sorted:
                fam_sum += lo
                if abs(lo) >= 0.45:
                    top_contributors.append((lo, fk))
            clamped_sum = _clamp(fam_sum, -cap, cap)
            total_logit += clamped_sum
            if abs(clamped_sum) >= 0.01 or abs(fam_sum) >= 0.01:
                waterfall.append({
                    "label": family_labels.get(fam, fam.title()),
                    "family": fam,
                    "delta": round(clamped_sum, 3),
                    "raw_delta": round(fam_sum, 3),
                    "capped": abs(fam_sum - clamped_sum) > 1e-4,
                })

        # Integrate convergence energy, DNA anomaly, and episodic recall
        conv_delta = min(2.8, convergence_score * 1.15)
        total_logit += conv_delta
        if abs(conv_delta) >= 0.01:
            waterfall.append({
                "label": "Convergence Energy",
                "family": "convergence",
                "delta": round(conv_delta, 3),
                "raw_delta": round(convergence_score * 1.15, 3),
                "capped": (convergence_score * 1.15) > 2.8,
            })
        if dna_z >= 2.5:
            dna_boost = min(2.0, (dna_z - 2.0) * 0.55)
            total_logit += dna_boost
            top_contributors.append((dna_boost, f"dna_drift:{dna_z:.1f}σ"))
            waterfall.append({
                "label": f"DNA Drift ({dna_z:.1f}σ)",
                "family": "dna",
                "delta": round(dna_boost, 3),
                "raw_delta": round((dna_z - 2.0) * 0.55, 3),
                "capped": ((dna_z - 2.0) * 0.55) > 2.0,
            })
        if dna_threat_hits > 0:
            recid_boost = min(1.8, 0.55 * dna_threat_hits)
            total_logit += recid_boost
            top_contributors.append((recid_boost, f"entity_prior_threats:{dna_threat_hits}"))
            waterfall.append({
                "label": f"Prior Entity Threats ({dna_threat_hits})",
                "family": "recidivism",
                "delta": round(recid_boost, 3),
                "raw_delta": round(0.55 * dna_threat_hits, 3),
                "capped": (0.55 * dna_threat_hits) > 1.8,
            })

        benign_familiarity = _clamp(dna_clean_streak / 25.0, 0.0, 0.85) if dna_samples >= 5 else 0.0
        if benign_familiarity > 0.2 and not has_hard_critical:
            fam_damp = benign_familiarity * 0.9
            total_logit -= fam_damp
            waterfall.append({
                "label": "Clean Familiarity",
                "family": "familiarity",
                "delta": round(-fam_damp, 3),
                "raw_delta": round(-fam_damp, 3),
                "capped": False,
            })

        recalled_id = ""
        recalled_lbl = ""
        recalled_sum = ""
        if recalled_ep is not None:
            recalled_id = recalled_ep["episode_id"]
            recalled_lbl = recalled_ep["label"]
            recalled_sum = recalled_ep["summary"]
            if recalled_lbl == "threat":
                if not is_browser or has_hard_critical:
                    ep_boost = 1.25 + 1.35 * recalled_sim
                    total_logit += ep_boost
                    top_contributors.append((ep_boost, f"recall_threat:{int(recalled_sim * 100)}%"))
                    waterfall.append({
                        "label": f"Recall Threat ({int(recalled_sim * 100)}%)",
                        "family": "recall",
                        "delta": round(ep_boost, 3),
                        "raw_delta": round(ep_boost, 3),
                        "capped": False,
                    })
            elif recalled_lbl == "safe" and not has_hard_critical:
                ep_damp = 1.35 * recalled_sim
                total_logit -= ep_damp
                benign_familiarity = max(benign_familiarity, recalled_sim * 0.9)
                top_contributors.append((-ep_damp, f"recall_safe:{int(recalled_sim * 100)}%"))
                waterfall.append({
                    "label": f"Recall Safe ({int(recalled_sim * 100)}%)",
                    "family": "recall",
                    "delta": round(-ep_damp, 3),
                    "raw_delta": round(-ep_damp, 3),
                    "capped": False,
                })

        # MITRE ATT&CK tactic breadth bonus (multi-tactic intrusion chains indicate genuine attack)
        mitre_techs: List[str] = []
        mitre_tactics: List[str] = []
        for m in motifs:
            pair_m = _MOTIF_TO_MITRE.get(m)
            if pair_m:
                tid, tac = pair_m
                if tid not in mitre_techs:
                    mitre_techs.append(tid)
                if tac not in mitre_tactics:
                    mitre_tactics.append(tac)
        if len(mitre_tactics) >= 3:
            tac_boost = min(1.2, 0.35 * (len(mitre_tactics) - 1))
            total_logit += tac_boost
            waterfall.append({
                "label": f"MITRE Kill-Chain ({len(mitre_tactics)} Tactics)",
                "family": "mitre",
                "delta": round(tac_boost, 3),
                "raw_delta": round(tac_boost, 3),
                "capped": (0.35 * (len(mitre_tactics) - 1)) > 1.2,
            })

        threat_prob = _sigmoid(total_logit)

        # Build human-readable top reasoning factors
        top_contributors.sort(key=lambda x: -abs(x[0]))
        reasoning: List[str] = []
        for score_d, label_k in top_contributors[:5]:
            sign = "+" if score_d >= 0 else ""
            pretty_k = label_k.replace("motif:", "").replace("sig:", "").replace("tok:", "token:")
            reasoning.append(f"{pretty_k} ({sign}{score_d:.2f})")
        for dr in dna_reasons[:2]:
            if dr not in reasoning:
                reasoning.append(dr)
        if script_res and script_res.summary:
            reasoning.append(script_res.summary)

        recalled_threat_flag = (recalled_lbl == "threat" and recalled_sim >= 0.65)
        ctx_key = self._build_policy_context_key(
            is_signed=is_signed,
            is_staging=is_staging,
            is_shared_interpreter=is_shared_interpreter,
            threat_prob=threat_prob,
            has_hard_critical=has_hard_critical,
            has_cross_engine=has_cross_engine,
            recalled_threat=recalled_threat_flag,
        )
        # Choose graduated action using Policy Learner + Safety Guardrails
        rec_action, act_conf = self._select_graduated_action(
            threat_prob=threat_prob,
            convergence_score=convergence_score,
            active_phase_count=len(active_phases),
            escalation_risk=esc_risk,
            has_hard_critical=has_hard_critical,
            has_cross_engine=has_cross_engine,
            recalled_threat=recalled_threat_flag,
            is_signed=is_signed,
            is_staging=is_staging,
            is_protected=is_protected,
            is_shared_interpreter=is_shared_interpreter,
            is_gaming=is_gaming,
            is_browser=is_browser,
            training_mode=training_mode,
            auto_contain=auto_contain,
            has_remote_ips=(remote_ip_count > 0),
            has_ransom_or_cred=("P3_CREDENTIAL_HARVEST" in active_phases or "motif:ransom_entropy_spike" in features),
            has_deception=("motif:phantom_decoy_hit" in features or "motif:honeytoken_hit" in features),
            can_quarantine_file=can_quarantine_file,
        )

        # Look up RL outcome bias for the actual chosen action (no blind ACTION_SUSPEND_THREAT mismatch)
        policy_bias = 0.0
        with self._lock:
            act_rec = self._action_outcomes.get((ctx_key, rec_action))
            if act_rec and int(act_rec["total_count"]) >= 2:
                policy_bias = _clamp(float(act_rec["avg_reward"]) * 0.08, -0.14, 0.14)
        eff_prob = _clamp(threat_prob + policy_bias, 0.0, 0.999)

        if record_metric:
            with self._lock:
                self._total_assessments += 1
                self._stats_dirty = True

        # Containment confidence separates raw suspicion from sensor corroboration
        corroboration_pts = (
            (0.35 if has_hard_critical else 0.0)
            + (0.30 if has_cross_engine else 0.0)
            + (0.20 if recalled_threat_flag else 0.0)
            + min(0.25, 0.08 * len(mitre_tactics))
            + min(0.20, 0.07 * len(active_phases))
        )
        containment_conf = round(_clamp(0.45 * eff_prob + 0.55 * _clamp(corroboration_pts, 0.0, 1.0), 0.0, 0.99), 3)

        assessment = CognitiveAssessment(
            threat_probability=round(threat_prob, 4),
            benign_familiarity=round(benign_familiarity, 3),
            dna_anomaly_z=dna_z,
            predicted_next_phase=pred_phase,
            predicted_next_prob=pred_prob,
            escalation_risk=esc_risk,
            recalled_episode_id=recalled_id,
            recalled_label=recalled_lbl,
            recalled_similarity=recalled_sim,
            recalled_summary=recalled_sum,
            recommended_action=rec_action,
            action_confidence=act_conf,
            top_factors=reasoning,
            extracted_motifs=motifs,
            feature_keys=features,
            mitre_techniques=mitre_techs,
            mitre_tactics=mitre_tactics,
            containment_confidence=containment_conf,
            decoded_cli_hits=decoded_cli_chunks[:4],
        )
        diag: Dict[str, Any] = {
            "base_prior_logit": round(base_prior_logit, 3),
            "total_logit": round(total_logit, 3),
            "waterfall": waterfall,
            "feature_contributions": feature_details[:40],
            "policy_context_key": ctx_key,
            "policy_bias": round(policy_bias, 3),
            "effective_threat_prob": round(eff_prob, 4),
            "effective_threat_pct": int(round(eff_prob * 100.0)),
            "dna_samples": dna_samples,
            "dna_clean_streak": dna_clean_streak,
            "dna_threat_hits": dna_threat_hits,
            "dna_reasons": list(dna_reasons),
            "cmd_entropy": round(cmd_ent, 2),
            "script_summary": script_res.summary if script_res else "",
            "has_hard_critical": bool(has_hard_critical),
            "active_phases": list(active_phases),
            "convergence_score": round(float(convergence_score), 3),
        }
        return assessment, diag

    def _build_policy_context_key(
        self,
        *,
        is_signed: bool,
        is_staging: bool,
        is_shared_interpreter: bool,
        threat_prob: float,
        has_hard_critical: bool,
        has_cross_engine: bool,
        recalled_threat: bool,
    ) -> str:
        tier = "staging" if is_staging else ("interp" if is_shared_interpreter else ("signed" if is_signed else "unsigned"))
        band = (
            "crit" if threat_prob >= 0.86
            else ("high" if threat_prob >= 0.68 else ("med" if threat_prob >= 0.45 else "low"))
        )
        return f"{tier}|{band}|hc={int(has_hard_critical)}|xe={int(has_cross_engine)}|rc={int(recalled_threat)}"

    def _select_graduated_action(
        self,
        *,
        threat_prob: float,
        convergence_score: float,
        active_phase_count: int,
        escalation_risk: float,
        has_hard_critical: bool,
        has_cross_engine: bool,
        recalled_threat: bool,
        is_signed: bool,
        is_staging: bool,
        is_protected: bool,
        is_shared_interpreter: bool,
        is_gaming: bool,
        training_mode: bool,
        auto_contain: bool,
        has_remote_ips: bool,
        has_ransom_or_cred: bool,
        has_deception: bool,
        can_quarantine_file: bool,
        is_browser: bool = False,
    ) -> Tuple[str, float]:
        if is_protected or is_gaming:
            return ACTION_OBSERVE, 0.90

        ctx_key = self._build_policy_context_key(
            is_signed=is_signed,
            is_staging=is_staging,
            is_shared_interpreter=is_shared_interpreter,
            threat_prob=threat_prob,
            has_hard_critical=has_hard_critical,
            has_cross_engine=has_cross_engine,
            recalled_threat=recalled_threat,
        )

        # Learned multi-action contextual bandit bias (adjusts each action's firing threshold!)
        action_biases: Dict[str, float] = {}
        with self._lock:
            for act_name in ALL_ACTIONS:
                rec_a = self._action_outcomes.get((ctx_key, act_name))
                if rec_a and int(rec_a["total_count"]) >= 2:
                    action_biases[act_name] = _clamp(float(rec_a["avg_reward"]) * 0.08, -0.14, 0.14)

        def _prob_for(act_name: str) -> float:
            return _clamp(threat_prob + action_biases.get(act_name, 0.0), 0.0, 0.999)

        eff_prob = _prob_for(ACTION_SUSPEND_THREAT)

        # Trusted web browsers never trigger automated IP/app firewall blocking or process suspension
        if is_browser:
            if has_deception:
                return ACTION_DECEIVE_TARPIT, round(_prob_for(ACTION_DECEIVE_TARPIT), 2)
            p_di = _prob_for(ACTION_DEEP_INSPECT)
            if has_hard_critical or p_di >= 0.78:
                return ACTION_DEEP_INSPECT, round(p_di, 2)
            return ACTION_OBSERVE, round(1.0 - p_di, 2)

        # Training Mode or Auto-Contain disabled: never execute destructive actions; use smart inspection & deception
        if training_mode or not auto_contain:
            if has_deception:
                return ACTION_DECEIVE_TARPIT, round(_prob_for(ACTION_DECEIVE_TARPIT), 2)
            p_di = _prob_for(ACTION_DEEP_INSPECT)
            if p_di >= 0.50 or has_hard_critical:
                return ACTION_DEEP_INSPECT, round(p_di, 2)
            return ACTION_OBSERVE, round(1.0 - p_di, 2)

        # Active Defense Graduated Escalation Ladder
        signed_app_protected = is_signed and not is_staging and not is_shared_interpreter
        severe_confirmed = (
            (active_phase_count >= 3 and convergence_score >= 0.90)
            or (active_phase_count >= 2 and convergence_score >= 1.15 and has_hard_critical)
            or (convergence_score >= 1.55 and has_hard_critical and (not signed_app_protected or active_phase_count >= 2 or has_cross_engine))
            or (
                eff_prob >= 0.88
                and (
                    (has_hard_critical and (not signed_app_protected or active_phase_count >= 2 or has_cross_engine or has_deception))
                    or ((has_cross_engine or recalled_threat) and (not is_signed or active_phase_count >= 2))
                )
            )
        )

        if severe_confirmed:
            p_q = _prob_for(ACTION_QUARANTINE_ARTIFACT)
            if (
                can_quarantine_file
                and not is_shared_interpreter
                and not is_signed
                and is_staging
                and p_q >= 0.93
                and (has_cross_engine or recalled_threat)
            ):
                return ACTION_QUARANTINE_ARTIFACT, round(p_q, 2)
            return ACTION_SUSPEND_THREAT, round(eff_prob, 2)

        p_net = _prob_for(ACTION_CONSTRAIN_NETWORK)
        if has_remote_ips and (
            (
                p_net >= 0.78
                and (active_phase_count >= 2 or has_hard_critical or has_cross_engine or recalled_threat or convergence_score >= 0.85)
            )
            or (active_phase_count >= 2 and escalation_risk >= 0.76 and convergence_score >= 0.80)
        ):
            return ACTION_CONSTRAIN_NETWORK, round(p_net, 2)

        p_cv = _prob_for(ACTION_PRE_ARM_CHRONOVAULT)
        if has_ransom_or_cred and (p_cv >= 0.58 or escalation_risk >= 0.68):
            return ACTION_PRE_ARM_CHRONOVAULT, round(max(p_cv, escalation_risk), 2)

        p_dec = _prob_for(ACTION_DECEIVE_TARPIT)
        if has_deception and p_dec >= 0.52:
            return ACTION_DECEIVE_TARPIT, round(p_dec, 2)

        p_di = _prob_for(ACTION_DEEP_INSPECT)
        if p_di >= 0.48 or escalation_risk >= 0.62 or has_hard_critical:
            return ACTION_DEEP_INSPECT, round(max(p_di, escalation_risk), 2)

        return ACTION_OBSERVE, round(1.0 - eff_prob, 2)

    # ── Online Learning & Feedback Updates ───────────────────────────

    def learn_from_episode(
        self,
        *,
        episode_id: str,
        label: str,  # "threat" or "safe"
        confidence: float,
        root_name: str,
        root_exe: str = "",
        file_sha256: str = "",
        process_chain: str = "",
        phases: Sequence[str] = (),
        signals: Sequence[str] = (),
        feature_keys: Sequence[str] = (),
        motifs: Sequence[str] = (),
        tokens: Sequence[str] = (),
        ports: Sequence[int] = (),
        remote_ips: Sequence[str] = (),
        action_taken: str = "",
        outcome: str = "",
        summary: str = "",
        learning_rate: float = 1.0,
    ) -> Dict[str, Any]:
        """
        Teaches AegisCognitiveBrain from an episode (confirmed threat, cross-engine detection,
        user verdict, or verified safe application):
        - Updates Bayesian feature weights (`threat_concepts`).
        - Updates causal phase transition counts (`causal_transitions`).
        - Stores distilled episode in SQLite (`threat_episodes`).
        """
        lbl = "threat" if str(label).lower() == "threat" else "safe"
        now = time.time()
        lr = _clamp(float(learning_rate), 0.1, 3.0) * _clamp(float(confidence), 0.2, 1.0)
        unique_phases = []
        for ph in phases:
            if ph and (not unique_phases or unique_phases[-1] != ph):
                unique_phases.append(ph)

        with self._lock:
            # 1. Update deduplicated concept weights (prevents repeated features in one episode double-counting)
            seen_fks: Set[str] = set()
            for fk in feature_keys:
                if not fk or fk in seen_fks:
                    continue
                seen_fks.add(fk)
                # Never teach generic high-severity threat motifs as benign globally
                if lbl == "safe" and fk in _GLOBAL_THREAT_FLOOR_MOTIFS:
                    continue
                # Never let standard DNS/HTTP/HTTPS ports accumulate threat bias
                if lbl == "threat" and fk == "net:standard_web":
                    continue
                rec = self._concepts.get(fk)
                if rec is None:
                    rec = {
                        "threat_w": 0.0,
                        "safe_w": 0.0,
                        "hit_count": 0,
                        "last_seen": now,
                        "source": outcome or "learned",
                    }
                    self._concepts[fk] = rec

                # Weight tokens/ngrams slightly less per hit than structured motifs/chains
                fam = fk.split(":", 1)[0]
                fam_scale = {
                    "motif": 1.0,
                    "mpair": 0.45,
                    "sig": 0.85,
                    "chain": 0.85,
                    "seq": 0.75,
                    "net": 0.65,
                    "ng2": 0.45,
                    "tok": 0.35,
                }.get(fam, 0.5)

                delta = lr * fam_scale
                if lbl == "threat":
                    rec["threat_w"] = min(25.0, float(rec["threat_w"]) + delta)
                else:
                    rec["safe_w"] = min(25.0, float(rec["safe_w"]) + delta)
                rec["hit_count"] = int(rec["hit_count"]) + 1
                rec["last_seen"] = now
                if rec["source"] == "prior" or outcome in ("user_confirmed", "user_trained_safe", "av_confirmed"):
                    rec["source"] = outcome or ("user_confirmed" if lbl == "threat" else "user_trained_safe")
                self._dirty_concepts.add(fk)

            # 2. Update causal phase transitions symmetrically so severity_ratio always stays in [0, 1]
            for i in range(len(unique_phases) - 1):
                fp, tp = unique_phases[i], unique_phases[i + 1]
                if fp == tp:
                    continue
                pair = (fp, tp)
                counts = self._transitions.setdefault(pair, [0.0, 0.0])
                counts[0] += lr
                if lbl == "threat":
                    counts[1] += lr
                self._dirty_transitions.add(pair)

            # 3. Store / update episode record
            ep_obj = {
                "episode_id": episode_id,
                "label": lbl,
                "confidence": round(float(confidence), 3),
                "root_name": root_name,
                "root_exe": root_exe,
                "file_sha256": file_sha256,
                "process_chain": process_chain,
                "phases": set(unique_phases),
                "signals": set(signals),
                "motifs": set(motifs),
                "tokens": set(list(tokens)[:20]),
                "ports": set(str(p) for p in ports),
                "remote_ips": list(remote_ips)[:10],
                "action_taken": action_taken,
                "outcome": outcome,
                "summary": summary or f"{lbl.upper()}: {root_name} ({','.join(motifs[:4])})",
                "recall_count": 0,
                "created_at": now,
                "last_recalled_at": 0.0,
            }
            if len(self._episodes) >= 500 and episode_id not in self._episodes:
                evict_id = min(
                    self._episodes.keys(),
                    key=lambda k: (self._episodes[k]["recall_count"], self._episodes[k]["created_at"]),
                )
                evicted_ep = self._episodes.pop(evict_id, None)
                if evicted_ep and evicted_ep.get("file_sha256"):
                    ev_sha = evicted_ep["file_sha256"]
                    if self._hash_to_episode.get(ev_sha) == evict_id:
                        self._hash_to_episode.pop(ev_sha, None)
            self._episodes[episode_id] = ep_obj
            if file_sha256:
                if lbl == "threat":
                    self._hash_to_episode[file_sha256] = episode_id
                else:
                    # "Train Safe" overrides prior threat episode hash recall AND indexes the safe hash
                    stale_ids = [
                        eid for eid, e in self._episodes.items()
                        if e.get("file_sha256") == file_sha256 and e.get("label") == "threat"
                    ]
                    for sid in stale_ids:
                        self._episodes.pop(sid, None)
                    self._hash_to_episode[file_sha256] = episode_id

            if lbl == "threat":
                self._total_threat_learns += 1
            else:
                self._total_safe_learns += 1

        # Persist episode immediately to SQLite so episodic recall survives restarts
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = self._connect()
            with conn:
                if lbl == "safe" and file_sha256:
                    conn.execute(
                        "DELETE FROM threat_episodes WHERE file_sha256 = ? AND label = 'threat'",
                        (file_sha256,),
                    )
                conn.execute(
                    """
                    INSERT OR REPLACE INTO threat_episodes (
                        episode_id, label, confidence, root_name, root_exe, file_sha256,
                        process_chain, phases_json, signals_json, motifs_json, tokens_json,
                        ports_json, remote_ips_json, action_taken, outcome, summary,
                        recall_count, created_at, last_recalled_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        episode_id,
                        lbl,
                        float(ep_obj["confidence"]),
                        root_name,
                        root_exe,
                        file_sha256,
                        process_chain,
                        json.dumps(sorted(ep_obj["phases"])),
                        json.dumps(sorted(ep_obj["signals"])),
                        json.dumps(sorted(ep_obj["motifs"])),
                        json.dumps(sorted(ep_obj["tokens"])),
                        json.dumps(sorted(ep_obj["ports"])),
                        json.dumps(list(ep_obj["remote_ips"])),
                        action_taken,
                        outcome,
                        ep_obj["summary"],
                        0,
                        now,
                        0.0,
                    ),
                )
        except Exception as exc:
            logger.debug(f"AegisCognitiveBrain episode save notice: {exc}")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

        self.flush(force=True)
        return ep_obj

    def forget_safe_baseline(self, *, exe_path: str = "", process_name: str = "", file_sha256: str = "") -> int:
        """Removes matching 'safe' baseline episodes & clean familiarity streak from RAM and SQLite."""
        exe_norm = os.path.normcase(os.path.normpath(exe_path)) if exe_path else ""
        pname_low = (process_name or "").strip().lower()
        sha = (file_sha256 or "").strip()
        if not (exe_norm or pname_low or sha):
            return 0
        removed_ids: List[str] = []
        with self._lock:
            for eid, ep in list(self._episodes.items()):
                if ep.get("label") != "safe":
                    continue
                ep_exe = os.path.normcase(os.path.normpath(str(ep.get("root_exe") or ""))) if ep.get("root_exe") else ""
                ep_name = str(ep.get("root_name") or "").strip().lower()
                ep_sha = str(ep.get("file_sha256") or "").strip()
                if (sha and ep_sha == sha) or (exe_norm and ep_exe == exe_norm) or (pname_low and ep_name == pname_low):
                    self._episodes.pop(eid, None)
                    self._dirty_episodes.discard(eid)
                    if ep_sha and self._hash_to_episode.get(ep_sha) == eid:
                        self._hash_to_episode.pop(ep_sha, None)
                    removed_ids.append(eid)
            for ek, prof in self._dna_profiles.items():
                if (pname_low and str(prof.get("display_name") or "").strip().lower() == pname_low) or (exe_norm and exe_norm in ek.lower()):
                    prof["clean_streak"] = 0
                    self._dirty_dna.add(ek)
        if removed_ids:
            conn: Optional[sqlite3.Connection] = None
            try:
                conn = self._connect()
                with conn:
                    conn.executemany(
                        "DELETE FROM threat_episodes WHERE episode_id = ? AND label = 'safe'",
                        [(eid,) for eid in removed_ids],
                    )
            except Exception as exc:
                logger.debug(f"forget_safe_baseline DB notice: {exc}")
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
        return len(removed_ids)

    def record_action_outcome(
        self,
        *,
        is_signed: bool,
        is_staging: bool,
        is_shared_interpreter: bool,
        threat_prob: float,
        has_hard_critical: bool,
        has_cross_engine: bool,
        recalled_threat: bool,
        action_name: str,
        reward: float,
        was_override: bool = False,
    ) -> None:
        """Reinforcement feedback update for contextual action selection."""
        ctx_key = self._build_policy_context_key(
            is_signed=is_signed,
            is_staging=is_staging,
            is_shared_interpreter=is_shared_interpreter,
            threat_prob=threat_prob,
            has_hard_critical=has_hard_critical,
            has_cross_engine=has_cross_engine,
            recalled_threat=recalled_threat,
        )
        now = time.time()
        with self._lock:
            pair = (ctx_key, action_name)
            rec = self._action_outcomes.get(pair)
            if rec is None:
                rec = {
                    "successes": 0.0,
                    "overrides": 0.0,
                    "avg_reward": 0.0,
                    "total_count": 0,
                    "last_updated": now,
                }
                self._action_outcomes[pair] = rec
            eff_reward = _clamp(float(reward), -1.0, 1.0)
            if was_override or eff_reward < 0:
                rec["overrides"] = float(rec["overrides"]) + 1.0
            else:
                rec["successes"] = float(rec["successes"]) + 1.0
            rec["total_count"] = int(rec["total_count"]) + 1
            rec["avg_reward"] = round(float(rec["avg_reward"]) * 0.72 + eff_reward * 0.28, 4)
            rec["last_updated"] = now
            self._dirty_actions.add(pair)
            self._total_feedback_rewards += 1

    # ── Self-Reflection & Memory Consolidation ───────────────────────

    def run_consolidation(self) -> Dict[str, Any]:
        """
        Periodic cognitive consolidation ("sleep cycle"):
        1. Gently decays unreinforced transient token noise older than 14 days.
        2. Synthesizes compound multi-motif concept correlations from recent threat episodes.
        3. Flushes all dirty brain tables to SQLite.
        """
        now = time.time()
        stale_cutoff = now - 14 * 86400.0
        pruned = 0
        synthesized = 0

        with self._lock:
            to_prune: List[str] = []
            for fk, rec in self._concepts.items():
                if rec.get("source") == "prior":
                    continue
                if fk.startswith(("tok:", "ng2:")) and float(rec.get("last_seen", 0.0)) < stale_cutoff:
                    # Gently decay unreinforced transient tokens so stale noise fades & concept drift recovers
                    tw = float(rec.get("threat_w", 0.0)) * 0.92
                    sw = float(rec.get("safe_w", 0.0)) * 0.92
                    rec["threat_w"] = tw
                    rec["safe_w"] = sw
                    self._dirty_concepts.add(fk)
                    if tw < 0.15 and sw < 0.15:
                        to_prune.append(fk)
            for fk in to_prune[:500]:
                self._concepts.pop(fk, None)
                pruned += 1

            # Synthesize non-generic motif pairs only when threat rate strictly exceeds safe rate
            pair_threat: Counter[Tuple[str, str]] = Counter()
            pair_safe: Counter[Tuple[str, str]] = Counter()
            for ep in self._episodes.values():
                ms = sorted(m for m in ep["motifs"] if m not in _GENERIC_CONTEXT_MOTIFS)[:10]
                target = pair_threat if ep["label"] == "threat" else pair_safe
                for i in range(len(ms)):
                    for j in range(i + 1, len(ms)):
                        target[(ms[i], ms[j])] += 1

            for (m1, m2), cnt in pair_threat.most_common(12):
                if cnt < 2 or cnt <= pair_safe.get((m1, m2), 0):
                    continue
                comp_key = f"mpair:{m1}|{m2}"
                if comp_key not in self._concepts:
                    self._concepts[comp_key] = {
                        "threat_w": min(3.0, 0.85 * cnt),
                        "safe_w": 0.0,
                        "hit_count": cnt,
                        "last_seen": now,
                        "source": "consolidated_pattern",
                    }
                    self._dirty_concepts.add(comp_key)
                    synthesized += 1

            self._last_consolidation_ts = now

        conn_p: Optional[sqlite3.Connection] = None
        try:
            conn_p = self._connect()
            with conn_p:
                if pruned > 0:
                    conn_p.executemany("DELETE FROM threat_concepts WHERE feature_key = ?", [(k,) for k in to_prune[:500]])
                # Bound persistent entity_dna & threat_episodes tables so startup scans stay fast
                conn_p.execute(
                    "DELETE FROM entity_dna WHERE entity_key NOT IN "
                    "(SELECT entity_key FROM entity_dna ORDER BY last_seen DESC LIMIT 3000)"
                )
                conn_p.execute(
                    "DELETE FROM threat_episodes WHERE episode_id NOT IN "
                    "(SELECT episode_id FROM threat_episodes ORDER BY recall_count DESC, created_at DESC LIMIT 2000)"
                )
        except Exception:
            pass
        finally:
            if conn_p is not None:
                try:
                    conn_p.close()
                except Exception:
                    pass

        self.flush(force=True)
        return {
            "pruned_transient_tokens": pruned,
            "synthesized_patterns": synthesized,
            "timestamp": now,
        }

    # ── Query & Explainability API for UI ────────────────────────────

    def get_brain_stats(self) -> Dict[str, Any]:
        with self._lock:
            threat_concepts = 0
            safe_concepts = 0
            for fk, rec in self._concepts.items():
                lo = _concept_log_odds(fk, rec)
                if lo > 0.05:
                    threat_concepts += 1
                elif lo < -0.05:
                    safe_concepts += 1

            threat_eps = sum(1 for e in self._episodes.values() if e["label"] == "threat")
            safe_eps = sum(1 for e in self._episodes.values() if e["label"] == "safe")
            total_succ = sum(float(v["successes"]) for v in self._action_outcomes.values())
            total_over = sum(float(v["overrides"]) for v in self._action_outcomes.values())
            precision_est = (
                round((total_succ / (total_succ + total_over)) * 100.0, 1)
                if (total_succ + total_over) > 0
                else 100.0
            )
            return {
                "total_concepts": len(self._concepts),
                "threat_concepts": threat_concepts,
                "safe_concepts": safe_concepts,
                "dna_profiles": len(self._dna_profiles),
                "total_episodes": len(self._episodes),
                "threat_episodes": threat_eps,
                "safe_episodes": safe_eps,
                "causal_transitions": len(self._transitions),
                "policy_contexts": len(self._action_outcomes),
                "total_assessments": self._total_assessments,
                "total_recalls": self._total_recalls,
                "total_threat_learns": self._total_threat_learns,
                "total_safe_learns": self._total_safe_learns,
                "total_feedback_rewards": self._total_feedback_rewards,
                "policy_precision_pct": precision_est,
            }

    def get_top_concepts(self, limit: int = 80) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        with self._lock:
            for fk, rec in self._concepts.items():
                tw = float(rec.get("threat_w", 0.0))
                sw = float(rec.get("safe_w", 0.0))
                lo = _concept_log_odds(fk, rec)
                out.append(
                    {
                        "feature_key": fk,
                        "threat_weight": round(tw, 2),
                        "safe_weight": round(sw, 2),
                        "log_odds": round(lo, 2),
                        "polarity": "THREAT" if lo >= 0 else "SAFE",
                        "hit_count": int(rec.get("hit_count", 0)),
                        "source": str(rec.get("source", "learned")),
                        "last_seen": float(rec.get("last_seen", 0.0)),
                    }
                )
        out.sort(key=lambda r: (-abs(r["log_odds"]), -r["hit_count"]))
        return out[:limit]

    def get_recent_episodes(self, limit: int = 60) -> List[Dict[str, Any]]:
        with self._lock:
            eps = sorted(self._episodes.values(), key=lambda e: -float(e.get("created_at", 0.0)))[:limit]
            return [
                {
                    "episode_id": e["episode_id"],
                    "label": e["label"].upper(),
                    "confidence": round(float(e["confidence"]), 2),
                    "root_name": e["root_name"],
                    "process_chain": e["process_chain"],
                    "phases": sorted(e["phases"]),
                    "motifs": sorted(e["motifs"]),
                    "action_taken": e["action_taken"],
                    "outcome": e["outcome"],
                    "summary": e["summary"],
                    "recall_count": int(e["recall_count"]),
                    "created_at_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(e["created_at"] or 0.0))),
                }
                for e in eps
            ]

    def get_dna_profiles(self, limit: int = 80) -> List[Dict[str, Any]]:
        with self._lock:
            items = sorted(self._dna_profiles.values(), key=lambda d: (-int(d["sample_count"]), -float(d["last_seen"])))[:limit]
            return [
                {
                    "entity_key": d["entity_key"],
                    "display_name": d["display_name"],
                    "sample_count": int(d["sample_count"]),
                    "clean_streak": int(d["clean_streak"]),
                    "threat_hits": int(d["threat_hits"]),
                    "spawn_mean": round(float(d["spawn_mean"]), 2),
                    "ent_mean": round(float(d["ent_mean"]), 2),
                    "net_mean": round(float(d["net_mean"]), 2),
                    "top_ports": [int(k) for k, _ in sorted(d["ports"].items(), key=lambda kv: -kv[1])[:5] if str(k).isdigit()],
                    "last_seen_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(d["last_seen"] or 0.0))),
                }
                for d in items
            ]

    def get_causal_graph(self) -> Dict[str, Any]:
        """Returns the learned 5-phase Markov causal transition graph for visualization."""
        with self._lock:
            out_totals: Dict[str, float] = {ph: 0.0 for ph in ALL_PHASES_BRAIN}
            in_totals: Dict[str, float] = {ph: 0.0 for ph in ALL_PHASES_BRAIN}
            threat_sums: Dict[str, float] = {ph: 0.0 for ph in ALL_PHASES_BRAIN}
            raw_edges = [((fp, tp), (float(c[0]), float(c[1]))) for (fp, tp), c in self._transitions.items()]

        for (fp, tp), (tot_c, thr_c) in raw_edges:
            if tot_c <= 0:
                continue
            out_totals[fp] = out_totals.get(fp, 0.0) + tot_c
            in_totals[tp] = in_totals.get(tp, 0.0) + tot_c
            threat_sums[tp] = threat_sums.get(tp, 0.0) + thr_c

        edges: List[Dict[str, Any]] = []
        for (fp, tp), (tot_c, thr_c) in raw_edges:
            if tot_c <= 0:
                continue
            trans_p = _clamp(tot_c / max(1.0, out_totals.get(fp, 1.0)), 0.0, 1.0)
            sev_p = _clamp(thr_c / max(1.0, tot_c), 0.0, 1.0)
            prior_pair = _SEEDED_CAUSAL_PRIORS.get((fp, tp))
            is_prior_only = bool(prior_pair and abs(tot_c - prior_pair[0]) < 1e-4 and abs(thr_c - prior_pair[1]) < 1e-4)
            edges.append({
                "from_phase": fp,
                "to_phase": tp,
                "total_count": round(tot_c, 1),
                "threat_count": round(thr_c, 1),
                "transition_prob": round(trans_p, 3),
                "severity_ratio": round(sev_p, 3),
                "is_prior_only": is_prior_only,
            })
        edges.sort(key=lambda e: (-e["transition_prob"] * (0.6 + 0.4 * e["severity_ratio"]), -e["total_count"]))

        nodes: List[Dict[str, Any]] = []
        for idx, ph in enumerate(ALL_PHASES_BRAIN):
            inc = in_totals.get(ph, 0.0)
            nodes.append({
                "phase": ph,
                "index": idx,
                "out_total": round(out_totals.get(ph, 0.0), 1),
                "in_total": round(inc, 1),
                "in_severity_avg": round(_clamp(threat_sums.get(ph, 0.0) / max(1.0, inc), 0.0, 1.0), 3) if inc > 0 else 0.0,
            })

        return {
            "phases": list(ALL_PHASES_BRAIN),
            "nodes": nodes,
            "edges": edges,
        }

    def get_policy_matrix(self, limit: int = 80) -> List[Dict[str, Any]]:
        """Returns learned contextual reinforcement action-policy records."""
        rows: List[Dict[str, Any]] = []
        with self._lock:
            for (ctx_key, action), rec in self._action_outcomes.items():
                cnt = int(rec.get("total_count", 0))
                avg_r = float(rec.get("avg_reward", 0.0))
                bias = _clamp(avg_r * 0.08, -0.14, 0.14) if cnt >= 2 else 0.0
                rows.append({
                    "context_key": str(ctx_key),
                    "action": str(action),
                    "successes": round(float(rec.get("successes", 0.0)), 1),
                    "overrides": round(float(rec.get("overrides", 0.0)), 1),
                    "total_count": cnt,
                    "avg_reward": round(avg_r, 3),
                    "policy_bias": round(bias, 3),
                })
        rows.sort(key=lambda r: (-r["total_count"], -abs(r["avg_reward"]), r["context_key"]))
        return rows[:limit]

    def get_episode_details(self, episode_id: str) -> Optional[Dict[str, Any]]:
        """Returns full details of one stored episodic memory entry."""
        if not episode_id:
            return None
        with self._lock:
            e = self._episodes.get(episode_id)
            if e is None:
                return None
            return {
                "episode_id": e["episode_id"],
                "label": str(e["label"]).upper(),
                "confidence": round(float(e["confidence"]), 2),
                "root_name": e["root_name"],
                "process_chain": e["process_chain"],
                "phases": sorted(e.get("phases") or []),
                "signals": list(e.get("signals") or []),
                "motifs": sorted(e.get("motifs") or []),
                "tokens": list(e.get("tokens") or []),
                "ports": list(e.get("ports") or []),
                "remote_ips": list(e.get("remote_ips") or []),
                "action_taken": e.get("action_taken", ""),
                "outcome": e.get("outcome", ""),
                "summary": e.get("summary", ""),
                "recall_count": int(e.get("recall_count", 0)),
                "file_sha256": str(e.get("file_sha256", "")),
                "created_at_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(e.get("created_at") or 0.0))),
            }

    def get_dna_profile_details(self, entity_key: str) -> Optional[Dict[str, Any]]:
        """Returns full Welford behavioral DNA stats and histograms for one entity."""
        if not entity_key:
            return None
        with self._lock:
            d = self._dna_profiles.get(entity_key)
            if d is None:
                return None
            cnt = int(d["sample_count"])
            denom = float(max(1, cnt - 1))
            spawn_std = math.sqrt(max(0.0, float(d.get("spawn_m2", 0.0)) / denom)) if cnt > 1 else 0.0
            ent_std = math.sqrt(max(0.0, float(d.get("ent_m2", 0.0)) / denom)) if cnt > 1 else 0.0
            len_std = math.sqrt(max(0.0, float(d.get("len_m2", 0.0)) / denom)) if cnt > 1 else 0.0
            net_std = math.sqrt(max(0.0, float(d.get("net_m2", 0.0)) / denom)) if cnt > 1 else 0.0
            return {
                "entity_key": d["entity_key"],
                "display_name": d["display_name"],
                "sample_count": cnt,
                "clean_streak": int(d["clean_streak"]),
                "threat_hits": int(d["threat_hits"]),
                "spawn_mean": round(float(d["spawn_mean"]), 2),
                "spawn_std": round(spawn_std, 2),
                "ent_mean": round(float(d["ent_mean"]), 2),
                "ent_std": round(ent_std, 2),
                "len_mean": round(float(d["len_mean"]), 1),
                "len_std": round(len_std, 1),
                "net_mean": round(float(d["net_mean"]), 2),
                "net_std": round(net_std, 2),
                "top_ports": [int(k) for k, _ in sorted(d["ports"].items(), key=lambda kv: -kv[1])[:10] if str(k).isdigit()],
                "top_tools": [str(k) for k, _ in sorted(d["tools"].items(), key=lambda kv: -kv[1])[:10]],
                "phases": dict(d.get("phases") or {}),
                "hours": dict(d.get("hours") or {}),
                "last_seen_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(d["last_seen"] or 0.0))),
            }
