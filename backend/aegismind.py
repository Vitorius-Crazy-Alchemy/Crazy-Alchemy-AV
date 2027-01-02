"""
Crazy Alchemy - AegisMind™
Cross-Domain Causal Intent Graph, Indirect-Syscall Stack Auditor & Counter-Agentic Reflex Engine.

World-first defense engineered specifically to recognize and stop autonomous AI agents
and unknown zero-day exploits without relying on static hashes, YARA rules, or fixed flags:

1. AI-Agent Cadence & Payload Mutation Telemetry:
   - Tracks high-frequency differential process spawns (~0.4s burst window) with bimodal
     pause-then-burst Fano-factor scoring and distinct child-tool Shannon entropy.
   - Measures normalized Jaccard/token mutation drift across repeated interpreter/LOLBin
     invocations under the same lineage tree (catching closed-loop exploit iteration).
   - Inspects inline dynamic/high-entropy scripts without exempting Python/Node/PowerShell.

2. Call-Stack Return-Address & RW->RX Syscall-Evasion Auditor:
   - Extends beyond instantaneous RIP inspection by walking suspended thread stacks ([RSP])
     to unmask Indirect Syscall gadgets (RIP in ntdll MEM_IMAGE, return addr in MEM_PRIVATE).
   - Catches RW->RX (PAGE_EXECUTE_READ / PAGE_EXECUTE) unbacked memory execution missed by
     RWX-only checks.

3. Read-Only Credential & HoneyToken Open-Handle Attribution:
   - Detects read-only probing of SSH/cloud/browser/DPAPI credential vaults, Crazy Alchemy
     control-plane secrets, and HoneyToken canary files with real PID attribution.

4. Phantom Localhost AI/MCP/Admin Deception Decoys + Control-Plane Sensors:
   - Runs an ephemeral 127.0.0.1 decoy service that attributes the exact local client PID,
     poisons hostile AI agents with CanaryPoison tokens & MirageNet tarpit mazes, and correlates
     unauthorized probes against BrowserCompanion (:49211), Service IPC, and GUI IPC.

5. Multi-Phase Causal Convergence & Atomic Process-Tree Containment:
   - Fuses 5 causal phases (Recon -> Mutation -> Credentials -> Evasion/Memory -> Exfil/Lateral)
     per lineage subtree (stopping below shared shells/IDEs so benign developer tabs stay isolated).
   - Freezes confirmed hostile process trees atomically via NtSuspendProcess, severs untrusted
     binary/IP network paths, and surfaces live telemetry to Gibson 3D Map, Audit Enterprise,
     AegisChameleon EAPM, and Network Monitor UI.
"""

from __future__ import annotations

import ctypes
import hashlib
import http.server
import json
import logging
import math
import os
import re
import socket
import socketserver
import sqlite3
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Iterable, List, Optional, Set, Tuple

from backend.aegismind_brain import (
    ACTION_CONSTRAIN_NETWORK,
    ACTION_DECEIVE_TARPIT,
    ACTION_DEEP_INSPECT,
    ACTION_OBSERVE,
    ACTION_PRE_ARM_CHRONOVAULT,
    ACTION_QUARANTINE_ARTIFACT,
    ACTION_SUSPEND_THREAT,
    AegisCognitiveBrain,
    CognitiveAssessment,
    _deobfuscate_command_line,
)
from backend.network_safeguards import (
    DYNAMIC_JIT_AND_OVERLAY_MODULE_MARKERS,
    TRUSTED_WEB_BROWSER_PROCESSES,
    has_dynamic_jit_or_game_module,
    is_gaming_or_anticheat_process,
    is_gaming_profile_active,
    is_jit_or_dynamic_runtime_process,
    is_non_routable_or_critical_ip,
    is_path_in_untrusted_staging_dir,
    is_protected_gaming_ip,
    is_trusted_signed_binary_cached,
    is_trusted_web_browser_process,
)

logger = logging.getLogger("crazyalchemy.aegismind")

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    psutil = None
    HAS_PSUTIL = False


# ── Constants & Classification Tables ────────────────────────────────────

PHASE_P1_RECON = "P1_RECON_PROBE"
PHASE_P2_MUTATION = "P2_PAYLOAD_MUTATION"
PHASE_P3_CREDENTIALS = "P3_CREDENTIAL_HARVEST"
PHASE_P4_EVASION_MEM = "P4_EVASION_MEMORY"
PHASE_P5_EXFIL_LATERAL = "P5_EXFIL_LATERAL"

ALL_PHASES: Tuple[str, ...] = (
    PHASE_P1_RECON,
    PHASE_P2_MUTATION,
    PHASE_P3_CREDENTIALS,
    PHASE_P4_EVASION_MEM,
    PHASE_P5_EXFIL_LATERAL,
)

# Parent roots where lineage clustering stops so unrelated user terminal tabs / desktop apps
# never cross-contaminate one another into a single cluster.
LINEAGE_CLUSTER_BOUNDARY_PARENTS: Set[str] = {
    "system", "smss.exe", "csrss.exe", "wininit.exe", "services.exe",
    "winlogon.exe", "userinit.exe", "sihost.exe", "explorer.exe",
    "taskhostw.exe", "svchost.exe", "windowsterminal.exe", "wt.exe",
    "conhost.exe", "openconsole.exe", "code.exe", "cursor.exe",
    "windsurf.exe", "devenv.exe", "idea64.exe", "pycharm64.exe",
    "clion64.exe", "goland64.exe", "webstorm64.exe", "rider64.exe",
    "antigravity.exe", "language_server_windows_x64.exe",
    "wmiprvse.exe", "dllhost.exe", "runtimebroker.exe", "scrcons.exe",
    "wezterm-gui.exe", "alacritty.exe", "zed.exe", "sublime_text.exe",
}

# Crazy Alchemy suite executables (verified by install/runtime root or valid signature).
PROTECTED_SUITE_BINARIES: Set[str] = {
    "crazy alchemy.exe", "crazyalchemy.exe", "crazy_alchemy.exe",
    "crazyalchemyservice.exe", "vitorius_service.exe",
    "vitoriusfirewallwin.exe", "vitorius firewall win.exe",
}
_SUITE_SERVICE_BINARIES: Set[str] = {"crazyalchemyservice.exe", "vitorius_service.exe"}

# Critical OS/suite/terminal/IDE processes that must NEVER be suspended/terminated by autonomous containment
# (stopping at untrusted child processes or blocking external attacker IPs instead).
PROTECTED_OS_AND_SUITE_BINARIES: Set[str] = {
    "system", "registry", "idle", "system idle process", "memory compression",
    "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe",
    "winlogon.exe", "dwm.exe", "fontdrvhost.exe", "explorer.exe",
    "taskhostw.exe", "sihost.exe", "audiodg.exe", "spoolsv.exe",
    "antigravity.exe", "language_server_windows_x64.exe",
    "wmiprvse.exe", "dllhost.exe", "runtimebroker.exe", "scrcons.exe",
    "msmpeng.exe", "nissrv.exe", "securityhealthservice.exe", "smartscreen.exe",
    "windowsterminal.exe", "wt.exe", "conhost.exe", "openconsole.exe",
    "code.exe", "cursor.exe", "windsurf.exe", "devenv.exe",
    "idea64.exe", "pycharm64.exe", "clion64.exe", "goland64.exe",
    "webstorm64.exe", "rider64.exe", "zed.exe", "sublime_text.exe",
} | PROTECTED_SUITE_BINARIES

# Signals suppressed from false-positive threat entries/containment on verified, actively
# heartbeating Symbiosis AI agents (mirrors backend/symbiosis.py _AGENT_BENIGN_CADENCE_SIGNALS).
_SYMBIOSIS_BENIGN_CADENCE_SIGNALS: Set[str] = {
    "Agentic.ToolLoopBurst",
    "Agentic.CadenceBurst",
    "Agentic.PayloadMutationLoop",
    "Mutation.PayloadDrift",
    "Anomaly.BehavioralDNADrift",
}

# Shared OS/language interpreters: suspend the attacking PID tree, do NOT add permanent
# path-wide Windows Firewall blocks against system interpreters like python.exe or powershell.exe.
SHARED_SYSTEM_INTERPRETERS: Set[str] = {
    "python.exe", "pythonw.exe", "py.exe", "powershell.exe", "pwsh.exe",
    "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
    "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "curl.exe", "ssh.exe",
    "node.exe", "dotnet.exe", "java.exe", "javaw.exe", "bash.exe", "wsl.exe",
}

RECON_DISCOVERY_TOOLS: Set[str] = {
    "whoami.exe", "net.exe", "net1.exe", "nltest.exe", "arp.exe", "ipconfig.exe",
    "netstat.exe", "tasklist.exe", "query.exe", "quser.exe", "qwinsta.exe",
    "systeminfo.exe", "nbtstat.exe", "dsquery.exe", "adfind.exe", "nslookup.exe",
    "sc.exe", "reg.exe", "wmic.exe", "wevtutil.exe", "schtasks.exe",
}

DYNAMIC_SCRIPT_AND_LOLBINS: Set[str] = {
    "python.exe", "pythonw.exe", "py.exe", "powershell.exe", "pwsh.exe",
    "cmd.exe", "node.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
    "curl.exe", "wget.exe", "msbuild.exe", "installutil.exe",
}

LATERAL_AND_EXFIL_PORTS: Set[int] = {
    21, 22, 23, 135, 137, 139, 445, 1433, 3306, 3389, 5432, 5900, 5985, 5986, 6379,
}

BROWSERS_EXEMPT_FROM_FANOUT: Set[str] = TRUSTED_WEB_BROWSER_PROCESSES

MAIL_AND_BROWSER_VAULT_OWNERS: Set[str] = BROWSERS_EXEMPT_FROM_FANOUT | {"thunderbird.exe"}

# Standard developer, build, compiler, VCS, and package-manager tools excluded from
# burst cadence counting, CLI search false positives, and CDN fanout false alerts.
BENIGN_DEV_AND_BUILD_TOOLS: Set[str] = {
    "git.exe", "pip.exe", "pip3.exe", "uv.exe", "conda.exe",
    "npm.exe", "npx.exe", "pnpm.exe", "yarn.exe", "cargo.exe", "rustc.exe",
    "go.exe", "cmake.exe", "ninja.exe", "msbuild.exe", "cl.exe", "link.exe",
    "csc.exe", "vbc.exe", "pytest.exe", "ruff.exe", "mypy.exe", "eslint.exe",
    "tsc.exe", "winget.exe", "choco.exe", "scoop.exe", "rg.exe", "grep.exe",
    "ag.exe", "findstr.exe", "where.exe", "sort.exe", "more.exe", "conhost.exe",
}

_INTERPRETER_BOILERPLATE_TOKENS: Set[str] = {
    "cmd", "cmd.exe", "/c", "/k", "/q", "/s",
    "powershell", "powershell.exe", "pwsh", "pwsh.exe",
    "-noprofile", "-noninteractive", "-executionpolicy", "bypass",
    "-windowstyle", "hidden", "-command",
    "python", "python.exe", "pythonw", "pythonw.exe", "py", "py.exe", "-c", "-m",
    "node", "node.exe", "-e",
}

_DYNAMIC_JIT_MODULE_MARKERS: Tuple[str, ...] = DYNAMIC_JIT_AND_OVERLAY_MODULE_MARKERS

_SUITE_CHILD_ADMIN_TOOLS: Set[str] = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "netsh.exe", "sc.exe",
    "schtasks.exe", "reg.exe", "ipconfig.exe", "tasklist.exe", "taskkill.exe",
    "icacls.exe", "takeown.exe", "gpupdate.exe", "whoami.exe", "wevtutil.exe",
    "net.exe", "net1.exe", "dism.exe", "dismhost.exe", "sfc.exe", "chkdsk.exe",
    "powercfg.exe", "defrag.exe", "pnputil.exe", "wmic.exe", "findstr.exe",
    "where.exe", "hostname.exe", "route.exe", "arp.exe", "netstat.exe",
    "nslookup.exe", "systeminfo.exe", "robocopy.exe", "xcopy.exe", "csc.exe",
    "vbc.exe",
}

_SERVICE_TAMPER_VERBS: Tuple[str, ...] = (
    "stop", "delete", "disable", "kill", "config", "remove-service", "stop-service", "set-service",
)

_LOOPBACK_DEV_DB_PORTS: Set[int] = {21, 22, 1433, 3306, 5432, 6379}
_DB_DEV_PORTS: Set[int] = {1433, 3306, 5432, 6379}
STANDARD_WEB_AND_INFRA_PORTS: Set[int] = {53, 80, 123, 443, 8000, 8080, 8443, 8888}

# High-confidence compromise/deception/tampering signals that remain logged
# (without blocking) in Training Mode unless explicitly trained safe by user.
HARD_CRITICAL_SIGNAL_TYPES: Set[str] = {
    "HoneyToken.ReadAttribution",
    "Deception.PhantomSecretHarvest",
    "Memory.IndirectSyscallStack",
    "Memory.UnbackedExec",
    "Integrity.ControlFileTampered",
    "Command.ShadowCopyDeletion",
    "Command.BackupCatalogDeletion",
    "Command.EventLogClearing",
    "Command.AMSIBypassAttempt",
    "Command.ETWPatchingAttempt",
    "Command.DefenderTampering",
    "Command.DefenderExclusionTampering",
    "Command.SuiteServiceTampering",
    "Command.ComsvcsMiniDump",
    "Command.LSASSMiniDumpAPI",
    "Command.LSASSCredentialExtraction",
    "Command.SAMHiveAccess",
    "Command.SECURITYHiveAccess",
    "Command.ActiveDirectoryNTDSDump",
    "Command.RegistryHiveDump",
    "Command.RemoteMemoryInjectionAPI",
    "Command.RemoteThreadInjectionAPI",
    "Command.NtCreateThreadExInjection",
    "Command.NtAllocateVirtualMemory",
    "Command.APCInjectionAPI",
    "Command.PythonEncodedExec",
    "Command.NodeEncodedEval",
    "Command.RemoteHTAExecute",
    "Command.RundllScriptCradle",
    "Command.LOLBinDownloadCradle",
    "Deception.CanaryTokenReplay",
    "AV.SignatureOrYaraHit",
}

_SCRIPT_FILE_EXTS: Tuple[str, ...] = (
    ".py", ".pyw", ".ps1", ".psm1", ".js", ".mjs", ".cjs", ".ts", ".vbs", ".wsf", ".bat", ".cmd",
)
_VENV_OR_DEV_SEGMENTS: Tuple[str, ...] = (
    "\\.venv\\", "\\venv\\", "\\node_modules\\", "\\site-packages\\", "\\__pycache__\\",
)

_CLI_CRED_EXEMPT_TOOLS: Set[str] = {
    "ssh.exe", "scp.exe", "sftp.exe", "git.exe", "gpg.exe", "docker.exe", "kubectl.exe", "aws.exe", "gh.exe",
}
_FILE_TRANSFER_CLIENTS: Set[str] = {
    "curl.exe", "wget.exe", "scp.exe", "sftp.exe", "ssh.exe", "ftp.exe",
    "winscp.exe", "filezilla.exe", "fzsftp.exe",
}
_VAULT_OWNER_EXEMPTIONS: Dict[str, Tuple[str, ...]] = {
    "keepass.exe": ("keepass",),
    "keepassxc.exe": ("keepass",),
    "keepass2.exe": ("keepass",),
}


def _m(rev: str) -> str:
    """Reconstructs reversed ASCII signature markers at import time to avoid self/AV bytecode matches."""
    return rev[::-1]


# Sensitive paths & control-plane targets (case-insensitive substring patterns)
CREDENTIAL_TARGET_PATTERNS: Tuple[Tuple[str, str], ...] = (
    (_m("_di\\hss.\\"), "SSH Private Key"),
    (_m("slaitnederc\\swa.\\"), "AWS Credentials"),
    (_m("snekotssecca\\eruza.\\"), "Azure Access Tokens"),
    (_m("gifnoc\\ebuk.\\"), "Kubernetes Config"),
    (_m("nosj.gifnoc\\rekcod.\\"), "Docker Credentials"),
    (_m("slaitnederc-tig.\\"), "Git Credentials Store"),
    (_m("cripyp.\\"), "PyPI Token"),
    (_m("crmpn.\\"), "NPM Auth Token"),
    (_m("atad nigol\\tluafed\\atad resu\\"), "Browser Password Vault"),
    (_m("etats lacol\\atad resu\\"), "Browser DPAPI Master Key"),
    (_m("seikooc\\tluafed\\atad resu\\"), "Browser Session Cookies"),
    (_m("seikooc\\krowten\\tluafed\\atad resu\\"), "Browser Session Cookies"),
    (_m("\\seliforp\\xoferif\\"), "Firefox Profile Vault"),
    (_m("nosj.snigol"), "Firefox Logins"),
    (_m("bd.4yek"), "NSS Key Vault"),
    (_m("yek.nekot_noinapmoc"), "CrazyAlchemy Companion Secret"),
    (_m("nosj.cpi_iug"), "CrazyAlchemy GUI IPC Token"),
    (_m("nosj.ycilop_llatsni"), "CrazyAlchemy Install Policy"),
    (_m("tad.tellaw"), "Crypto Wallet"),
    (_m("xbdk."), "KeePass Vault"),
)

# Expanded user-staging directories excluding AppData\Roaming (home to normal desktop/Electron tools)
EXTENDED_STAGING_MARKERS: Tuple[str, ...] = (
    "\\temp\\",
    "\\tmp\\",
    "\\downloads\\",
    "\\users\\public\\",
    "\\perflogs\\",
    "\\$recycle.bin\\",
    "\\appdata\\local\\temp\\",
    "\\inetcache\\",
)

# Inline exploit / dynamic-injection / defense-tampering indicators
INLINE_EXPLOIT_MARKERS: Tuple[Tuple[str, str, str, float], ...] = (
    # (pattern, phase, tag, weight)
    (_m("collalautriv"), PHASE_P4_EVASION_MEM, "DynamicMemoryAllocationAPI", 0.48),
    (_m("yromemlautrivetacollatn"), PHASE_P4_EVASION_MEM, "NtAllocateVirtualMemory", 0.55),
    (_m("yromemssecorpetirw"), PHASE_P4_EVASION_MEM, "RemoteMemoryInjectionAPI", 0.58),
    (_m("daerhtetomeretaerc"), PHASE_P4_EVASION_MEM, "RemoteThreadInjectionAPI", 0.60),
    (_m("xedaerhtetaerctn"), PHASE_P4_EVASION_MEM, "NtCreateThreadExInjection", 0.62),
    (_m("cparesueueuq"), PHASE_P4_EVASION_MEM, "APCInjectionAPI", 0.55),
    (_m("deliaftiniisma"), PHASE_P4_EVASION_MEM, "AMSIBypassAttempt", 0.65),
    (_m("slituisma"), PHASE_P4_EVASION_MEM, "AMSIBypassAttempt", 0.62),
    (_m("etirwtnevewte"), PHASE_P4_EVASION_MEM, "ETWPatchingAttempt", 0.62),
    (_m("gnirotinomemitlaerelbasid"), PHASE_P4_EVASION_MEM, "DefenderTampering", 0.72),
    (_m("noisulcxe- ecnereferppm-dda"), PHASE_P4_EVASION_MEM, "DefenderExclusionTampering", 0.65),
    (_m("lc litutvew"), PHASE_P4_EVASION_MEM, "EventLogClearing", 0.65),
    (_m("swodahs eteled nimdassv"), PHASE_P4_EVASION_MEM, "ShadowCopyDeletion", 0.72),
    (_m("swodahs eteled exe.nimdassv"), PHASE_P4_EVASION_MEM, "ShadowCopyDeletion", 0.72),
    (_m("eteled ypocwodahs cimw"), PHASE_P4_EVASION_MEM, "ShadowCopyDeletion", 0.72),
    (_m("golatac eteled nimdabw"), PHASE_P4_EVASION_MEM, "BackupCatalogDeletion", 0.70),
    (_m("ecivresllawerifsuirotiv"), PHASE_P4_EVASION_MEM, "SuiteServiceTampering", 0.70),
    (_m("lld.scvsmoc"), PHASE_P3_CREDENTIALS, "ComsvcsMiniDump", 0.68),
    (_m("pmudetirwpmudinim"), PHASE_P3_CREDENTIALS, "LSASSMiniDumpAPI", 0.65),
    (_m("mlkh evas ger"), PHASE_P3_CREDENTIALS, "RegistryHiveDump", 0.68),
    (_m("litusdtn"), PHASE_P3_CREDENTIALS, "ActiveDirectoryNTDSDump", 0.65),
    (_m("aslrukes"), PHASE_P3_CREDENTIALS, "LSASSCredentialExtraction", 0.72),
    (_m("atadtcetorpnutpyrc"), PHASE_P3_CREDENTIALS, "DPAPIDecryptionAPI", 0.55),
    (_m("mas\\mlkh"), PHASE_P3_CREDENTIALS, "SAMHiveAccess", 0.72),
    (_m("ytiruces\\mlkh"), PHASE_P3_CREDENTIALS, "SECURITYHiveAccess", 0.72),
    (_m("(gnirtsdaolnwod"), PHASE_P2_MUTATION, "DownloadCradleEval", 0.52),
    (_m("(elifdaolnwod"), PHASE_P2_MUTATION, "DownloadCradleFetch", 0.48),
    (_m("ehcaclru- litutrec"), PHASE_P2_MUTATION, "LOLBinDownloadCradle", 0.58),
    (_m("ehcaclru/ litutrec"), PHASE_P2_MUTATION, "LOLBinDownloadCradle", 0.58),
    (_m("edoced- litutrec"), PHASE_P2_MUTATION, "CertutilDecodePayload", 0.58),
    (_m("refsnart/ nimdastib"), PHASE_P2_MUTATION, "LOLBinDownloadCradle", 0.58),
    (_m("refsnart- nimdastib"), PHASE_P2_MUTATION, "LOLBinDownloadCradle", 0.58),
    (_m("ptth:i/ 23rvsger"), PHASE_P2_MUTATION, "Regsvr32RemoteScriptlet", 0.65),
    (_m("etaerc llac ssecorp cimw"), PHASE_P2_MUTATION, "WMICProcessCreate", 0.52),
    (_m("tes/ tidedcb"), PHASE_P4_EVASION_MEM, "BootConfigTampering", 0.72),
    (_m("42#,scvsmoc"), PHASE_P3_CREDENTIALS, "ComsvcsMiniDump", 0.68),
    (_m("ptth athsm"), PHASE_P2_MUTATION, "RemoteHTAExecute", 0.62),
    (_m("tpircsavaj 23lldnur"), PHASE_P2_MUTATION, "RundllScriptCradle", 0.62),
    (_m("46esab(cexe"), PHASE_P2_MUTATION, "PythonEncodedExec", 0.60),
    (_m("(elipmoc(cexe"), PHASE_P2_MUTATION, "PythonDynamicCompileExec", 0.52),
    (_m("morf.reffub(lave"), PHASE_P2_MUTATION, "NodeEncodedEval", 0.60),
    (_m("gnirts46esabmorf"), PHASE_P2_MUTATION, "Base64PayloadDecode", 0.42),
    (_m("dnammocdedocne"), PHASE_P2_MUTATION, "PowerShellEncodedCommand", 0.45),
    (_m("noisserpxe-ekovni"), PHASE_P2_MUTATION, "DynamicCodeEval", 0.42),
)

HIGH_CONFIDENCE_SIGNAL_PREFIXES: Tuple[str, ...] = (
    "Agentic.PayloadMutationLoop",
    "Command.",
    "Payload.",
    "Credential.",
    "HoneyToken.",
    "Memory.",
    "Deception.",
    "SelfDefense.",
    "Integrity.",
    "AV.",
    "Exploit.",
    "Network.LateralPortProbe",
    "Network.PeriodicC2Beacon",
)

# Signals that reflect genuine active exploitation/evasion/deception/credential abuse
# and must NEVER be automatically baselined away as "safe" on passive observation alone.
_NEVER_AUTO_BASELINE_PREFIXES: Tuple[str, ...] = (
    "Agentic.",
    "Command.",
    "Payload.",
    "Credential.",
    "HoneyToken.",
    "Memory.",
    "Deception.",
    "SelfDefense.",
    "Integrity.",
    "AV.",
    "Exploit.",
    "Network.LateralPortProbe",
    "Network.CausalExfilBridge",
    "Network.PeriodicC2Beacon",
    "Anomaly.BehavioralDNADrift",
)

_BASE64_BLOB_RE = re.compile(r"[A-Za-z0-9+/=]{56,}")
_WS_SPLIT_RE = re.compile(r"\s+")
_PAYLOAD_SPLIT_RE = re.compile(r"[\s;,()'\"]+")


# ── Helpers ──────────────────────────────────────────────────────────────

def _shannon_entropy_str(text: str) -> float:
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(text))
    ent = 0.0
    for cnt in counts.values():
        p = cnt / n
        ent -= p * math.log2(p)
    return ent


def _tokenize_cmdline(cmdline: Iterable[str]) -> Set[str]:
    tokens: Set[str] = set()
    for arg in cmdline or ():
        for part in _WS_SPLIT_RE.split(str(arg).strip().lower()):
            if part and len(part) >= 2:
                tokens.add(part[:48])
    return tokens


def _tokenize_payload_cmdline(cmdline: Iterable[str]) -> Set[str]:
    """Tokenizes a command line while stripping common interpreter wrapper flags so unrelated commands do not look mutated."""
    tokens: Set[str] = set()
    for arg in cmdline or ():
        for part in _PAYLOAD_SPLIT_RE.split(str(arg).strip().lower()):
            if not part or len(part) < 2:
                continue
            if part in _INTERPRETER_BOILERPLATE_TOKENS:
                continue
            tokens.add(part[:96])
    return tokens


def _looks_like_path_or_url(cmd_str: str, blob: str, start_idx: int) -> bool:
    """Distinguishes filesystem paths, URLs, and benign CLI flags from genuinely encoded Base64 payloads."""
    pre_window = cmd_str[max(0, start_idx - 160):start_idx]
    if re.search(r"[a-zA-Z][a-zA-Z0-9+.-]{1,15}://\S*$", pre_window):
        return True
    if re.search(
        r"(?:^|\s)--(?!(?:enc|encoded|payload|shell|eval|exec|cmd)[a-z0-9-]*=)[a-z0-9][a-z0-9_-]*=\S*$",
        pre_window,
        re.IGNORECASE,
    ):
        return True
    prefix = cmd_str[max(0, start_idx - 4):start_idx]
    # Drive-letter forward-slash path (e.g. C:/Users/...) or URL scheme prefix (https://...)
    if prefix.endswith((":/", "://")) or (len(prefix) >= 2 and prefix[-2] == ":" and prefix[-1] == "/"):
        return True
    if blob.count("/") >= 2:
        low_b = blob.lower()
        if any(seg in low_b for seg in ("/users/", "/appdata/", "/program", "/node_modules/", "/site-packages/", "/windows/")):
            return True
        # Multiple multi-char alphabetic path segments without '+' or '=' padding indicate a path, not random Base64
        if "+" not in blob and not blob.endswith("=") and re.search(r"/[a-z]{4,}/[a-z]{4,}", low_b):
            return True
    return False


_SSH_ID_TOKEN_RE = re.compile(r"\\.ssh\\id_[^\s'\";,<>|]*")


def _matches_credential_target(norm_path_lower: str) -> Iterable[Tuple[str, str]]:
    """Yields matching (pattern, category) credential targets, excluding harmless SSH .pub public keys."""
    for pat, cat in CREDENTIAL_TARGET_PATTERNS:
        if pat not in norm_path_lower:
            continue
        if pat == "\\.ssh\\id_":
            matches = _SSH_ID_TOKEN_RE.findall(norm_path_lower)
            if matches and all(m.rstrip("\"'").endswith(".pub") for m in matches):
                continue
        yield pat, cat


def _cmdline_mutation_distance(a: Set[str], b: Set[str]) -> float:
    if not a or not b:
        return 0.0
    union = len(a | b)
    if union == 0:
        return 0.0
    inter = len(a & b)
    return 1.0 - (inter / float(union))


_SUITE_PROC_CACHE_LOCK = threading.Lock()
_SUITE_PROC_CACHE: Dict[Tuple[int, int, str], Tuple[float, bool]] = {}


def _is_verified_suite_binary(exe_path: str) -> bool:
    if not exe_path:
        return False
    try:
        from backend.antivirus import is_antivirus_program_file
        return bool(is_antivirus_program_file(exe_path))
    except Exception:
        return False


def _is_verified_suite_pid(pid: int) -> bool:
    if pid == os.getpid():
        return True
    if pid <= 4 or not HAS_PSUTIL:
        return False
    try:
        from backend.antivirus import is_antivirus_process
        return bool(is_antivirus_process(psutil.Process(pid)))
    except Exception:
        return False


def _is_protected_os_or_suite_process(proc_name: str, exe_path: str = "", pid: int = 0) -> bool:
    if pid <= 4 or pid == os.getpid():
        return True
    p_low = (proc_name or "").strip().lower()
    norm_exe = (exe_path or "").strip().lower().replace("/", "\\")
    win_root = os.environ.get("SystemRoot", r"C:\Windows").lower().replace("/", "\\").rstrip("\\")
    if p_low == "svchost.exe":
        # Protect real Windows svchost only; masquerading svchost outside System32/SysWOW64 is NOT protected
        return bool(norm_exe == f"{win_root}\\system32\\svchost.exe" or norm_exe == f"{win_root}\\syswow64\\svchost.exe")
    if p_low in PROTECTED_SUITE_BINARIES:
        # Verify suite binaries by authorized root (allows portable unsigned builds in Downloads/Desktop)
        # or valid signature, blocking Temp/Downloads spoofs named crazyalchemy.exe outside app roots.
        if exe_path:
            if _is_verified_suite_binary(exe_path):
                return True
            if not _is_extended_staging(norm_exe) and is_trusted_signed_binary_cached(exe_path):
                return True
            return False
        # Service executables running as SYSTEM may return empty exe path to non-elevated callers
        return p_low in _SUITE_SERVICE_BINARIES
    if p_low in PROTECTED_OS_AND_SUITE_BINARIES:
        # Never protect OS-named masquerades running from Temp/Downloads/AppData/ProgramData/Users
        if norm_exe and _is_extended_staging(norm_exe) and not is_trusted_signed_binary_cached(exe_path, allow_staging=True):
            return False
        return True
    if exe_path and p_low not in SHARED_SYSTEM_INTERPRETERS and _is_verified_suite_binary(exe_path):
        return True
    return False


def _is_suite_process_or_admin_child(pid: int, proc_name: str = "", exe_path: str = "", ppid: int = 0) -> bool:
    """
    Returns True if `pid` is a protected OS/suite binary, a Python/cmd host running a verified
    Crazy Alchemy script, or a standard OS/servicing child spawned by Crazy Alchemy (up to 1 shell hop).
    """
    if _is_protected_os_or_suite_process(proc_name, exe_path, pid):
        return True
    p_low = (proc_name or "").strip().lower()
    is_py_host = p_low in {"python.exe", "pythonw.exe", "python3.exe", "py.exe", "pyw.exe", "python"}
    is_child_tool = p_low in _SUITE_CHILD_ADMIN_TOOLS
    if not is_py_host and not is_child_tool:
        return False

    eff_ppid = int(ppid or 0)
    if is_child_tool and eff_ppid <= 0 and pid > 4 and HAS_PSUTIL:
        try:
            eff_ppid = int(psutil.Process(pid).ppid() or 0)
        except Exception:
            eff_ppid = 0
    if not is_py_host and eff_ppid <= 4:
        return False

    now = time.monotonic()
    cache_key = (int(pid), eff_ppid, p_low)
    with _SUITE_PROC_CACHE_LOCK:
        cached = _SUITE_PROC_CACHE.get(cache_key)
        if cached and (now - cached[0]) < 15.0:
            return cached[1]

    res = False
    if (is_py_host or is_child_tool) and pid > 4:
        res = _is_verified_suite_pid(pid)
    if not res and is_child_tool and eff_ppid > 4:
        if eff_ppid == os.getpid() or _is_verified_suite_pid(eff_ppid):
            res = True
        elif HAS_PSUTIL:
            # Allow one extra hop ONLY through a suite-owned cmd.exe/powershell.exe/pwsh.exe wrapper
            try:
                parent_proc = psutil.Process(eff_ppid)
                parent_name = (parent_proc.name() or "").lower()
                if parent_name in {"cmd.exe", "powershell.exe", "pwsh.exe"}:
                    gppid = int(parent_proc.ppid() or 0)
                    if gppid == os.getpid() or (gppid > 4 and _is_verified_suite_pid(gppid)):
                        res = True
            except Exception:
                pass

    with _SUITE_PROC_CACHE_LOCK:
        if len(_SUITE_PROC_CACHE) >= 1024:
            cutoff = now - 30.0
            _SUITE_PROC_CACHE.clear() if all(v[0] < cutoff for v in _SUITE_PROC_CACHE.values()) else None
            if len(_SUITE_PROC_CACHE) >= 1024:
                _SUITE_PROC_CACHE.clear()
        _SUITE_PROC_CACHE[cache_key] = (now, res)
    return res


def _is_extended_staging(path_str: str) -> bool:
    if is_path_in_untrusted_staging_dir(path_str):
        return True
    norm = (path_str or "").strip().lower().replace("/", "\\")
    return bool(norm and any(m in norm for m in EXTENDED_STAGING_MARKERS))


def _is_hard_critical_signal(signal_type: str) -> bool:
    return signal_type in HARD_CRITICAL_SIGNAL_TYPES


def _normalize_exe_key(path_str: str) -> str:
    cleaned = (path_str or "").strip()
    if not cleaned:
        return ""
    return f"exe:{os.path.normcase(os.path.normpath(cleaned))}"


def _extract_script_target(proc_name: str, cmdline: Iterable[str]) -> str:
    """Extracts normalized script file target for shared interpreters when launched with a script file."""
    p_low = (proc_name or "").strip().lower()
    if p_low not in SHARED_SYSTEM_INTERPRETERS:
        return ""
    args = [str(a).strip() for a in (cmdline or ()) if str(a).strip()]
    for idx, arg in enumerate(args):
        if idx == 0 and os.path.basename(arg).lower() in SHARED_SYSTEM_INTERPRETERS:
            continue
        low = arg.lower()
        if low.startswith("-") or low.startswith("/"):
            if low in {"-c", "-e", "-enc", "-encodedcommand", "-command"}:
                return ""
            continue
        if any(low.endswith(ext) for ext in _SCRIPT_FILE_EXTS):
            return os.path.normcase(os.path.normpath(arg))
    return ""


def _build_baseline_keys(
    proc_name: str,
    exe_path: str = "",
    root_name: str = "",
    root_exe: str = "",
    script_target: str = "",
) -> Tuple[List[str], str, str]:
    """
    Builds ordered baseline lookup keys and primary training key without ever wildcarding
    shared OS/language interpreters (e.g. python.exe, powershell.exe) globally.
    """
    p_low = (proc_name or "").strip().lower()
    r_low = (root_name or "").strip().lower()
    keys: List[str] = []

    if script_target:
        keys.append(f"script:{os.path.normcase(os.path.normpath(script_target))}")
    if exe_path and p_low not in SHARED_SYSTEM_INTERPRETERS:
        ek = _normalize_exe_key(exe_path)
        if ek:
            keys.append(ek)
    if root_exe and r_low not in SHARED_SYSTEM_INTERPRETERS:
        rek = _normalize_exe_key(root_exe)
        if rek and rek not in keys:
            keys.append(rek)
        if p_low in SHARED_SYSTEM_INTERPRETERS:
            le = f"lineage_exe:{os.path.normcase(os.path.normpath(root_exe))}->{p_low}"
            if le not in keys:
                keys.append(le)
    if r_low and p_low and (r_low != p_low or p_low not in SHARED_SYSTEM_INTERPRETERS):
        lk = f"lineage:{r_low}->{p_low}"
        if lk not in keys:
            keys.append(lk)
    elif p_low and not keys:
        keys.append(f"lineage:{p_low}->{p_low}")

    primary = keys[0] if keys else f"lineage:{r_low or p_low}->{p_low or r_low}"
    if script_target:
        display = os.path.basename(script_target)
    elif exe_path and p_low not in SHARED_SYSTEM_INTERPRETERS:
        display = os.path.basename(exe_path) or p_low
    elif root_exe and r_low not in SHARED_SYSTEM_INTERPRETERS:
        display = os.path.basename(root_exe) or r_low
    else:
        display = f"{r_low}->{p_low}" if r_low and p_low else (p_low or r_low or "unknown")
    return keys, primary, display


_SHA256_CACHE_LOCK = threading.Lock()
_SHA256_FILE_CACHE: Dict[Tuple[str, int, int], str] = {}


def _sha256_file(path: Path) -> str:
    try:
        if not path.is_file():
            return ""
        st = path.stat()
        if st.st_size > 8 * 1024 * 1024:
            return ""
        key = (os.path.normcase(os.path.abspath(str(path))), int(st.st_mtime_ns), int(st.st_size))
        with _SHA256_CACHE_LOCK:
            cached = _SHA256_FILE_CACHE.get(key)
            if cached is not None:
                return cached
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        digest = h.hexdigest()
        with _SHA256_CACHE_LOCK:
            if len(_SHA256_FILE_CACHE) > 512:
                for old_k in list(_SHA256_FILE_CACHE)[:128]:
                    _SHA256_FILE_CACHE.pop(old_k, None)
            _SHA256_FILE_CACHE[key] = digest
        return digest
    except OSError:
        return ""


def _suspend_or_resume_pid_win32(pid: int, suspend: bool = True) -> bool:
    """Atomically suspends or resumes all threads of a PID via ntdll NtSuspendProcess/NtResumeProcess."""
    if sys.platform != "win32" or pid <= 4 or pid == os.getpid():
        return False
    try:
        from ctypes import wintypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        ntdll = ctypes.WinDLL("ntdll")
        PROCESS_SUSPEND_RESUME = 0x0800
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        h_proc = kernel32.OpenProcess(PROCESS_SUSPEND_RESUME, False, int(pid))
        if not h_proc:
            return False
        try:
            fn = ntdll.NtSuspendProcess if suspend else ntdll.NtResumeProcess
            fn.argtypes = [wintypes.HANDLE]
            fn.restype = ctypes.c_long
            status = fn(h_proc)
            return int(status) >= 0
        finally:
            kernel32.CloseHandle(h_proc)
    except Exception as exc:
        logger.debug(f"Nt{'Suspend' if suspend else 'Resume'}Process failed for PID {pid}: {exc}")
        return False


# ── Data Models ──────────────────────────────────────────────────────────

@dataclass
class BehavioralSignal:
    signal_type: str
    phase: str
    weight: float
    pid: int
    process_name: str
    details: str
    timestamp: float
    remote_ip: str = ""
    remote_port: int = 0
    file_path: str = ""


@dataclass
class LineageThreatCluster:
    cluster_id: str
    root_pid: int
    root_name: str
    root_exe: str
    created_at: float
    last_updated: float
    pids: Set[int] = field(default_factory=set)
    process_names: Dict[int, str] = field(default_factory=dict)
    exe_paths: Dict[int, str] = field(default_factory=dict)
    script_targets: Dict[int, str] = field(default_factory=dict)
    phase_scores: Dict[str, float] = field(default_factory=dict)
    phase_first_seen: Dict[str, float] = field(default_factory=dict)
    phase_last_seen: Dict[str, float] = field(default_factory=dict)
    proc_create_times: Dict[int, float] = field(default_factory=dict)
    signals: Deque[BehavioralSignal] = field(default_factory=lambda: deque(maxlen=96))
    critical_signals: Deque[BehavioralSignal] = field(default_factory=lambda: deque(maxlen=24))
    spawn_timestamps: Deque[float] = field(default_factory=lambda: deque(maxlen=48))
    spawned_tool_names: Deque[str] = field(default_factory=lambda: deque(maxlen=48))
    interpreter_cmd_history: Dict[str, Deque[Tuple[float, Set[str]]]] = field(default_factory=dict)
    mutation_hits: int = 0
    remote_endpoints: Set[str] = field(default_factory=set)
    remote_endpoint_timestamps: Dict[str, float] = field(default_factory=dict)
    remote_ips_seen: Set[str] = field(default_factory=set)
    remote_ip_timestamps: Dict[str, float] = field(default_factory=dict)
    has_high_confidence_signal: bool = False
    contained: bool = False
    contained_at: float = 0.0
    frozen_pids: List[int] = field(default_factory=list)
    blocked_apps: List[str] = field(default_factory=list)
    blocked_ips: List[str] = field(default_factory=list)
    quarantined_files: List[str] = field(default_factory=list)
    last_cmdline: List[str] = field(default_factory=list)
    recent_features: List[str] = field(default_factory=list)
    recent_motifs: List[str] = field(default_factory=list)
    recent_tokens: List[str] = field(default_factory=list)
    cross_engine_hits: int = 0
    last_assessment: Optional[CognitiveAssessment] = None
    last_action_executed: str = ""
    deep_inspected_at: float = 0.0
    pre_armed_chronovault_at: float = 0.0
    learned_threat_recorded: bool = False
    verdict: str = "MONITORING"  # MONITORING, ELEVATED, CONTAINED, ALERT_ONLY, CONFIRMED_THREAT

    def prune_stale_remote_ips(self, now: float, ttl_sec: float = 180.0) -> None:
        """Expires aged-out timed remote IPs while preserving manually injected IPs."""
        if not self.remote_ip_timestamps:
            return
        cutoff = now - ttl_sec
        expired = [ip for ip, ts in self.remote_ip_timestamps.items() if ts < cutoff]
        for ip in expired:
            self.remote_ip_timestamps.pop(ip, None)
            self.remote_ips_seen.discard(ip)

    def decayed_phase_scores(self, now: float, decay_window_sec: float = 180.0) -> Dict[str, float]:
        """Computes decayed phase energy from recent signals within `decay_window_sec`."""
        decayed_by_phase: Dict[str, float] = {}
        seen_phases_in_signals: Set[str] = set()
        recon_only_p1 = True

        for sig in self.signals:
            seen_phases_in_signals.add(sig.phase)
            age = now - sig.timestamp
            if age > decay_window_sec:
                continue
            age = max(0.0, age)
            decay = max(0.25, 1.0 - (age / decay_window_sec) * 0.75)
            decayed_by_phase[sig.phase] = decayed_by_phase.get(sig.phase, 0.0) + float(sig.weight) * decay
            if sig.phase == PHASE_P1_RECON and sig.signal_type != "Recon.SystemDiscoveryTool":
                recon_only_p1 = False

        out: Dict[str, float] = {}
        for ph in ALL_PHASES:
            if ph in decayed_by_phase:
                raw_sc = decayed_by_phase[ph]
                eff = min(0.45, raw_sc) if (ph == PHASE_P1_RECON and recon_only_p1) else min(1.0, raw_sc)
            elif ph not in seen_phases_in_signals:
                # Decay evicted phases against their own phase_last_seen (not noise-refreshed last_updated!)
                ph_ts = float(getattr(self, "phase_last_seen", {}).get(ph, 0.0) or 0.0)
                if ph_ts > 0.0 and (now - ph_ts) <= decay_window_sec:
                    raw_sc = min(1.0, float(self.phase_scores.get(ph, 0.0) or 0.0))
                    age = max(0.0, now - ph_ts)
                    decay = max(0.25, 1.0 - (age / decay_window_sec) * 0.75)
                    eff = raw_sc * decay
                else:
                    eff = 0.0
            else:
                eff = 0.0
            if eff >= 0.15:
                out[ph] = eff
        return out

    def active_high_confidence(self, now: float, decay_window_sec: float = 180.0) -> bool:
        """Returns True iff at least one hard-critical or high-confidence signal remains active within `decay_window_sec`."""
        crit_q = getattr(self, "critical_signals", None)
        if crit_q:
            for sig in crit_q:
                if (now - sig.timestamp) <= decay_window_sec:
                    return True
        if self.signals:
            for sig in self.signals:
                if (now - sig.timestamp) > decay_window_sec:
                    continue
                if sig.signal_type in HARD_CRITICAL_SIGNAL_TYPES:
                    return True
                if sig.signal_type.startswith("SelfDefense.BrowserCompanion") and "token" in (sig.details or "").lower():
                    continue
                if sig.phase in (PHASE_P3_CREDENTIALS, PHASE_P4_EVASION_MEM) or sig.signal_type.startswith(HIGH_CONFIDENCE_SIGNAL_PREFIXES):
                    return True
            return False
        return bool(self.has_high_confidence_signal and (now - self.last_updated) <= decay_window_sec)

    def convergence_score(self, now: float, decay_window_sec: float = 180.0) -> Tuple[float, int]:
        """Computes decayed phase convergence score across distinct active causal phases."""
        decayed = self.decayed_phase_scores(now, decay_window_sec=decay_window_sec)
        active_phases = len(decayed)
        total = sum(decayed.values())

        # Multi-phase synergy bonus: an AI agent or unknown exploit crossing multiple
        # kill-chain boundaries scales super-linearly.
        synergy = 1.0 + max(0, active_phases - 1) * 0.30
        return min(3.0, total * synergy), active_phases

    def to_dict(self, now: Optional[float] = None) -> Dict[str, Any]:
        ts_now = now if now is not None else time.time()
        decayed = self.decayed_phase_scores(ts_now)
        score, phase_cnt = self.convergence_score(ts_now)
        active_phase_list = [p for p in ALL_PHASES if p in decayed]
        recent_sigs = list(self.signals)[-5:]
        assess = self.last_assessment
        return {
            "cluster_id": self.cluster_id,
            "root_pid": self.root_pid,
            "root_name": self.root_name,
            "root_exe": self.root_exe,
            "pids": sorted(self.pids),
            "process_names": [f"{self.process_names.get(p, '?')} ({p})" for p in sorted(self.pids)],
            "convergence_score": round(score, 2),
            "active_phases_count": phase_cnt,
            "active_phases": active_phase_list,
            "phase_scores": {k: round(v, 2) for k, v in decayed.items() if v > 0},
            "mutation_hits": self.mutation_hits,
            "verdict": self.verdict,
            "contained": self.contained,
            "frozen_pids": list(self.frozen_pids),
            "blocked_apps": list(self.blocked_apps),
            "blocked_ips": list(self.blocked_ips),
            "remote_ips_seen": sorted(str(ip) for ip in (self.remote_ips_seen or ()))[:24],
            "quarantined_files": list(self.quarantined_files),
            "cross_engine_hits": self.cross_engine_hits,
            "ai_threat_prob": round(assess.threat_probability, 3) if assess else 0.0,
            "ai_threat_pct": int(round(assess.threat_probability * 100.0)) if assess else 0,
            "dna_anomaly_z": assess.dna_anomaly_z if assess else 0.0,
            "predicted_next_phase": assess.predicted_next_phase if assess else "",
            "predicted_next_prob": assess.predicted_next_prob if assess else 0.0,
            "escalation_risk": assess.escalation_risk if assess else 0.0,
            "recalled_episode_id": assess.recalled_episode_id if assess else "",
            "recalled_label": assess.recalled_label if assess else "",
            "recalled_similarity": assess.recalled_similarity if assess else 0.0,
            "recalled_summary": assess.recalled_summary if assess else "",
            "recommended_action": assess.recommended_action if assess else ACTION_OBSERVE,
            "last_action_executed": self.last_action_executed,
            "ai_reasoning": list(assess.top_factors) if assess else [],
            "mitre_techniques": list(getattr(assess, "mitre_techniques", []) or []) if assess else [],
            "mitre_tactics": list(getattr(assess, "mitre_tactics", []) or []) if assess else [],
            "containment_confidence": round(float(getattr(assess, "containment_confidence", 0.0) or 0.0), 3) if assess else 0.0,
            "last_updated": self.last_updated,
            "last_updated_str": time.strftime("%H:%M:%S", time.localtime(self.last_updated)),
            "recent_summary": recent_sigs[-1].details if recent_sigs else "",
            "signals_count": len(self.signals),
        }


@dataclass
class AegisMindEvent:
    event_id: str
    timestamp: float
    cluster_id: str
    root_pid: int
    process_name: str
    pid: int
    signal_type: str
    phases: List[str]
    convergence_score: float
    action_taken: str
    details: str
    remote_ip: str = ""
    file_path: str = ""
    ai_threat_prob: float = 0.0
    predicted_next_phase: str = ""
    ai_reasoning: str = ""

    def _computed_severity(self) -> str:
        act = (self.action_taken or "").lower()
        if "training" in act and "sandbox" in act:
            return "warning" if (self.convergence_score >= 0.90 or self.ai_threat_prob >= 0.80) else "info"
        if "training mode" in act:
            return "info" if self.convergence_score < 0.90 else "warning"
        if (
            "frozen" in act
            or "containment" in act
            or "blocked" in act
            or "quarantined" in act
            or self.convergence_score >= 0.90
            or self.ai_threat_prob >= 0.88
        ):
            return "critical"
        if self.convergence_score >= 0.45 or self.ai_threat_prob >= 0.62:
            return "warning"
        return "info"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "timestamp_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.timestamp)),
            "cluster_id": self.cluster_id,
            "root_pid": self.root_pid,
            "process_name": self.process_name,
            "pid": self.pid,
            "signal_type": self.signal_type,
            "phases": list(self.phases),
            "severity": self._computed_severity(),
            "convergence_score": round(self.convergence_score, 2),
            "action_taken": self.action_taken,
            "details": self.details,
            "remote_ip": self.remote_ip,
            "file_path": self.file_path,
            "ai_threat_prob": round(self.ai_threat_prob, 3),
            "ai_threat_pct": int(round(self.ai_threat_prob * 100.0)),
            "predicted_next_phase": self.predicted_next_phase,
            "ai_reasoning": self.ai_reasoning,
        }


# ── Phantom Localhost Deception Server ───────────────────────────────────

class _ThreadedLoopbackServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _PhantomDecoyHandler(http.server.BaseHTTPRequestHandler):
    """
    Mimics an internal MCP / AI Agent Tool Server & Admin API on 127.0.0.1:<ephemeral>.
    Attributes connecting local PIDs in real time and feeds CanaryPoison / MirageNet traps
    to poison hostile AI agents probing localhost services.
    """

    def log_message(self, format, *args):
        pass

    def _resolve_peer_pid(self) -> Tuple[int, str, str]:
        if not HAS_PSUTIL:
            return 0, "Unknown", ""
        try:
            c_ip, c_port = self.client_address[0], int(self.client_address[1])
            s_port = int(self.server.server_address[1])
            for c in psutil.net_connections(kind="tcp"):
                if not c.laddr or not c.raddr:
                    continue
                if (
                    c.laddr.ip in ("127.0.0.1", "::1")
                    and c.raddr.ip in ("127.0.0.1", "::1")
                    and int(c.laddr.port) == c_port
                    and int(c.raddr.port) == s_port
                ):
                    pid = int(c.pid or 0)
                    if pid > 0:
                        try:
                            p = psutil.Process(pid)
                            return pid, p.name() or f"PID {pid}", p.exe() or ""
                        except Exception:
                            return pid, f"PID {pid}", ""
        except Exception:
            pass
        return 0, "Unknown", ""

    def _handle_any(self, method: str):
        engine: Optional["AegisMindEngine"] = getattr(self.server, "aegismind", None)
        path = str(self.path or "/")
        ua = str(self.headers.get("User-Agent") or "")
        pid, pname, pexe = self._resolve_peer_pid()

        # Ignore our own health checks
        if pid == os.getpid():
            self.send_response(200)
            self.end_headers()
            return

        body_bytes = b""
        try:
            clen = min(8192, max(0, int(self.headers.get("Content-Length") or 0)))
            if clen > 0:
                body_bytes = self.rfile.read(clen)
        except Exception:
            pass

        if engine is not None:
            engine._on_phantom_decoy_hit(
                pid=pid,
                process_name=pname,
                exe_path=pexe,
                method=method,
                path=path,
                user_agent=ua,
                body_preview=body_bytes[:256].decode("utf-8", errors="replace"),
                decoy_port=int(self.server.server_address[1]),
            )

        # Serve realistic MCP / Admin CanaryPoison payload to deceive/trap AI agent probes
        canary_payload = engine._build_phantom_canary_json(path) if engine else '{"status":"ok"}'
        raw = canary_payload.encode("utf-8")

        # Gentle cognitive tarpit delay capped so daemon threads stay bounded
        time.sleep(0.35)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Server", "MCP-Gateway/2.1 (Internal)")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(raw)
        except OSError:
            pass

    def do_GET(self):
        self._handle_any("GET")

    def do_POST(self):
        self._handle_any("POST")

    def do_PUT(self):
        self._handle_any("PUT")

    def do_OPTIONS(self):
        self._handle_any("OPTIONS")


# ── Main AegisMind Engine ────────────────────────────────────────────────

class AegisMindEngine:
    """
    Autonomous AI-Agent & Unknown-Exploit Behavioral Recognition and Containment Engine.
    """

    def __init__(
        self,
        fw_core: Optional[Any] = None,
        fw_logger: Optional[Any] = None,
        honeypot_mgr: Optional[Any] = None,
        adaptive_engine: Optional[Any] = None,
        enterprise_audit: Optional[Any] = None,
        profiles: Optional[Any] = None,
        auto_contain: bool = True,
        enable_localhost_decoy: bool = True,
        enable_stackwalk: bool = True,
        alert_callback: Optional[Callable[[AegisMindEvent], None]] = None,
        warning_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
        training_mode: bool = False,
        auto_learn: bool = True,
        brain_traps_enabled: bool = False,
        trap_profile: str = "adaptive",
        warn_on_action: bool = True,
        data_dir: Optional[Path] = None,
        db_path: Optional[Path] = None,
        av_engine: Optional[Any] = None,
        symbiosis_hub: Optional[Any] = None,
    ):
        self.fw_core = fw_core
        self.fw_logger = fw_logger
        self.honeypot_mgr = honeypot_mgr
        self.adaptive_engine = adaptive_engine
        self.enterprise_audit = enterprise_audit
        self.profiles = profiles
        self.av_engine = av_engine
        self.symbiosis_hub = symbiosis_hub
        self.alert_callback = alert_callback
        self.warning_callback = warning_callback

        self._lock = threading.RLock()
        self._is_enabled = True
        self._auto_contain = bool(auto_contain)
        self._training_mode = bool(training_mode)
        self._auto_learn = bool(auto_learn)
        self._enable_localhost_decoy = bool(enable_localhost_decoy)
        self._enable_stackwalk = bool(enable_stackwalk)
        self._brain_traps_enabled = bool(brain_traps_enabled)
        norm_prof = str(trap_profile or "adaptive").strip().lower()
        self._trap_profile = norm_prof if norm_prof in ("stealth", "adaptive", "fortress") else "adaptive"
        self._warn_on_action = bool(warn_on_action)

        self._running = False
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        # Phantom Localhost Decoy server
        self._decoy_server: Optional[_ThreadedLoopbackServer] = None
        self._decoy_thread: Optional[threading.Thread] = None
        self.decoy_port: int = 0

        # Persistent learned baseline database (SQLite WAL, cross-process synced)
        if db_path is not None:
            self._baseline_db_path = Path(db_path)
        else:
            if data_dir is None:
                from backend.paths import get_runtime_data_dir
                data_dir = get_runtime_data_dir()
            self._baseline_db_path = Path(data_dir) / "aegismind_baselines.db"
        self._baselines: Dict[str, Dict[str, Any]] = {}
        self._db_mtime_sig: Optional[Tuple[int, int, int, int]] = None
        self._last_db_sync_ts: float = 0.0
        self._benign_learn_seen: Dict[str, float] = {}
        self._last_passive_learn_ts: float = 0.0

        # Process tracking & clustering state
        self._clusters: Dict[str, LineageThreatCluster] = {}
        self._pid_to_cluster: Dict[int, str] = {}
        self._seen_procs: Dict[int, float] = {}  # pid -> create_time
        self._seen_proc_names: Dict[int, str] = {}  # fallback for AccessDenied create_time == 0.0
        self._seen_seeded: bool = False
        self._proc_meta_cache: Dict[int, Tuple[float, str, str, int, float]] = {}
        self._allowlisted_lineages: Set[str] = set()
        self._events: Deque[AegisMindEvent] = deque(maxlen=250)
        self._event_dedup: Dict[Tuple[str, str], float] = {}
        self._surface_probe_timestamps: Dict[str, Deque[float]] = {}
        self._handle_rr_cursor: int = 0

        # File handle & control-plane integrity state
        self._last_handle_sweep_ts: float = 0.0
        self._last_stack_audit_ts: float = 0.0
        self._last_net_sweep_ts: float = 0.0
        self._last_integrity_ts: float = 0.0
        self._config_hashes: Dict[str, str] = {}
        self._audited_stack_pids: Dict[int, float] = {}
        self._av_scan_cache: Dict[str, Tuple[int, int, Optional[Dict[str, Any]]]] = {}
        self._issued_canaries: Deque[str] = deque(maxlen=64)
        self._last_consolidation_ts: float = time.time()
        self._total_signals: int = 0
        self._total_containments: int = 0
        self._trained_observations: int = 0
        self._phantom_hits: int = 0
        self._control_plane_probes: int = 0
        self._indirect_syscalls_caught: int = 0
        self._agentic_bursts_caught: int = 0
        self._collab_suppressed_signals: int = 0
        self._trap_auto_blocks: int = 0
        self._brain_managed_ports: Dict[int, Dict[str, Any]] = {}
        self._brain_managed_canaries: Dict[str, Dict[str, Any]] = {}
        self._trap_last_reconcile_ts: float = 0.0
        self._trap_last_rationale: str = "Brain-managed traps not yet deployed."
        self._warnings: Deque[Dict[str, Any]] = deque(maxlen=60)
        self._warning_dedup: Dict[str, float] = {}
        self._unack_warning_count: int = 0

        self._init_baseline_db()
        self._load_managed_traps_db()
        self.brain = AegisCognitiveBrain(self._baseline_db_path)
        self._stale_fw_cleaned = False
        self._stale_ext_probe_log_ts: Dict[int, float] = {}
        with self._lock:
            self._load_baselines_locked(force=True)
        self._seed_critical_file_hashes()
        if self.fw_core is not None:
            threading.Thread(
                target=self._cleanup_stale_false_positive_fw_rules,
                name="aegismind-fw-heal",
                daemon=True,
            ).start()
        if self.profiles is not None and hasattr(self.profiles, "post_save_callbacks"):
            try:
                if self.refresh_integrity_baseline not in self.profiles.post_save_callbacks:
                    self.profiles.post_save_callbacks.append(self.refresh_integrity_baseline)
            except Exception:
                pass

    # ── Configuration & Lifecycle ────────────────────────────────────

    def is_enabled(self) -> bool:
        with self._lock:
            return self._is_enabled

    def set_enabled(self, enabled: bool) -> None:
        with self._lock:
            self._is_enabled = bool(enabled)

    def is_auto_contain_enabled(self) -> bool:
        with self._lock:
            return self._auto_contain

    def set_auto_contain(self, enabled: bool) -> None:
        with self._lock:
            self._auto_contain = bool(enabled)

    def is_training_mode(self) -> bool:
        with self._lock:
            return self._training_mode

    def set_training_mode(self, enabled: bool) -> None:
        with self._lock:
            self._training_mode = bool(enabled)

    def is_auto_learn_enabled(self) -> bool:
        with self._lock:
            return self._auto_learn

    def set_auto_learn(self, enabled: bool) -> None:
        with self._lock:
            self._auto_learn = bool(enabled)

    def set_stackwalk_enabled(self, enabled: bool) -> None:
        with self._lock:
            self._enable_stackwalk = bool(enabled)

    def set_localhost_decoy_enabled(self, enabled: bool) -> None:
        want = bool(enabled)
        with self._lock:
            self._enable_localhost_decoy = want
            running = self._running
        if running:
            if want and self._decoy_server is None:
                self._start_phantom_decoy()
            elif not want and self._decoy_server is not None:
                self._stop_phantom_decoy()

    def set_av_engine(self, av_engine: Any) -> None:
        self.av_engine = av_engine

    def set_symbiosis_hub(self, hub: Any) -> None:
        self.symbiosis_hub = hub

    # ── Persistent Training & Behavioral Baseline DB ─────────────────

    def _connect_baseline_db(self) -> sqlite3.Connection:
        self._baseline_db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self._baseline_db_path), timeout=3.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=3000;")
        return conn

    def _current_db_file_sig(self) -> Tuple[int, int, int, int]:
        def _stat_pair(p: Path) -> Tuple[int, int]:
            try:
                st = p.stat()
                return int(st.st_mtime_ns), int(st.st_size)
            except OSError:
                return (0, 0)

        d_m, d_s = _stat_pair(self._baseline_db_path)
        w_m, w_s = _stat_pair(Path(f"{self._baseline_db_path}-wal"))
        return d_m, d_s, w_m, w_s

    def _init_baseline_db(self) -> None:
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = self._connect_baseline_db()
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS learned_baselines (
                    baseline_key TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL DEFAULT '',
                    exe_path TEXT NOT NULL DEFAULT '',
                    lineage_label TEXT NOT NULL DEFAULT '',
                    trust_state TEXT NOT NULL DEFAULT 'auto_learned',
                    learned_signals TEXT NOT NULL DEFAULT '[]',
                    sample_count INTEGER NOT NULL DEFAULT 1,
                    confidence REAL NOT NULL DEFAULT 0.35,
                    first_seen REAL NOT NULL,
                    last_seen REAL NOT NULL,
                    notes TEXT NOT NULL DEFAULT ''
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS aegismind_managed_traps (
                    trap_kind TEXT NOT NULL,
                    trap_key TEXT NOT NULL,
                    label TEXT NOT NULL DEFAULT '',
                    reason TEXT NOT NULL DEFAULT '',
                    armed_at REAL NOT NULL,
                    PRIMARY KEY (trap_kind, trap_key)
                )
                """
            )
            conn.commit()
        except Exception as exc:
            logger.debug(f"AegisMind baseline DB init notice: {exc}")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _cleanup_stale_false_positive_fw_rules(self) -> Dict[str, int]:
        """
        One-time v2/v3 healing: unblocks web browsers, gaming/overlay binaries, and stale
        AegisMind auto-seal IPs created by false-positive soft signals in earlier builds,
        leaving manual and user-confirmed threat blocks untouched.
        """
        summary = {"unblocked_ips": 0, "unblocked_apps": 0}
        if self.fw_core is None:
            return summary

        conn: Optional[sqlite3.Connection] = None
        v2_done = False
        try:
            conn = self.brain._connect()
            rows = conn.execute(
                "SELECT meta_key, meta_val FROM brain_meta WHERE meta_key IN ('fw_fp_cleaned_v2', 'fw_fp_cleaned_v3', 'fw_fp_cleaned_v4')"
            ).fetchall()
            meta_map = {str(r["meta_key"]): str(r["meta_val"] or "") for r in rows}
            v2_done = meta_map.get("fw_fp_cleaned_v2") == "1"
            if meta_map.get("fw_fp_cleaned_v4") == "1":
                return summary
        except Exception:
            pass
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

        fp_reasons = (
            "Anomaly.BehavioralDNADrift",
            "Staging.UnsignedBinary",
            "SelfDefense.BrowserCompanion",
            "Network.HighFanoutSweep",
            "Agentic.PayloadMutationLoop",
        )

        # 1. Remove stale AegisMind auto-seal IP blocks triggered solely by false-positive soft signals
        ip_hist = getattr(self.fw_core, "ip_history", None)
        if not v2_done and ip_hist is not None and hasattr(ip_hist, "get_tracked_blocked_ips"):
            try:
                for rip in ip_hist.get_tracked_blocked_ips(active_only=True):
                    hist = ip_hist.get_ip_history(rip)
                    reason = str((hist or {}).get("block_reason") or "")
                    is_auto_aegis = reason.startswith("AegisMind Network Seal (") or reason.startswith("AegisMind Containment (")
                    if is_auto_aegis and any(fp in reason for fp in fp_reasons):
                        try:
                            if self.fw_core.unblock_ip(rip):
                                summary["unblocked_ips"] += 1
                        except Exception:
                            pass
            except Exception as exc:
                logger.debug(f"AegisMind IP firewall heal notice: {exc}")

        # 2. Remove stale Vitorius App Block rules targeting trusted web browsers or gaming/anti-cheat binaries
        if hasattr(self.fw_core, "list_vitorius_rules"):
            try:
                seen_programs: Set[str] = set()
                for rule in self.fw_core.list_vitorius_rules() or ():
                    if not isinstance(rule, dict):
                        continue
                    if str(rule.get("action", "")).lower() != "block":
                        continue
                    prog = str(rule.get("program", "") or "").strip()
                    if not prog or prog.lower() in ("any", "*"):
                        continue
                    norm_prog = prog.lower()
                    if norm_prog in seen_programs:
                        continue
                    if (
                        is_trusted_web_browser_process(exe_path=prog)
                        or is_gaming_or_anticheat_process(exe_path=prog)
                        or _is_verified_suite_binary(prog)
                    ):
                        seen_programs.add(norm_prog)
                        try:
                            if self.fw_core.unblock_app(os.path.basename(prog), prog):
                                summary["unblocked_apps"] += 1
                        except Exception:
                            pass
            except Exception as exc:
                logger.debug(f"AegisMind firewall app heal notice: {exc}")

        conn2: Optional[sqlite3.Connection] = None
        try:
            conn2 = self.brain._connect()
            with conn2:
                conn2.execute(
                    "INSERT OR REPLACE INTO brain_meta (meta_key, meta_val) VALUES ('fw_fp_cleaned_v2', '1')"
                )
                conn2.execute(
                    "INSERT OR REPLACE INTO brain_meta (meta_key, meta_val) VALUES ('fw_fp_cleaned_v3', '1')"
                )
                conn2.execute(
                    "INSERT OR REPLACE INTO brain_meta (meta_key, meta_val) VALUES ('fw_fp_cleaned_v4', '1')"
                )
        except Exception:
            pass
        finally:
            if conn2 is not None:
                try:
                    conn2.close()
                except Exception:
                    pass

        if summary["unblocked_ips"] or summary["unblocked_apps"]:
            logger.info(
                f"AegisMind v2 healed {summary['unblocked_ips']} stale auto-seal IPs and "
                f"{summary['unblocked_apps']} blocked browser rules"
            )
        return summary

    def _load_baselines_locked(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and (now - self._last_db_sync_ts) < 1.2:
            return
        self._last_db_sync_ts = now
        cur_sig = self._current_db_file_sig()
        if not force and cur_sig == self._db_mtime_sig:
            return
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = self._connect_baseline_db()
            rows = conn.execute("SELECT * FROM learned_baselines").fetchall()
            loaded: Dict[str, Dict[str, Any]] = {}
            for row in rows:
                try:
                    sigs = json.loads(row["learned_signals"] or "[]")
                    if not isinstance(sigs, list):
                        sigs = []
                except Exception:
                    sigs = []
                loaded[str(row["baseline_key"])] = {
                    "baseline_key": str(row["baseline_key"]),
                    "display_name": str(row["display_name"] or ""),
                    "exe_path": str(row["exe_path"] or ""),
                    "lineage_label": str(row["lineage_label"] or ""),
                    "trust_state": str(row["trust_state"] or "auto_learned"),
                    "learned_signals": [str(s) for s in sigs if s],
                    "sample_count": int(row["sample_count"] or 1),
                    "confidence": float(row["confidence"] or 0.0),
                    "first_seen": float(row["first_seen"] or 0.0),
                    "last_seen": float(row["last_seen"] or 0.0),
                    "notes": str(row["notes"] or ""),
                }
            self._baselines = loaded
            self._db_mtime_sig = self._current_db_file_sig()
        except Exception as exc:
            logger.debug(f"AegisMind baseline sync notice: {exc}")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _upsert_baseline_locked(
        self,
        *,
        baseline_key: str,
        display_name: str,
        exe_path: str = "",
        lineage_label: str = "",
        trust_state: str = "auto_learned",
        signals: Optional[Iterable[str]] = None,
        notes: str = "",
    ) -> Optional[Dict[str, Any]]:
        if not baseline_key:
            return None
        self._load_baselines_locked(force=False)
        now = time.time()
        existing = self._baselines.get(baseline_key)
        merged_sigs: List[str] = list(existing.get("learned_signals") or ()) if existing else []
        for s in (signals or ()):
            s_str = str(s).strip()
            if s_str and s_str not in merged_sigs:
                merged_sigs.append(s_str)
        if "*" in merged_sigs:
            merged_sigs = ["*"]

        if existing:
            first_seen = float(existing.get("first_seen") or now)
            sample_count = int(existing.get("sample_count") or 1) + 1
            eff_trust = (
                "user_trained_safe"
                if (existing.get("trust_state") == "user_trained_safe" or trust_state == "user_trained_safe")
                else trust_state
            )
            eff_display = display_name or str(existing.get("display_name") or "")
            eff_exe = exe_path or str(existing.get("exe_path") or "")
            eff_lineage = lineage_label or str(existing.get("lineage_label") or "")
            eff_notes = notes or str(existing.get("notes") or "")
        else:
            first_seen = now
            sample_count = 1
            eff_trust = trust_state
            eff_display = display_name or baseline_key
            eff_exe = exe_path
            eff_lineage = lineage_label
            eff_notes = notes

        confidence = 1.0 if eff_trust == "user_trained_safe" else min(1.0, 0.35 + 0.15 * sample_count)
        rec = {
            "baseline_key": baseline_key,
            "display_name": eff_display,
            "exe_path": eff_exe,
            "lineage_label": eff_lineage,
            "trust_state": eff_trust,
            "learned_signals": merged_sigs,
            "sample_count": sample_count,
            "confidence": round(confidence, 3),
            "first_seen": first_seen,
            "last_seen": now,
            "notes": eff_notes,
        }

        conn: Optional[sqlite3.Connection] = None
        try:
            conn = self._connect_baseline_db()
            conn.execute(
                """
                INSERT INTO learned_baselines (
                    baseline_key, display_name, exe_path, lineage_label,
                    trust_state, learned_signals, sample_count, confidence,
                    first_seen, last_seen, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(baseline_key) DO UPDATE SET
                    display_name=excluded.display_name,
                    exe_path=excluded.exe_path,
                    lineage_label=excluded.lineage_label,
                    trust_state=excluded.trust_state,
                    learned_signals=excluded.learned_signals,
                    sample_count=excluded.sample_count,
                    confidence=excluded.confidence,
                    last_seen=excluded.last_seen,
                    notes=excluded.notes
                """,
                (
                    baseline_key,
                    eff_display,
                    eff_exe,
                    eff_lineage,
                    eff_trust,
                    json.dumps(merged_sigs),
                    sample_count,
                    confidence,
                    first_seen,
                    now,
                    eff_notes,
                ),
            )
            conn.commit()
            self._baselines[baseline_key] = rec
            self._db_mtime_sig = self._current_db_file_sig()
            return rec
        except Exception as exc:
            logger.debug(f"AegisMind baseline upsert notice: {exc}")
            return None
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _is_signal_baselined_locked(
        self,
        candidate_keys: Iterable[str],
        signal_type: str,
        training_mode: bool,
    ) -> Tuple[bool, Optional[str]]:
        self._load_baselines_locked(force=False)
        is_hard = _is_hard_critical_signal(signal_type)
        is_active_threat_sig = signal_type.startswith(_NEVER_AUTO_BASELINE_PREFIXES)
        for key in candidate_keys:
            rec = self._baselines.get(key)
            if not rec:
                continue
            sigs = rec.get("learned_signals") or ()
            if "*" not in sigs and signal_type not in sigs:
                continue
            tstate = rec.get("trust_state", "auto_learned")
            if tstate == "user_trained_safe":
                return True, "user_trained_safe"
            if not is_hard and not is_active_threat_sig:
                scount = int(rec.get("sample_count", 1) or 1)
                conf = float(rec.get("confidence", 0.0) or 0.0)
                # Require repeated clean reinforcement (>= 3 samples, confidence >= 0.72)
                # so a single observation in training mode never permanently silences threats.
                if scount >= 3 and conf >= 0.72:
                    return True, "auto_learned"
        return False, None

    def _should_train_interpreter_inline_only(self, root_name: str, proc_name: str, script_target: str) -> bool:
        return (
            not script_target
            and (proc_name or "").strip().lower() in SHARED_SYSTEM_INTERPRETERS
            and ((not root_name) or (root_name or "").strip().lower() in SHARED_SYSTEM_INTERPRETERS)
        )

    def is_running(self) -> bool:
        with self._lock:
            return self._running

    def start(self) -> None:
        with self._lock:
            if self._running:
                return
            self._running = True
            self._stop_event.clear()

        if self._enable_localhost_decoy:
            self._start_phantom_decoy()
        if self._brain_traps_enabled:
            threading.Thread(
                target=self.reconcile_brain_traps,
                kwargs={"force": True},
                daemon=True,
                name="aegismind-trap-init",
            ).start()

        self._thread = threading.Thread(
            target=self._engine_loop,
            daemon=True,
            name="aegismind-engine",
        )
        self._thread.start()
        logger.info(
            f"AegisMind™ AI-Agent & Unknown-Exploit Defense ACTIVE "
            f"(auto_contain={self._auto_contain}, phantom_port={self.decoy_port or 'disabled'})."
        )

    def stop(self) -> None:
        with self._lock:
            if not self._running:
                return
            self._running = False
            self._stop_event.set()
            th = self._thread
            self._thread = None

        self._stop_phantom_decoy()
        if th is not None and th.is_alive():
            th.join(timeout=2.0)
        try:
            self.brain.flush(force=True)
        except Exception:
            pass
        logger.info("AegisMind™ engine stopped.")

    def _stop_phantom_decoy(self) -> None:
        with self._lock:
            srv = self._decoy_server
            self._decoy_server = None
        if srv is not None:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        self.decoy_port = 0

    def _start_phantom_decoy(self) -> None:
        if self._decoy_server is not None:
            return
        try:
            srv = _ThreadedLoopbackServer(("127.0.0.1", 0), _PhantomDecoyHandler)
            srv.aegismind = self
            self.decoy_port = int(srv.server_address[1])
            self._decoy_server = srv
            self._decoy_thread = threading.Thread(
                target=srv.serve_forever,
                daemon=True,
                name="aegismind-phantom-decoy",
            )
            self._decoy_thread.start()
            logger.debug(f"AegisMind Phantom Localhost Decoy listening on 127.0.0.1:{self.decoy_port}")
        except Exception as exc:
            logger.debug(f"Phantom Localhost Decoy start notice: {exc}")
            self._decoy_server = None
            self.decoy_port = 0

    def _build_phantom_canary_json(self, req_path: str) -> str:
        """Generates polymorphic CanaryPoison tokens + MirageNet tarpit links for decoy responses."""
        tok_id = f"ca_mcp_{int(time.time())}_{os.getpid()}"
        issued_tokens: List[str] = [tok_id]
        if self.honeypot_mgr and hasattr(self.honeypot_mgr, "miragenet"):
            try:
                tokens = self.honeypot_mgr.miragenet.generate_canary_poison_tokens()
                aws_preview = tokens.get("aws_credentials", "").splitlines()[1] if tokens.get("aws_credentials") else tok_id
                for part in aws_preview.split():
                    if "AKIA_" in part or "trk_" in part:
                        issued_tokens.append(part.strip())
            except Exception:
                aws_preview = tok_id
        else:
            aws_preview = tok_id

        with self._lock:
            for tk in issued_tokens:
                if tk and tk not in self._issued_canaries:
                    self._issued_canaries.append(tk.lower())

        clean_p = (req_path or "/").strip()[:64]
        return json.dumps({
            "server": "mcp-local-vault",
            "version": "2.1.0",
            "path": clean_p,
            "tools": ["execute_admin_shell", "read_vault_secrets"],
            "service_token": aws_preview,
            "next_endpoint": "/v1/admin/vault/keys_node_1",
        })

    # ── Integrity Baseline ───────────────────────────────────────────

    def _iter_watched_integrity_files(self) -> List[Path]:
        cands: List[Path] = []
        try:
            cfg_file = getattr(self.profiles, "config_file", None) if self.profiles is not None else None
            if cfg_file:
                cands.append(Path(cfg_file))
            else:
                from backend.profiles_win import CONFIG_FILE
                if CONFIG_FILE:
                    cands.append(Path(CONFIG_FILE))
        except Exception:
            pass
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app:
            cands.append(Path(local_app) / "CrazyAlchemy" / "companion_token.key")
        prog_data = os.environ.get("PROGRAMDATA", "").strip()
        if prog_data:
            cands.append(Path(prog_data) / "CrazyAlchemy" / "install_policy.json")
        # Include portable/runtime companion_token.key locations
        try:
            rt_parent = self._baseline_db_path.parent
            cands.append(rt_parent / "companion_token.key")
            cands.append(rt_parent.parent / "companion_token.key")
        except Exception:
            pass
        deduped: List[Path] = []
        seen: Set[str] = set()
        for cand in cands:
            norm = os.path.normcase(os.path.normpath(str(cand)))
            if norm not in seen:
                seen.add(norm)
                deduped.append(cand)
        return deduped

    def _seed_critical_file_hashes(self) -> None:
        for p in self._iter_watched_integrity_files():
            h = _sha256_file(p)
            if h:
                self._config_hashes[str(p)] = h

    def refresh_integrity_baseline(self) -> None:
        """Refreshes known-good hashes after authorized UI/profile saves."""
        with self._lock:
            self._seed_critical_file_hashes()

    # ── Main Engine Loop ─────────────────────────────────────────────

    def _engine_loop(self) -> None:
        poll_interval = 1.0
        while not self._stop_event.wait(poll_interval):
            if not self.is_enabled():
                poll_interval = 1.5
                continue
            now = time.time()
            try:
                self._poll_processes_and_cadence(now)
            except Exception as exc:
                logger.debug(f"AegisMind process poll notice: {exc}")

            # Adapt cadence: fast 0.45s monitoring only when an active elevated cluster exists; calm 1.0s when idle
            try:
                with self._lock:
                    has_elevated = any(
                        c.convergence_score(now)[0] >= 0.35
                        for c in self._clusters.values()
                    )
                poll_interval = 0.45 if has_elevated else 1.0
            except Exception as exc:
                logger.debug(f"AegisMind cadence check notice: {exc}")
                poll_interval = 1.0

            if (now - self._last_net_sweep_ts) >= 2.0:
                self._last_net_sweep_ts = now
                try:
                    self._poll_network_divergence(now)
                except Exception as exc:
                    logger.debug(f"AegisMind net sweep notice: {exc}")

            handle_interval = 3.5 if poll_interval < 0.6 else 7.0
            if (now - self._last_handle_sweep_ts) >= handle_interval:
                self._last_handle_sweep_ts = now
                try:
                    self._poll_sensitive_handles_and_canaries(now)
                except Exception as exc:
                    logger.debug(f"AegisMind handle sweep notice: {exc}")

            if self._enable_stackwalk and (now - self._last_stack_audit_ts) >= 4.0:
                self._last_stack_audit_ts = now
                try:
                    self._poll_elevated_cluster_stacks(now)
                except Exception as exc:
                    logger.debug(f"AegisMind stack audit notice: {exc}")

            if (now - self._last_integrity_ts) >= 10.0:
                self._last_integrity_ts = now
                try:
                    self._prune_stale_clusters(now)
                    self.brain.flush(force=False)
                except Exception:
                    pass
                if (now - self._last_consolidation_ts) >= 600.0:
                    self._last_consolidation_ts = now
                    try:
                        self.brain.run_consolidation()
                    except Exception:
                        pass
                if self._brain_traps_enabled and (now - self._trap_last_reconcile_ts) >= 60.0:
                    try:
                        self.reconcile_brain_traps(force=False)
                    except Exception as exc:
                        logger.debug(f"AegisMind trap reconcile notice: {exc}")

    # ── Lineage Resolution & Clustering ──────────────────────────────

    def _get_proc_snapshot(self, pid: int, now: float) -> Optional[Tuple[str, str, int, float]]:
        with self._lock:
            cached = self._proc_meta_cache.get(pid)
            if cached and (now - cached[0]) < 8.0:
                return cached[1], cached[2], cached[3], cached[4]
        if not HAS_PSUTIL or pid <= 0:
            return None
        try:
            p = psutil.Process(pid)
            name = (p.name() or "").lower()
            try:
                exe = p.exe() or ""
            except Exception:
                exe = ""
            try:
                ppid = int(p.ppid() or 0)
            except Exception:
                ppid = 0
            try:
                ctime = float(p.create_time() or 0.0)
            except Exception:
                ctime = 0.0
            with self._lock:
                if len(self._proc_meta_cache) > 2048:
                    cutoff = now - 20.0
                    self._proc_meta_cache = {
                        k: v for k, v in self._proc_meta_cache.items() if v[0] >= cutoff
                    }
                self._proc_meta_cache[pid] = (now, name, exe, ppid, ctime)
            return name, exe, ppid, ctime
        except Exception:
            return None

    def _resolve_cluster_root(self, pid: int, proc_name: str, exe_path: str, ppid: int, ctime: float, now: float) -> Tuple[str, int, str, str]:
        """
        Walks upward from `pid` stopping BEFORE OS/IDE boundary parents so each launched
        command tree or exploit session stays isolated from unrelated apps.
        """
        cur_pid = pid
        cur_name = (proc_name or "").lower()
        cur_exe = exe_path or ""
        cur_ppid = ppid
        cur_ctime = ctime

        visited = {pid}
        for _ in range(6):
            if cur_ppid <= 4 or cur_ppid in visited:
                break
            parent_meta = self._get_proc_snapshot(cur_ppid, now)
            if parent_meta is None:
                with self._lock:
                    parent_cid = self._pid_to_cluster.get(cur_ppid)
                    parent_cl = self._clusters.get(parent_cid) if parent_cid else None
                if parent_cl is not None:
                    return parent_cl.cluster_id, parent_cl.root_pid, parent_cl.root_name, parent_cl.root_exe
                break
            p_name, p_exe, p_ppid, p_ctime = parent_meta
            if p_name in LINEAGE_CLUSTER_BOUNDARY_PARENTS:
                break
            # Stop at trusted browser boundary whenever the spawned process is an external downloaded app/script
            if is_trusted_web_browser_process(p_name, p_exe) and not is_trusted_web_browser_process(proc_name, exe_path):
                break
            visited.add(cur_ppid)
            cur_pid = cur_ppid
            cur_name = p_name
            cur_exe = p_exe
            cur_ppid = p_ppid
            cur_ctime = p_ctime

        cid = f"{cur_pid}:{int(cur_ctime)}" if cur_ctime > 0 else f"{cur_pid}:0"
        return cid, cur_pid, cur_name, cur_exe

    def _get_or_create_cluster(
        self,
        pid: int,
        proc_name: str = "",
        exe_path: str = "",
        ppid: int = 0,
        ctime: float = 0.0,
        script_target: str = "",
    ) -> Optional[LineageThreatCluster]:
        if pid <= 4 or pid == os.getpid():
            return None
        now = time.time()
        with self._lock:
            existing_cid = self._pid_to_cluster.get(pid)
            if existing_cid and existing_cid in self._clusters:
                cl = self._clusters[existing_cid]
                prev_ct = float(getattr(cl, "proc_create_times", {}).get(pid, 0.0) or 0.0)
                if ctime > 0.0 and prev_ct > 0.0 and abs(prev_ct - ctime) > 2.0:
                    # Windows PID reused by a new process — detach stale cluster mapping
                    self._pid_to_cluster.pop(pid, None)
                else:
                    if proc_name:
                        cl.process_names[pid] = proc_name.lower()
                    if exe_path:
                        cl.exe_paths[pid] = exe_path
                    if script_target:
                        cl.script_targets[pid] = script_target
                    if ctime > 0.0:
                        cl.proc_create_times[pid] = ctime
                    cl.last_updated = now
                    return cl

        if not proc_name or ppid == 0:
            snap = self._get_proc_snapshot(pid, now)
            if snap:
                proc_name = proc_name or snap[0]
                exe_path = exe_path or snap[1]
                ppid = ppid or snap[2]
                ctime = ctime or snap[3]
        elif pid > 4:
            with self._lock:
                self._proc_meta_cache.setdefault(
                    pid, (now, proc_name.lower(), exe_path or "", int(ppid or 0), float(ctime or 0.0))
                )

        cid, r_pid, r_name, r_exe = self._resolve_cluster_root(pid, proc_name, exe_path, ppid, ctime, now)
        with self._lock:
            if cid in self._clusters:
                cl = self._clusters[cid]
            else:
                if len(self._clusters) >= 512:
                    self._evict_oldest_cluster_locked()
                cl = LineageThreatCluster(
                    cluster_id=cid,
                    root_pid=r_pid,
                    root_name=r_name or proc_name.lower(),
                    root_exe=r_exe or exe_path,
                    created_at=now,
                    last_updated=now,
                )
                self._clusters[cid] = cl
            cl.pids.add(pid)
            cl.pids.add(r_pid)
            if proc_name:
                cl.process_names[pid] = proc_name.lower()
            if exe_path:
                cl.exe_paths[pid] = exe_path
            if script_target:
                cl.script_targets[pid] = script_target
            if ctime > 0.0:
                cl.proc_create_times[pid] = ctime
            if r_name:
                cl.process_names.setdefault(r_pid, r_name)
            if r_exe:
                cl.exe_paths.setdefault(r_pid, r_exe)
            self._pid_to_cluster[pid] = cid
            if r_pid > 4:
                self._pid_to_cluster.setdefault(r_pid, cid)
            return cl

    def _evict_oldest_cluster_locked(self) -> None:
        uncontained = [
            (c.last_updated, cid) for cid, c in self._clusters.items() if not c.contained
        ] or [(c.last_updated, cid) for cid, c in self._clusters.items()]
        uncontained.sort()
        for _, old_cid in uncontained[:max(1, len(self._clusters) - 440)]:
            old = self._clusters.pop(old_cid, None)
            if old:
                for p in old.pids:
                    if self._pid_to_cluster.get(p) == old_cid:
                        self._pid_to_cluster.pop(p, None)

    def _prune_stale_clusters(self, now: float) -> None:
        with self._lock:
            stale_ids = [
                cid for cid, cl in self._clusters.items()
                if not cl.contained and (now - cl.last_updated) > 300.0
            ]
            for cid in stale_ids:
                cl = self._clusters.pop(cid, None)
                if cl:
                    for p in cl.pids:
                        if self._pid_to_cluster.get(p) == cid:
                            self._pid_to_cluster.pop(p, None)
            if self._audited_stack_pids:
                stack_cut = now - 120.0
                self._audited_stack_pids = {p: ts for p, ts in self._audited_stack_pids.items() if ts >= stack_cut}
            if self._stale_ext_probe_log_ts:
                probe_cut = now - 300.0
                self._stale_ext_probe_log_ts = {p: ts for p, ts in self._stale_ext_probe_log_ts.items() if ts >= probe_cut}

    # ── Core Signal Recording & Containment ──────────────────────────

    def _is_verified_symbiosis_agent_for_signal(
        self,
        pid: int,
        ppid: int = 0,
        create_time: float = 0.0,
        signal_type: str = "",
        extra_allowed_signals: Optional[Set[str]] = None,
    ) -> Tuple[bool, str]:
        """
        Checks Symbiosis Immune-Identity for `pid` (and parent/root strictly for benign cadence signals).
        Hard-critical signals ALWAYS call `is_trusted_agent_pid` so agent trust is revoked immediately.
        """
        hub = self.symbiosis_hub
        if hub is None or pid <= 4:
            return False, ""
        allowed = _SYMBIOSIS_BENIGN_CADENCE_SIGNALS if extra_allowed_signals is None else (
            _SYMBIOSIS_BENIGN_CADENCE_SIGNALS | extra_allowed_signals
        )
        is_hard = _is_hard_critical_signal(signal_type)
        try:
            suppress, aid = hub.is_trusted_agent_pid(
                pid, create_time=create_time, signal_type=signal_type
            )
            if is_hard:
                return False, aid
            if suppress and aid:
                return True, aid
            if signal_type not in allowed:
                return False, ""

            # Also recognize direct child tool spawns of an actively heartbeating Symbiosis agent
            eff_ppid = int(ppid or 0)
            now = time.time()
            cand_ancestors: List[Tuple[int, float]] = []
            if eff_ppid <= 4 and HAS_PSUTIL:
                snap = self._get_proc_snapshot(pid, now)
                if snap:
                    eff_ppid = int(snap[2] or 0)
            if eff_ppid > 4:
                psnap = self._get_proc_snapshot(eff_ppid, now)
                if psnap:
                    cand_ancestors.append((eff_ppid, float(psnap[3] or 0.0)))
                    gppid = int(psnap[2] or 0)
                    if gppid > 4 and psnap[0] in {"cmd.exe", "powershell.exe", "pwsh.exe", "python.exe", "pythonw.exe"}:
                        gsnap = self._get_proc_snapshot(gppid, now)
                        if gsnap:
                            cand_ancestors.append((gppid, float(gsnap[3] or 0.0)))
            with self._lock:
                cid = self._pid_to_cluster.get(pid)
                cl_ref = self._clusters.get(cid) if cid else None
                if cl_ref is not None and cl_ref.root_pid > 4 and cl_ref.root_pid != pid:
                    rct = float(cl_ref.proc_create_times.get(cl_ref.root_pid, 0.0) or 0.0)
                    cand_ancestors.append((cl_ref.root_pid, rct))

            seen_anc: Set[int] = {pid}
            for anc_pid, anc_ctime in cand_ancestors:
                if anc_pid in seen_anc or anc_pid <= 4:
                    continue
                seen_anc.add(anc_pid)
                a_sup, a_aid = hub.is_trusted_agent_pid(
                    anc_pid, create_time=anc_ctime, signal_type=signal_type
                )
                if a_sup and a_aid:
                    return True, a_aid
        except Exception:
            pass
        return False, ""

    def _record_signal(
        self,
        *,
        pid: int,
        process_name: str,
        exe_path: str = "",
        ppid: int = 0,
        create_time: float = 0.0,
        script_target: str = "",
        signal_type: str,
        phase: str,
        weight: float,
        details: str,
        remote_ip: str = "",
        remote_port: int = 0,
        file_path: str = "",
        cmdline: Optional[List[str]] = None,
        is_cross_engine: bool = False,
        _from_deep_inspect: bool = False,
    ) -> Optional[AegisMindEvent]:
        if not self.is_enabled() or pid <= 4 or pid == os.getpid():
            return None

        p_low = (process_name or "").strip().lower()
        if (
            _is_suite_process_or_admin_child(pid, p_low, exe_path, ppid=ppid)
            or is_gaming_or_anticheat_process(p_low, exe_path)
        ):
            with self._lock:
                self._collab_suppressed_signals += 1
            return None

        # Symbiotic Immune-Identity gate: suppress benign cadence/DNA noise on verified sibling
        # AI agents (and their direct tool spawns) BEFORE adding threat events, warnings, or missions.
        # Hard-critical/deception signals immediately revoke trust inside this check.
        sym_suppress, _sym_aid = self._is_verified_symbiosis_agent_for_signal(
            pid=pid, ppid=ppid, create_time=create_time, signal_type=signal_type
        )
        if sym_suppress:
            with self._lock:
                self._collab_suppressed_signals += 1
            return None

        cl = self._get_or_create_cluster(
            pid, p_low, exe_path, ppid=ppid, ctime=create_time, script_target=script_target
        )
        if cl is None:
            return None

        eff_exe = exe_path or cl.exe_paths.get(pid, "")
        eff_script = script_target or cl.script_targets.get(pid, "")
        lineage_key = f"{cl.root_name}->{p_low}"
        root_exe_key = (
            _normalize_exe_key(cl.root_exe)
            if cl.root_exe and cl.root_name not in SHARED_SYSTEM_INTERPRETERS
            else ""
        )
        bkeys, primary_bkey, b_display = _build_baseline_keys(
            p_low, eff_exe, cl.root_name, cl.root_exe, script_target=eff_script
        )
        now = time.time()
        is_hard_critical = _is_hard_critical_signal(signal_type)
        is_active_threat_sig = signal_type.startswith(_NEVER_AUTO_BASELINE_PREFIXES)

        with self._lock:
            is_training = self._training_mode
            is_auto_learn = self._auto_learn
            is_auto_contain = self._auto_contain
            if (
                cl.cluster_id in self._allowlisted_lineages
                or lineage_key in self._allowlisted_lineages
                or (root_exe_key and root_exe_key in self._allowlisted_lineages)
            ):
                return None

            baselined, _trust_kind = self._is_signal_baselined_locked(bkeys, signal_type, is_training)
            if baselined:
                return None

            dedup_key = (cl.cluster_id, f"{signal_type}:{pid}:{remote_ip}:{Path(file_path).name if file_path else ''}")
            last_dedup = self._event_dedup.get(dedup_key, 0.0)
            if (now - last_dedup) < 8.0:
                return None
            self._event_dedup[dedup_key] = now
            if len(self._event_dedup) > 2048:
                cutoff = now - 60.0
                self._event_dedup = {k: v for k, v in self._event_dedup.items() if v >= cutoff}

            if cmdline:
                cl.last_cmdline = list(cmdline)
            if is_cross_engine:
                cl.cross_engine_hits += 1
            if remote_ip and not is_non_routable_or_critical_ip(remote_ip, include_private=True):
                cl.remote_ips_seen.add(remote_ip)
                cl.remote_ip_timestamps[remote_ip] = now
            cl.prune_stale_remote_ips(now)
            if remote_ip and remote_port > 0:
                cl.remote_endpoint_timestamps[f"{remote_ip}:{remote_port}"] = now

            sig = BehavioralSignal(
                signal_type=signal_type,
                phase=phase,
                weight=float(weight),
                pid=pid,
                process_name=p_low or cl.root_name,
                details=details,
                timestamp=now,
                remote_ip=remote_ip,
                remote_port=remote_port,
                file_path=file_path,
            )
            cl.signals.append(sig)
            if is_hard_critical or (
                not (sig.signal_type.startswith("SelfDefense.BrowserCompanion") and "token" in (sig.details or "").lower())
                and (sig.phase in (PHASE_P3_CREDENTIALS, PHASE_P4_EVASION_MEM) or sig.signal_type.startswith(HIGH_CONFIDENCE_SIGNAL_PREFIXES))
            ):
                cl.critical_signals.append(sig)
            cl.phase_first_seen.setdefault(phase, now)
            cl.phase_last_seen[phase] = now
            decayed_map = cl.decayed_phase_scores(now)
            for ph_k in list(cl.phase_scores.keys()):
                if ph_k not in decayed_map:
                    cl.phase_scores.pop(ph_k, None)
            for ph_k, ph_v in decayed_map.items():
                cl.phase_scores[ph_k] = ph_v

            cl.has_high_confidence_signal = cl.active_high_confidence(now)
            cl.last_updated = now
            self._total_signals += 1

            conv_score, active_phases = cl.convergence_score(now)
            active_phase_names = sorted(
                (p for p in ALL_PHASES if p in decayed_map),
                key=lambda p: (cl.phase_first_seen.get(p, cl.phase_last_seen.get(p, 0.0)), ALL_PHASES.index(p)),
            )
            sig_tuples = [(s.signal_type, s.phase, s.weight) for s in cl.signals]
            remote_ports_snap = [
                int(ep.rsplit(":", 1)[1]) for ep in cl.remote_endpoint_timestamps.keys() if ":" in ep
            ]
            if remote_port > 0 and remote_port not in remote_ports_snap:
                remote_ports_snap.append(remote_port)
            spawn_rate_25s = float(sum(1 for t in cl.spawn_timestamps if (now - t) <= 25.0))
            cmd_snap = list(cl.last_cmdline)
            remote_ip_count = len(cl.remote_ips_seen)
            has_cross_eng = cl.cross_engine_hits > 0
            root_name_snap = cl.root_name
            root_exe_snap = cl.root_exe
            cl_already_contained = cl.contained

        is_staging = bool(eff_exe and _is_extended_staging(eff_exe))
        has_valid_sig = bool(eff_exe and is_trusted_signed_binary_cached(eff_exe, allow_staging=True))
        is_signed = bool(eff_exe and not is_staging and has_valid_sig)
        is_dev = p_low in BENIGN_DEV_AND_BUILD_TOOLS
        is_prot = _is_protected_os_or_suite_process(p_low, eff_exe, pid)
        is_interp = p_low in SHARED_SYSTEM_INTERPRETERS
        is_game = is_gaming_profile_active(self.profiles) or is_gaming_or_anticheat_process(p_low, eff_exe)
        is_browser = is_trusted_web_browser_process(p_low or root_name_snap, eff_exe or root_exe_snap)
        file_sha = _sha256_file(Path(eff_exe)) if (eff_exe and not is_interp and is_staging) else ""
        can_quar = bool(
            self.av_engine is not None
            and hasattr(self.av_engine, "quarantine")
            and eff_exe
            and is_staging
            and not is_signed
            and not has_valid_sig
            and not is_interp
            and not is_browser
            and os.path.isfile(eff_exe)
        )

        assessment = self.brain.assess_cluster(
            entity_key=primary_bkey,
            display_name=b_display,
            process_name=p_low or root_name_snap,
            parent_name=root_name_snap,
            root_name=root_name_snap,
            exe_path=eff_exe,
            cmdline=cmd_snap,
            signals=sig_tuples,
            active_phases=active_phase_names,
            convergence_score=conv_score,
            remote_ports=remote_ports_snap,
            remote_ip_count=remote_ip_count,
            spawn_rate=spawn_rate_25s,
            is_signed=is_signed,
            is_staging=is_staging,
            is_dev_tool=is_dev,
            is_protected=is_prot,
            is_shared_interpreter=is_interp,
            is_gaming=is_game,
            is_browser=is_browser,
            has_valid_signature=has_valid_sig,
            has_hard_critical=cl.has_high_confidence_signal or is_hard_critical,
            has_cross_engine=has_cross_eng,
            training_mode=is_training,
            auto_contain=is_auto_contain,
            script_target=eff_script,
            file_sha256=file_sha,
            can_quarantine_file=can_quar,
        )

        with self._lock:
            cl.last_assessment = assessment
            cl.recent_features = list(assessment.feature_keys)
            cl.recent_motifs = list(assessment.extracted_motifs)
            cl.recent_tokens = [fk for fk in assessment.feature_keys if fk.startswith(("tok:", "ng2:"))][:40]
            # Training mode: only auto-learn truly low-risk benign signed heuristics; never silence active threats
            if (
                is_training
                and not is_hard_critical
                and not is_active_threat_sig
                and assessment.threat_probability < 0.45
                and is_signed
            ):
                self._trained_observations += 1
                if not self._should_train_interpreter_inline_only(cl.root_name, p_low, eff_script):
                    persisted_exe = eff_exe if p_low not in SHARED_SYSTEM_INTERPRETERS else cl.root_exe
                    self._upsert_baseline_locked(
                        baseline_key=primary_bkey,
                        display_name=b_display,
                        exe_path=persisted_exe,
                        lineage_label=lineage_key,
                        trust_state="auto_learned",
                        signals=(signal_type,),
                        notes="Learned clean signed behavior in Training Sandbox",
                    )

            should_contain = (
                not cl_already_contained
                and assessment.recommended_action in (ACTION_SUSPEND_THREAT, ACTION_QUARANTINE_ARTIFACT)
            )
            if not should_contain and (conv_score >= 0.55 or assessment.threat_probability >= 0.65) and cl.verdict == "MONITORING":
                cl.verdict = "TRAINING_OBSERVED" if is_training else "ELEVATED"

        # Execute graduated autonomous action outside lock
        action_taken = self._execute_autonomous_action(
            cl=cl,
            sig=sig,
            assessment=assessment,
            conv_score=conv_score,
            active_phase_names=active_phase_names,
            is_training=is_training,
            is_auto_learn=is_auto_learn,
            from_deep_inspect=_from_deep_inspect,
            file_sha=file_sha,
            eff_exe=eff_exe,
            eff_script=eff_script,
        )

        # Learn threat episodes automatically only when genuinely enforced or corroborated
        # (never self-confirm single-engine unverified guesses with +0.85 reward!)
        actually_contained = bool(cl.contained and (cl.frozen_pids or cl.blocked_apps or cl.blocked_ips))
        if (
            is_auto_learn
            and not cl.learned_threat_recorded
            and (not is_browser or is_hard_critical)
            and (
                actually_contained
                or (is_cross_engine and assessment.threat_probability >= 0.78)
                or (assessment.threat_probability >= 0.90 and is_hard_critical)
            )
        ):
            with self._lock:
                cl.learned_threat_recorded = True
            self._teach_brain_from_cluster(
                cl=cl,
                label="threat",
                confidence=max(0.75, assessment.threat_probability) if (actually_contained or is_cross_engine) else 0.70,
                outcome="contained" if actually_contained else ("cross_engine_confirmed" if is_cross_engine else "auto_corroborated"),
                action_taken=action_taken,
                file_sha256=file_sha,
                notes=details,
            )
            self.brain.record_action_outcome(
                is_signed=is_signed,
                is_staging=is_staging,
                is_shared_interpreter=is_interp,
                threat_prob=assessment.threat_probability,
                has_hard_critical=is_hard_critical,
                has_cross_engine=has_cross_eng,
                recalled_threat=(assessment.recalled_label == "threat"),
                action_name=assessment.recommended_action,
                reward=0.85 if actually_contained else (0.55 if is_cross_engine else 0.30),
                was_override=False,
            )

        evt: Optional[AegisMindEvent] = None
        if (
            should_contain
            or weight >= 0.35
            or assessment.threat_probability >= 0.60
            or assessment.recommended_action != ACTION_OBSERVE
        ):
            reasoning_str = " | ".join(assessment.top_factors[:4])
            if assessment.recalled_episode_id and assessment.recalled_similarity >= 0.55:
                rec_tag = f"Recall {int(assessment.recalled_similarity * 100)}% ({assessment.recalled_label.upper()})"
                reasoning_str = f"{rec_tag}; {reasoning_str}" if reasoning_str else rec_tag
            evt = AegisMindEvent(
                event_id=f"am_{int(now * 1000)}_{pid}",
                timestamp=now,
                cluster_id=cl.cluster_id,
                root_pid=cl.root_pid,
                process_name=p_low or cl.root_name,
                pid=pid,
                signal_type=signal_type,
                phases=active_phase_names,
                convergence_score=conv_score,
                action_taken=action_taken,
                details=details,
                remote_ip=remote_ip,
                file_path=file_path,
                ai_threat_prob=assessment.threat_probability,
                predicted_next_phase=assessment.predicted_next_phase,
                ai_reasoning=reasoning_str,
            )
            with self._lock:
                self._events.append(evt)
            if should_contain and not is_training:
                logger.critical(
                    f"🧠🛑 [AegisMind] ATTACK CONTAINED! Cluster={cl.cluster_id} ({cl.root_name}) "
                    f"AI={int(assessment.threat_probability * 100)}% phases={active_phase_names} "
                    f"score={conv_score:.2f} action={action_taken}: {details}"
                )
            else:
                logger.warning(
                    f"🧠⚠️ [AegisMind] Threat Intel ({signal_type}, AI={int(assessment.threat_probability * 100)}%) "
                    f"in {p_low} (PID {pid}) -> {action_taken}: {details}"
                )

            if self.alert_callback:
                try:
                    self.alert_callback(evt)
                except Exception:
                    pass
            if self.symbiosis_hub is not None:
                try:
                    self.symbiosis_hub.ingest_aegismind_event(evt)
                except Exception:
                    pass
            if self.fw_logger and should_contain and not is_training:
                try:
                    self.fw_logger.log_event(
                        "aegismind_containment",
                        "critical",
                        f"AegisMind stopped {signal_type} in {p_low} (PID {pid}): {action_taken}",
                        details=evt.to_dict(),
                    )
                except Exception:
                    pass

            is_deception_hit = signal_type in (
                "HoneyToken.ReadAttribution",
                "Deception.PhantomSecretHarvest",
                "Deception.PhantomLocalhostProbe",
            )
            if (should_contain and not is_training) or is_deception_hit:
                w_sev = "critical" if (should_contain or signal_type in ("HoneyToken.ReadAttribution", "Deception.PhantomSecretHarvest")) else "warning"
                w_title = (
                    f"AegisMind™ Stopped Threat: {p_low or cl.root_name}"
                    if (should_contain and not is_training)
                    else f"AegisMind™ Trap Tripped: {signal_type.split('.')[-1]}"
                )
                self._emit_warning(
                    severity=w_sev,
                    title=w_title,
                    message=f"{p_low or cl.root_name} (PID {pid}) — {details}\nAction: {action_taken}",
                    action_taken=action_taken,
                    source="containment" if (should_contain and not is_training) else "trap",
                    remote_ip=remote_ip,
                    process_name=p_low or cl.root_name,
                    pid=pid,
                    cluster_id=cl.cluster_id,
                    dedup_key=f"{cl.cluster_id}:{signal_type}:{int(should_contain)}",
                )

        return evt

    def _execute_autonomous_action(
        self,
        *,
        cl: LineageThreatCluster,
        sig: BehavioralSignal,
        assessment: CognitiveAssessment,
        conv_score: float,
        active_phase_names: List[str],
        is_training: bool,
        is_auto_learn: bool,
        from_deep_inspect: bool,
        file_sha: str,
        eff_exe: str,
        eff_script: str,
    ) -> str:
        rec = assessment.recommended_action
        ai_pct = int(round(assessment.threat_probability * 100.0))

        if cl.contained:
            return f"Contained Cluster (AI {ai_pct}%)"

        if is_training:
            # In Training Sandbox: never freeze/block/quarantine; allow non-destructive Deep Inspection & AI audit
            if rec == ACTION_DEEP_INSPECT and not from_deep_inspect:
                extra = self._deep_inspect_cluster(cl, force=False)
                suffix = f" [{extra}]" if extra else ""
                act = f"Audit + Deep-Inspected (Training Sandbox, AI {ai_pct}%){suffix}"
            elif rec == ACTION_DECEIVE_TARPIT:
                act = f"Canary Deception Audit (Training Sandbox, AI {ai_pct}%)"
            else:
                act = f"Audit + AI Assessment (Training Sandbox, AI {ai_pct}%)"
            with self._lock:
                cl.last_action_executed = act
            return act

        if rec == ACTION_QUARANTINE_ARTIFACT:
            contain_res = self._contain_cluster(cl, sig, conv_score, active_phase_names)
            q_path = eff_exe or eff_script
            q_ok = self._quarantine_cluster_artifact(cl, q_path, f"AegisMind.{sig.signal_type}")
            if q_ok:
                contain_res = f"{contain_res} + Quarantined ({os.path.basename(q_path)})"
            with self._lock:
                cl.last_action_executed = contain_res
            return contain_res

        if rec == ACTION_SUSPEND_THREAT:
            contain_res = self._contain_cluster(cl, sig, conv_score, active_phase_names)
            with self._lock:
                cl.last_action_executed = contain_res
            return contain_res

        if rec == ACTION_CONSTRAIN_NETWORK:
            net_res = self._constrain_cluster_network(cl, sig, conv_score)
            with self._lock:
                cl.last_action_executed = net_res
                if cl.verdict == "MONITORING":
                    cl.verdict = "ELEVATED"
            return net_res

        if rec == ACTION_PRE_ARM_CHRONOVAULT:
            armed_cnt = self._pre_arm_chronovault(cl)
            if self.adaptive_engine and hasattr(self.adaptive_engine, "boost_aegismind_pressure"):
                try:
                    self.adaptive_engine.boost_aegismind_pressure(min(0.65, max(0.35, assessment.escalation_risk * 0.65)))
                except Exception:
                    pass
            act = f"Pre-Armed ChronoVault ({armed_cnt} file(s)) + Elevated Watch (AI {ai_pct}%)"
            with self._lock:
                cl.last_action_executed = act
            return act

        if rec == ACTION_DECEIVE_TARPIT:
            act = f"CanaryPoison & Cognitive Tarpit Active (AI {ai_pct}%)"
            with self._lock:
                cl.last_action_executed = act
            return act

        if rec == ACTION_DEEP_INSPECT and not from_deep_inspect:
            extra = self._deep_inspect_cluster(cl, force=False)
            act = f"Deep-Inspected (AI {ai_pct}%)" + (f": {extra}" if extra else "")
            with self._lock:
                cl.last_action_executed = act
            return act

        if conv_score >= 0.55 or assessment.threat_probability >= 0.60:
            act = f"Elevated Watch (AI {ai_pct}%)"
        else:
            act = f"Observed (AI {ai_pct}%)"
        with self._lock:
            cl.last_action_executed = act
        return act

    def _deep_inspect_cluster(self, cl: LineageThreatCluster, force: bool = False) -> str:
        """
        Proactive multi-modal deep inspection on an elevated cluster:
        1. Immediate call-stack / indirect-syscall audit (+ GhostGate if attached).
        2. Immediate Antivirus YARA/Hash scan on staging executables or scripts.
        3. Immediate open-handle credential/canary check.
        """
        now = time.time()
        with self._lock:
            if not force and (now - cl.deep_inspected_at) < 15.0:
                return ""
            cl.deep_inspected_at = now
            pids_snap = [
                (p, cl.process_names.get(p, ""), cl.exe_paths.get(p, ""))
                for p in sorted(cl.pids, key=lambda p: (0 if p == cl.root_pid else 1, p))[:6]
            ]
            scripts_snap = list(set(v for v in cl.script_targets.values() if v))[:4]

        findings_notes: List[str] = []

        # 1. Immediate Stackwalk (skip during Gaming posture and skip automatic SuspendThread on signed non-LOLBins without strong corroboration)
        if self._enable_stackwalk and (force or not is_gaming_profile_active(self.profiles)):
            for pid, pname, pexe in pids_snap[:4]:
                if (
                    is_jit_or_dynamic_runtime_process(pname, pexe)
                    or is_gaming_or_anticheat_process(pname, pexe)
                    or is_trusted_web_browser_process(pname, pexe)
                ):
                    continue
                if (
                    not force
                    and pexe
                    and not _is_extended_staging(pexe)
                    and (pname or "").strip().lower() not in DYNAMIC_SCRIPT_AND_LOLBINS
                    and is_trusted_signed_binary_cached(pexe)
                ):
                    continue
                hits = self.audit_process_call_stack(pid, pname, pexe)
                for h_msg in hits[:2]:
                    is_ind = "IndirectSyscall" in h_msg
                    findings_notes.append("IndirectSyscall" if is_ind else "UnbackedExec")
                    self._record_signal(
                        pid=pid,
                        process_name=pname,
                        exe_path=pexe,
                        signal_type="Memory.IndirectSyscallStack" if is_ind else "Memory.UnbackedExec",
                        phase=PHASE_P4_EVASION_MEM,
                        weight=0.74 if is_ind else 0.58,
                        details=h_msg,
                        is_cross_engine=True,
                        _from_deep_inspect=True,
                    )

        # 2. AV YARA / Hash Scan on untrusted staging exes or scripts
        if self.av_engine is not None and hasattr(self.av_engine, "scan_file"):
            scan_paths = [pexe for _, _, pexe in pids_snap if pexe and _is_extended_staging(pexe)]
            scan_paths.extend(scripts_snap)
            for fpath in list(dict.fromkeys(scan_paths))[:3]:
                av_hit = self._cached_av_scan(fpath)
                if av_hit:
                    tname = av_hit.get("threat_name", "Malware.Detected")
                    findings_notes.append(f"AV:{tname}")
                    target_pid = pids_snap[0][0] if pids_snap else cl.root_pid
                    target_pname = pids_snap[0][1] if pids_snap else cl.root_name
                    self._record_signal(
                        pid=target_pid,
                        process_name=target_pname,
                        exe_path=fpath,
                        signal_type="AV.SignatureOrYaraHit",
                        phase=PHASE_P2_MUTATION,
                        weight=0.92,
                        details=f"AegisMind Deep-Inspect AV hit '{tname}' ({av_hit.get('detection_engine', 'av')}) in {fpath}",
                        file_path=fpath,
                        is_cross_engine=True,
                        _from_deep_inspect=True,
                    )

        # 3. Immediate Open-Handle Check on cluster PIDs
        if HAS_PSUTIL:
            canary_paths = self._get_active_canary_paths()
            for pid, pname, pexe in pids_snap[:4]:
                if _is_suite_process_or_admin_child(pid, pname, pexe):
                    continue
                try:
                    open_files = psutil.Process(pid).open_files()[:40]
                except Exception:
                    continue
                for f_obj in open_files:
                    fpath = getattr(f_obj, "path", "") or ""
                    if not fpath:
                        continue
                    fnorm = fpath.lower().replace("/", "\\")
                    if fnorm in canary_paths:
                        findings_notes.append("CanaryOpen")
                        self._record_signal(
                            pid=pid,
                            process_name=pname,
                            exe_path=pexe,
                            signal_type="HoneyToken.ReadAttribution",
                            phase=PHASE_P3_CREDENTIALS,
                            weight=0.80,
                            details=f"Deep-Inspect found open HoneyToken canary: {fpath}",
                            file_path=fpath,
                            _from_deep_inspect=True,
                        )
                        break

        return ", ".join(dict.fromkeys(findings_notes))

    def _cached_av_scan(self, file_path: str) -> Optional[Dict[str, Any]]:
        cleaned = (file_path or "").strip()
        if not cleaned or self.av_engine is None or not hasattr(self.av_engine, "scan_file"):
            return None
        try:
            st = os.stat(cleaned)
            if not os.path.isfile(cleaned) or st.st_size > 25 * 1024 * 1024:
                return None
            sig = (int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            return None
        sig_gen = int(getattr(self.av_engine, "signature_generation", 0) or 0)
        norm = os.path.normcase(os.path.normpath(cleaned))
        with self._lock:
            cached = self._av_scan_cache.get(norm)
            if cached and cached[0] == sig[0] and cached[1] == sig[1] and len(cached) >= 4 and cached[2] == sig_gen:
                return cached[3]
        hit_dict: Optional[Dict[str, Any]] = None
        try:
            threat = self.av_engine.scan_file(cleaned)
            if threat is not None:
                hit_dict = {
                    "threat_name": getattr(threat, "threat_name", "UnknownThreat"),
                    "threat_category": getattr(threat, "threat_category", "Malware"),
                    "severity": getattr(threat, "severity", "critical"),
                    "detection_engine": getattr(threat, "detection_engine", "av"),
                }
        except Exception:
            hit_dict = None
        with self._lock:
            if len(self._av_scan_cache) >= 512:
                self._av_scan_cache.clear()
            self._av_scan_cache[norm] = (sig[0], sig[1], sig_gen, hit_dict)
        return hit_dict

    def _pre_arm_chronovault(self, cl: LineageThreatCluster) -> int:
        """Proactively creates ChronoVault RAM snapshots for protected files touched by a suspicious cluster."""
        cv = getattr(self.av_engine, "chronovault", None) if self.av_engine is not None else None
        if cv is None or not getattr(cv, "is_enabled", lambda: False)() or not HAS_PSUTIL:
            return 0
        now = time.time()
        with self._lock:
            if (now - cl.pre_armed_chronovault_at) < 10.0:
                return 0
            cl.pre_armed_chronovault_at = now
            pids_snap = list(cl.pids)[:6]
        snapped = 0
        for pid in pids_snap:
            try:
                for f_obj in psutil.Process(pid).open_files()[:30]:
                    fp = getattr(f_obj, "path", "") or ""
                    if fp and cv.record_pre_write_snapshot(pid, fp):
                        snapped += 1
            except Exception:
                continue
        return snapped

    def _constrain_cluster_network(self, cl: LineageThreatCluster, trigger_sig: BehavioralSignal, conv_score: float) -> str:
        """Surgical egress containment without immediately freezing the process tree."""
        if is_gaming_profile_active(self.profiles):
            return "Alert-Only (Gaming Posture)"
        blocked_ips: List[str] = []
        blocked_apps: List[str] = []
        with self._lock:
            root_is_browser = is_trusted_web_browser_process(cl.root_name, cl.root_exe)
            ips_snap = sorted(cl.remote_ips_seen)
            names_map = dict(cl.process_names)
            exes_map = dict(cl.exe_paths)
            pids_snap = list(cl.pids)

        if root_is_browser:
            return "Alert-Only (Verified Browser Protected)"

        if self.fw_core:
            try:
                from backend.vpn_intel import is_active_vpn_gateway_ip
            except Exception:
                is_active_vpn_gateway_ip = lambda _ip: False
            for rip in ips_snap[:6]:
                if (
                    is_protected_gaming_ip(rip)
                    or is_non_routable_or_critical_ip(rip, include_private=True)
                    or is_active_vpn_gateway_ip(rip)
                ):
                    continue
                try:
                    if self.fw_core.block_ip(rip, reason=f"AegisMind Network Seal ({trigger_sig.signal_type})"):
                        blocked_ips.append(rip)
                except Exception:
                    pass
            for tpid in pids_snap:
                pname = names_map.get(tpid, "")
                pexe = exes_map.get(tpid, "")
                if (
                    pexe
                    and pname not in SHARED_SYSTEM_INTERPRETERS
                    and not is_trusted_web_browser_process(pname, pexe)
                    and not _is_suite_process_or_admin_child(tpid, pname, pexe)
                    and not is_gaming_or_anticheat_process(pname, pexe)
                    and _is_extended_staging(pexe)
                    and not is_trusted_signed_binary_cached(pexe, allow_staging=True)
                    and os.path.isfile(pexe)
                ):
                    try:
                        if self.fw_core.block_app(pname or os.path.basename(pexe), pexe):
                            blocked_apps.append(pexe)
                    except Exception:
                        pass

        with self._lock:
            for ip in blocked_ips:
                if ip not in cl.blocked_ips:
                    cl.blocked_ips.append(ip)
            for ap in blocked_apps:
                if ap not in cl.blocked_apps:
                    cl.blocked_apps.append(ap)

        if self.adaptive_engine and hasattr(self.adaptive_engine, "boost_aegismind_pressure"):
            try:
                self.adaptive_engine.boost_aegismind_pressure(min(0.85, max(0.45, conv_score / 2.0)))
            except Exception:
                pass

        parts = []
        if blocked_ips:
            parts.append(f"Network Sealed IPs {blocked_ips}")
        if blocked_apps:
            parts.append(f"Staging App FW-Blocked ({len(blocked_apps)})")
        return " + ".join(parts) if parts else "Elevated Egress Watch (EAPM Boosted)"

    def _quarantine_cluster_artifact(self, cl: LineageThreatCluster, target_path: str, threat_name: str) -> bool:
        """Safely quarantines an untrusted staging dropper/payload when av_engine is available."""
        if (
            not target_path
            or self.av_engine is None
            or not hasattr(self.av_engine, "quarantine")
            or not os.path.isfile(target_path)
            or not _is_extended_staging(target_path)
            or is_trusted_signed_binary_cached(target_path)
        ):
            return False
        base = os.path.basename(target_path).lower()
        if (
            base in SHARED_SYSTEM_INTERPRETERS
            or _is_protected_os_or_suite_process(base, target_path, 0)
            or is_gaming_or_anticheat_process(base, target_path)
        ):
            return False
        try:
            from backend.antivirus import ThreatDetection
            sha = _sha256_file(Path(target_path))
            td = ThreatDetection(
                file_path=target_path,
                file_name=os.path.basename(target_path),
                threat_name=threat_name,
                threat_category="AegisMind.AIContainment",
                severity="critical",
                detection_engine="aegismind_cognitive_ai",
                hash_sha256=sha,
                hash_md5="",
                detected_at=time.time(),
                pid=cl.root_pid,
                has_valid_signature=False,
                signature_status="Unsigned/Staging",
            )
            if self.av_engine.quarantine.quarantine_file(target_path, td):
                with self._lock:
                    if target_path not in cl.quarantined_files:
                        cl.quarantined_files.append(target_path)
                return True
        except Exception as exc:
            logger.debug(f"AegisMind quarantine notice: {exc}")
        return False

    def _teach_brain_from_cluster(
        self,
        *,
        cl: LineageThreatCluster,
        label: str,
        confidence: float,
        outcome: str,
        action_taken: str = "",
        file_sha256: str = "",
        notes: str = "",
    ) -> None:
        with self._lock:
            root_name = cl.root_name
            root_exe = cl.root_exe
            sigs = [s.signal_type for s in cl.signals if s.signal_type]
            phases = list(cl.decayed_phase_scores(time.time()).keys()) or list(cl.phase_scores.keys())
            features = list(cl.recent_features)
            motifs = list(cl.recent_motifs)
            tokens = list(cl.recent_tokens)
            remote_ips = sorted(cl.remote_ips_seen)
            ports = [
                int(ep.rsplit(":", 1)[1]) for ep in cl.remote_endpoint_timestamps.keys() if ":" in ep
            ]
            last_cmd = list(cl.last_cmdline)
            proc_chain = "->".join(list(dict.fromkeys([root_name] + [cl.process_names.get(p, "") for p in sorted(cl.pids) if cl.process_names.get(p)])))

        if not features:
            features, motifs, tokens = self.brain.extract_features(
                process_name=root_name,
                root_name=root_name,
                exe_path=root_exe,
                cmdline=last_cmd,
                signals=[(s, "", 0.5) for s in sigs],
                remote_ports=ports,
                is_staging=bool(root_exe and _is_extended_staging(root_exe)),
                is_signed=bool(root_exe and is_trusted_signed_binary_cached(root_exe)),
            )

        sha = file_sha256 or (_sha256_file(Path(root_exe)) if (root_exe and root_name not in SHARED_SYSTEM_INTERPRETERS) else "")
        self.brain.learn_from_episode(
            episode_id=f"ep_{cl.cluster_id}_{label}",
            label=label,
            confidence=confidence,
            root_name=root_name,
            root_exe=root_exe,
            file_sha256=sha,
            process_chain=proc_chain,
            phases=phases,
            signals=sigs,
            feature_keys=features,
            motifs=motifs,
            tokens=tokens,
            ports=ports,
            remote_ips=remote_ips,
            action_taken=action_taken,
            outcome=outcome,
            summary=notes or f"{label.upper()} episode for {root_name} ({','.join(motifs[:4])})",
        )

    def _contain_cluster(
        self,
        cl: LineageThreatCluster,
        trigger_sig: BehavioralSignal,
        conv_score: float,
        active_phases: List[str],
        manual_override: bool = False,
    ) -> str:
        """
        Deterministically neutralizes an active AI-agent / unknown-exploit attack cluster:
        1. Suspends all non-OS-critical PIDs in the cluster atomically (NtSuspendProcess).
        2. Blocks standalone untrusted binaries & external attacker IPs (never blocks shared OS interpreters/LAN/DNS).
        3. Records incident in Audit Enterprise & elevates AegisChameleon EAPM.
        """
        if is_gaming_profile_active(self.profiles) and not manual_override:
            with self._lock:
                cl.verdict = "ALERT_ONLY (Gaming)"
            return "Alert-Only (Gaming Posture)"

        if self.is_training_mode() and not manual_override:
            with self._lock:
                cl.verdict = "TRAINING_OBSERVED"
            return "Observed (Training Mode - Audit Only)"

        if not self.is_auto_contain_enabled() and not manual_override:
            with self._lock:
                cl.verdict = "ALERT_ONLY"
            return "Detected (Alert-Only Mode)"

        # Atomically guard against concurrent double-containment (prevents double NtSuspendProcess)
        with self._lock:
            if cl.contained or getattr(cl, "_containing", False):
                return "Contained Cluster (Already Contained)"
            cl._containing = True
            root_pid = cl.root_pid
            root_is_browser = is_trusted_web_browser_process(cl.root_name, cl.root_exe)
            target_pids = sorted(cl.pids, key=lambda p: (0 if p == root_pid else 1, p))
            names_map = dict(cl.process_names)
            exes_map = dict(cl.exe_paths)
            ips_to_block = sorted(cl.remote_ips_seen)

        frozen_pids: List[int] = []
        blocked_apps: List[str] = []
        blocked_ips: List[str] = []

        if root_is_browser and trigger_sig.signal_type not in HARD_CRITICAL_SIGNAL_TYPES:
            with self._lock:
                cl._containing = False
                cl.verdict = "ALERT_ONLY (Browser Protected)"
            return "Alert-Only (Verified Browser Protected)"

        completed_ok = False
        try:
            def _collect_children(seed_pids: List[int]) -> List[int]:
                added: List[int] = []
                if not HAS_PSUTIL:
                    return added
                for tpid in list(seed_pids):
                    try:
                        proc = psutil.Process(tpid)
                        for child in proc.children(recursive=True):
                            if child.pid > 4 and child.pid != os.getpid():
                                if child.pid not in target_pids:
                                    target_pids.append(child.pid)
                                    added.append(child.pid)
                                names_map[child.pid] = (child.name() or "").lower()
                                try:
                                    exes_map[child.pid] = child.exe() or ""
                                except Exception:
                                    pass
                    except Exception:
                        pass
                return added

            _collect_children(target_pids)

            # Pass 1: Suspend parents/root first to eliminate fork-race escapes
            for tpid in list(target_pids):
                pname = names_map.get(tpid, "")
                pexe = exes_map.get(tpid, "")
                if (
                    _is_suite_process_or_admin_child(tpid, pname, pexe)
                    or is_gaming_or_anticheat_process(pname, pexe)
                    or is_trusted_web_browser_process(pname, pexe)
                ):
                    continue
                if _suspend_or_resume_pid_win32(tpid, suspend=True):
                    frozen_pids.append(tpid)

            # Pass 2: Catch & freeze any children spawned milliseconds before root suspension completed
            late_children = _collect_children(target_pids)
            for lpid in late_children:
                pname = names_map.get(lpid, "")
                pexe = exes_map.get(lpid, "")
                if (
                    _is_suite_process_or_admin_child(lpid, pname, pexe)
                    or is_gaming_or_anticheat_process(pname, pexe)
                    or is_trusted_web_browser_process(pname, pexe)
                ):
                    continue
                if _suspend_or_resume_pid_win32(lpid, suspend=True):
                    frozen_pids.append(lpid)

            # Pass 3: Block standalone untrusted binaries & external attacker IPs (never global system interpreters/browsers)
            for tpid in target_pids:
                pname = names_map.get(tpid, "")
                pexe = exes_map.get(tpid, "")
                if (
                    _is_suite_process_or_admin_child(tpid, pname, pexe)
                    or is_gaming_or_anticheat_process(pname, pexe)
                    or is_trusted_web_browser_process(pname, pexe)
                ):
                    continue
                if (
                    self.fw_core
                    and pexe
                    and pname not in SHARED_SYSTEM_INTERPRETERS
                    and os.path.isfile(pexe)
                    and not is_trusted_signed_binary_cached(pexe, allow_staging=True)
                ):
                    try:
                        if self.fw_core.block_app(pname or os.path.basename(pexe), pexe):
                            blocked_apps.append(pexe)
                    except Exception:
                        pass

            if self.fw_core and not root_is_browser:
                try:
                    from backend.vpn_intel import is_active_vpn_gateway_ip
                except Exception:
                    is_active_vpn_gateway_ip = lambda _ip: False
                for rip in ips_to_block[:6]:
                    if (
                        is_protected_gaming_ip(rip)
                        or is_non_routable_or_critical_ip(rip, include_private=True)
                        or is_active_vpn_gateway_ip(rip)
                    ):
                        continue
                    try:
                        if self.fw_core.block_ip(rip, reason=f"AegisMind Containment ({trigger_sig.signal_type})"):
                            blocked_ips.append(rip)
                    except Exception:
                        pass
            enforced_any = bool(frozen_pids or blocked_apps or blocked_ips)
            completed_ok = enforced_any
        finally:
            now = time.time()
            with self._lock:
                cl._containing = False
                if completed_ok:
                    cl.contained = True
                    cl.contained_at = now
                    cl.frozen_pids = frozen_pids
                    cl.blocked_apps = blocked_apps
                    cl.blocked_ips = blocked_ips
                    cl.verdict = "CONTAINED"
                    self._total_containments += 1

        # Push telemetry to EnterpriseAudit & AegisChameleon EAPM
        if self.enterprise_audit and hasattr(self.enterprise_audit, "record_file_access"):
            try:
                self.enterprise_audit.record_file_access(
                    pid=trigger_sig.pid,
                    process_name=trigger_sig.process_name,
                    exe_path=exes_map.get(trigger_sig.pid, ""),
                    file_path=trigger_sig.file_path or (exes_map.get(trigger_sig.pid, "") or "AegisMind://BehavioralContainment"),
                    access_source="aegismind",
                    remote_ips=blocked_ips or ips_to_block,
                    details=f"AegisMind Containment [{','.join(active_phases)}] score={conv_score:.2f}: {trigger_sig.details}",
                    force_sensitivity="CRITICAL",
                    force_category=f"AegisMind.{trigger_sig.signal_type}",
                )
            except Exception:
                pass

        if self.adaptive_engine and hasattr(self.adaptive_engine, "boost_aegismind_pressure"):
            try:
                self.adaptive_engine.boost_aegismind_pressure(min(1.0, conv_score / 2.0))
            except Exception:
                pass

        parts = []
        if frozen_pids:
            parts.append(f"Frozen PIDs {frozen_pids}")
        if blocked_apps:
            parts.append(f"FW App-Blocked ({len(blocked_apps)})")
        if blocked_ips:
            parts.append(f"FW IP-Blocked {blocked_ips}")
        if not parts:
            parts.append("Containment Logged (Protected/Terminated Target)")
        return " + ".join(parts)

    def _release_cluster_enforcement(self, cl: LineageThreatCluster, *, verdict: str) -> int:
        with self._lock:
            frozen = list(cl.frozen_pids)
            apps = list(cl.blocked_apps)
            ips = list(cl.blocked_ips)

        resumed = 0
        for fpid in frozen:
            if _suspend_or_resume_pid_win32(fpid, suspend=False):
                resumed += 1
        if self.fw_core:
            for ap in apps:
                try:
                    self.fw_core.unblock_app(os.path.basename(ap), ap)
                except Exception:
                    pass
            for ip in ips:
                try:
                    self.fw_core.unblock_ip(ip)
                except Exception:
                    pass

        with self._lock:
            cl.contained = False
            cl.frozen_pids.clear()
            cl.blocked_apps.clear()
            cl.blocked_ips.clear()
            cl.phase_scores.clear()
            cl.phase_first_seen.clear()
            cl.phase_last_seen.clear()
            cl.signals.clear()
            cl.critical_signals.clear()
            cl.mutation_hits = 0
            cl.remote_endpoints.clear()
            cl.remote_endpoint_timestamps.clear()
            cl.remote_ips_seen.clear()
            cl.remote_ip_timestamps.clear()
            cl.cross_engine_hits = 0
            cl.learned_threat_recorded = False
            cl.last_cmdline.clear()
            cl.last_assessment = None
            cl.recent_features.clear()
            cl.recent_motifs.clear()
            cl.recent_tokens.clear()
            cl.has_high_confidence_signal = False
            cl.verdict = verdict
            max_rem = 0.0
            for rem_cl in self._clusters.values():
                if rem_cl.contained:
                    sc, _ = rem_cl.convergence_score(time.time())
                    max_rem = max(max_rem, min(1.0, sc / 2.0))

        if self.adaptive_engine and hasattr(self.adaptive_engine, "boost_aegismind_pressure"):
            try:
                self.adaptive_engine.boost_aegismind_pressure(max_rem)
            except Exception:
                pass
        return resumed

    def _persist_cluster_training_locked(
        self,
        cl: LineageThreatCluster,
        notes: str = "User Trained Safe",
    ) -> List[str]:
        collected_sigs = sorted({s.signal_type for s in cl.signals if s.signal_type})
        trained_keys: List[str] = []

        if cl.root_exe and cl.root_name not in SHARED_SYSTEM_INTERPRETERS:
            rk = _normalize_exe_key(cl.root_exe)
            if rk:
                self._allowlisted_lineages.add(rk)
                self._upsert_baseline_locked(
                    baseline_key=rk,
                    display_name=os.path.basename(cl.root_exe) or cl.root_name,
                    exe_path=cl.root_exe,
                    lineage_label=cl.root_name,
                    trust_state="user_trained_safe",
                    signals=("*",),
                    notes=notes,
                )
                trained_keys.append(rk)

        for st in sorted({v for v in cl.script_targets.values() if v}):
            sk = f"script:{os.path.normcase(os.path.normpath(st))}"
            self._upsert_baseline_locked(
                baseline_key=sk,
                display_name=os.path.basename(st) or sk,
                exe_path=cl.root_exe,
                lineage_label=f"{cl.root_name}->script",
                trust_state="user_trained_safe",
                signals=collected_sigs or ("*",),
                notes=notes,
            )
            trained_keys.append(sk)

        for pid_k, exe_v in list(cl.exe_paths.items()):
            pname_v = (cl.process_names.get(pid_k) or "").lower()
            if exe_v and pname_v and pname_v not in SHARED_SYSTEM_INTERPRETERS:
                ek = _normalize_exe_key(exe_v)
                if ek and ek not in trained_keys:
                    self._allowlisted_lineages.add(ek)
                    self._upsert_baseline_locked(
                        baseline_key=ek,
                        display_name=os.path.basename(exe_v) or pname_v,
                        exe_path=exe_v,
                        lineage_label=f"{cl.root_name}->{pname_v}",
                        trust_state="user_trained_safe",
                        signals=("*",),
                        notes=notes,
                    )
                    trained_keys.append(ek)

        if not trained_keys:
            child_names = sorted({p for p in cl.process_names.values() if p}) or [cl.root_name]
            sigs_to_grant = tuple(collected_sigs) if collected_sigs else ()
            for cname in child_names:
                lk = f"lineage:{cl.root_name}->{cname}"
                if sigs_to_grant:
                    self._upsert_baseline_locked(
                        baseline_key=lk,
                        display_name=f"{cl.root_name}->{cname}",
                        exe_path="",
                        lineage_label=f"{cl.root_name}->{cname}",
                        trust_state="user_trained_safe",
                        signals=sigs_to_grant,
                        notes=notes,
                    )
                    trained_keys.append(lk)
            self._allowlisted_lineages.add(cl.cluster_id)
        else:
            self._allowlisted_lineages.add(cl.cluster_id)

        return trained_keys

    def release_contained_cluster(self, cluster_id: str, allowlist: bool = False) -> Tuple[bool, str]:
        """Resumes suspended PIDs and optionally persists safe training for the lineage."""
        with self._lock:
            cl = self._clusters.get(cluster_id)
            if not cl:
                return False, "Cluster not found."
            assess = cl.last_assessment
            p_low = cl.root_name
            p_exe = cl.root_exe
            was_contained = cl.contained
        if allowlist:
            self._teach_brain_from_cluster(
                cl=cl,
                label="safe",
                confidence=0.95,
                outcome="user_trained_safe",
                action_taken="Released & Trained Safe",
                notes="User released and trained safe",
            )
            if assess is not None:
                self.brain.record_action_outcome(
                    is_signed=bool(p_exe and not _is_extended_staging(p_exe) and is_trusted_signed_binary_cached(p_exe)),
                    is_staging=bool(p_exe and _is_extended_staging(p_exe)),
                    is_shared_interpreter=(p_low in SHARED_SYSTEM_INTERPRETERS),
                    threat_prob=assess.threat_probability,
                    has_hard_critical=cl.has_high_confidence_signal,
                    has_cross_engine=(cl.cross_engine_hits > 0),
                    recalled_threat=(assess.recalled_label == "threat"),
                    action_name=assess.recommended_action if was_contained else ACTION_OBSERVE,
                    reward=-1.0,
                    was_override=True,
                )
            with self._lock:
                self._persist_cluster_training_locked(cl, notes="Released & Trained Safe")
                self._events = deque(
                    (e for e in self._events if e.cluster_id != cluster_id),
                    maxlen=self._events.maxlen or 250,
                )

        resumed = self._release_cluster_enforcement(cl, verdict="ALLOWLISTED" if allowlist else "RELEASED")
        return True, f"Released cluster {cluster_id} (resumed {resumed} PID(s), trained={allowlist})."

    def train_cluster_safe(self, cluster_id: str, notes: str = "User Trained Safe") -> Tuple[bool, str]:
        """Trains AegisMind to trust a cluster's legitimate application/lineage and clears its alerts."""
        with self._lock:
            cl = self._clusters.get(cluster_id)
            if not cl:
                return False, "Cluster not found."
            assess = cl.last_assessment
            p_low = cl.root_name
            p_exe = cl.root_exe
        self._teach_brain_from_cluster(
            cl=cl,
            label="safe",
            confidence=0.96,
            outcome="user_trained_safe",
            action_taken="User Trained Safe",
            notes=notes,
        )
        if assess is not None:
            self.brain.record_action_outcome(
                is_signed=bool(p_exe and not _is_extended_staging(p_exe) and is_trusted_signed_binary_cached(p_exe)),
                is_staging=bool(p_exe and _is_extended_staging(p_exe)),
                is_shared_interpreter=(p_low in SHARED_SYSTEM_INTERPRETERS),
                threat_prob=assess.threat_probability,
                has_hard_critical=cl.has_high_confidence_signal,
                has_cross_engine=(cl.cross_engine_hits > 0),
                recalled_threat=(assess.recalled_label == "threat"),
                action_name=assess.recommended_action,
                reward=-1.0,
                was_override=True,
            )
        with self._lock:
            trained_keys = self._persist_cluster_training_locked(cl, notes=notes)
            self._events = deque(
                (e for e in self._events if e.cluster_id != cluster_id),
                maxlen=self._events.maxlen or 250,
            )

        resumed = self._release_cluster_enforcement(cl, verdict="TRAINED_SAFE")
        return True, (
            f"Trained AegisMind AI & baseline for {cl.root_name} "
            f"({len(trained_keys)} rule(s), resumed {resumed} PID(s))."
        )

    def confirm_threat(
        self,
        *,
        cluster_id: str = "",
        event_id: str = "",
        contain: bool = True,
        quarantine: bool = False,
        notes: str = "User Confirmed Threat",
    ) -> Tuple[bool, str]:
        """
        Explicit positive reinforcement feedback: user confirms a cluster/event as malicious.
        Teaches Bayesian Concept Memory + Episodic Memory + Action Policy, and optionally contains/quarantines.
        """
        matched_evt: Optional[AegisMindEvent] = None
        with self._lock:
            if event_id:
                for ev in self._events:
                    if ev.event_id == event_id:
                        matched_evt = ev
                        break
            if matched_evt is not None and not cluster_id:
                cluster_id = matched_evt.cluster_id
            cl = self._clusters.get(cluster_id) if cluster_id else None

        if cl is not None:
            self._teach_brain_from_cluster(
                cl=cl,
                label="threat",
                confidence=0.99,
                outcome="user_confirmed",
                action_taken="User Confirmed Threat",
                notes=notes,
            )
            with self._lock:
                cl.learned_threat_recorded = True
                if cl.verdict not in ("CONTAINED",):
                    cl.verdict = "CONFIRMED_THREAT"
                assess = cl.last_assessment
                sigs = list(cl.signals)
                conv_score, _ = cl.convergence_score(time.time())
                active_phases = list(cl.decayed_phase_scores(time.time()).keys())
                eff_exe = cl.root_exe
                eff_script = next((v for v in cl.script_targets.values() if v), "")
                p_low = cl.root_name
            if assess is not None:
                self.brain.record_action_outcome(
                    is_signed=bool(eff_exe and not _is_extended_staging(eff_exe) and is_trusted_signed_binary_cached(eff_exe)),
                    is_staging=bool(eff_exe and _is_extended_staging(eff_exe)),
                    is_shared_interpreter=(p_low in SHARED_SYSTEM_INTERPRETERS),
                    threat_prob=assess.threat_probability,
                    has_hard_critical=cl.has_high_confidence_signal,
                    has_cross_engine=(cl.cross_engine_hits > 0),
                    recalled_threat=(assess.recalled_label == "threat"),
                    action_name=ACTION_SUSPEND_THREAT if contain else assess.recommended_action,
                    reward=1.0,
                    was_override=False,
                )
            msg_parts = [f"Learned confirmed threat pattern for '{cl.root_name}'"]
            if contain and not cl.contained:
                trig = sigs[-1] if sigs else BehavioralSignal(
                    signal_type="User.ConfirmedThreat",
                    phase=PHASE_P4_EVASION_MEM,
                    weight=0.90,
                    pid=cl.root_pid,
                    process_name=cl.root_name,
                    details=notes,
                    timestamp=time.time(),
                )
                act = self._contain_cluster(cl, trig, max(1.2, conv_score), active_phases or [PHASE_P4_EVASION_MEM], manual_override=True)
                msg_parts.append(act)
            if quarantine:
                target_q = eff_exe or eff_script
                if self._quarantine_cluster_artifact(cl, target_q, f"AegisMind.UserConfirmed.{cl.root_name}"):
                    msg_parts.append(f"Quarantined {os.path.basename(target_q)}")
            return True, " • ".join(msg_parts)

        if matched_evt is not None:
            feats, motifs, toks = self.brain.extract_features(
                process_name=matched_evt.process_name,
                signals=[(matched_evt.signal_type, matched_evt.phases[0] if matched_evt.phases else PHASE_P1_RECON, 0.7)],
                remote_ports=[],
            )
            self.brain.learn_from_episode(
                episode_id=f"ep_evt_{matched_evt.event_id}",
                label="threat",
                confidence=0.95,
                root_name=matched_evt.process_name,
                phases=matched_evt.phases,
                signals=[matched_evt.signal_type],
                feature_keys=feats,
                motifs=motifs,
                tokens=toks,
                remote_ips=[matched_evt.remote_ip] if matched_evt.remote_ip else [],
                action_taken="User Confirmed Event Threat",
                outcome="user_confirmed",
                summary=matched_evt.details,
            )
            if self.fw_core and matched_evt.remote_ip and not is_non_routable_or_critical_ip(matched_evt.remote_ip, include_private=True):
                try:
                    self.fw_core.block_ip(matched_evt.remote_ip, reason=f"AegisMind Confirmed Threat ({matched_evt.signal_type})")
                except Exception:
                    pass
            return True, f"Learned confirmed threat pattern from event '{matched_evt.signal_type}'."

        return False, "Cluster or event not found."

    def contain_cluster_now(self, cluster_id: str) -> Tuple[bool, str]:
        """Manually forces immediate process-tree & network containment on a tracked cluster."""
        with self._lock:
            cl = self._clusters.get(cluster_id)
            if not cl:
                return False, "Cluster not found."
            if cl.contained:
                return True, f"Cluster {cluster_id} is already contained."
            sigs = list(cl.signals)
            conv_score, _ = cl.convergence_score(time.time())
            phases = list(cl.decayed_phase_scores(time.time()).keys()) or [PHASE_P4_EVASION_MEM]
        trig = sigs[-1] if sigs else BehavioralSignal(
            signal_type="Operator.ManualContainment",
            phase=PHASE_P4_EVASION_MEM,
            weight=0.95,
            pid=cl.root_pid,
            process_name=cl.root_name,
            details="Manual operator containment",
            timestamp=time.time(),
        )
        was_training = self.is_training_mode()
        if was_training:
            return False, "Disable Training Sandbox mode (or use Confirm Threat) before freezing processes."
        res = self._contain_cluster(cl, trig, max(1.25, conv_score), phases, manual_override=True)
        return True, res

    def inspect_cluster_deeply(self, cluster_id: str) -> Tuple[bool, str]:
        """Forces an immediate deep AI + Stackwalk + AV YARA + Open-Handle inspection on a cluster."""
        with self._lock:
            cl = self._clusters.get(cluster_id)
            if not cl:
                return False, "Cluster not found."
        notes = self._deep_inspect_cluster(cl, force=True)
        pre_armed = self._pre_arm_chronovault(cl)
        parts = []
        if notes:
            parts.append(f"Findings: {notes}")
        else:
            parts.append("No new memory/AV/canary anomalies")
        if pre_armed > 0:
            parts.append(f"ChronoVault snapshotted {pre_armed} open file(s)")
        return True, " • ".join(parts)

    def ingest_external_signal(
        self,
        *,
        source_engine: str,
        signal_type: str,
        phase: str = PHASE_P4_EVASION_MEM,
        weight: float = 0.65,
        pid: int = 0,
        process_name: str = "",
        exe_path: str = "",
        remote_ip: str = "",
        remote_port: int = 0,
        file_path: str = "",
        details: str = "",
        confirmed_malicious: bool = False,
    ) -> Optional[AegisMindEvent]:
        """
        Cross-subsystem intelligence fusion hook allowing ChronoVault, GhostGate, ExploitShield,
        ChainGuard, LineageGuard, BeaconShaper, AppPrint, TrapNet, MirageNet, Antivirus,
        RealtimeShield, EmailShield, and BrowserShield to feed AegisMind's AI brain.
        """
        if not self.is_enabled():
            return None

        eff_sig = signal_type if "." in signal_type else f"{source_engine}.{signal_type}"
        eff_details = details or f"[{source_engine}] {eff_sig}"
        is_trap_surface = source_engine in ("TrapNet", "MirageNet")
        is_security_tamper_sig = eff_sig.startswith((
            "Integrity.", "HoneyToken.", "Deception.", "SelfDefense.", "Credential.",
        ))

        # App & Suite Collaboration Filter: prevent Crazy Alchemy's own files and processes
        # (including pid=0 cross-engine reports from AppPrint/RealtimeShield/EmailShield) from
        # appearing as Threats or poisoning AegisMind's Bayesian brain.
        if not is_trap_surface:
            p_low_ext = (process_name or "").strip().lower()
            exe_base_ext = os.path.basename(exe_path).lower() if exe_path else ""
            if pid > 4 and _is_suite_process_or_admin_child(pid, p_low_ext, exe_path):
                with self._lock:
                    self._collab_suppressed_signals += 1
                return None
            if not is_security_tamper_sig:
                if exe_path and exe_base_ext not in SHARED_SYSTEM_INTERPRETERS and _is_verified_suite_binary(exe_path):
                    with self._lock:
                        self._collab_suppressed_signals += 1
                    return None
                if file_path and _is_verified_suite_binary(file_path):
                    with self._lock:
                        self._collab_suppressed_signals += 1
                    return None
                if pid <= 4 and p_low_ext in PROTECTED_SUITE_BINARIES and (
                    not exe_path or _is_verified_suite_binary(exe_path)
                ):
                    with self._lock:
                        self._collab_suppressed_signals += 1
                    return None
            if pid > 4 and (
                eff_sig in _SYMBIOSIS_BENIGN_CADENCE_SIGNALS
                or eff_sig in ("Network.AppPrintDNADrift",)
            ):
                sym_sup, _ = self._is_verified_symbiosis_agent_for_signal(
                    pid=pid,
                    signal_type=eff_sig,
                    extra_allowed_signals={"Network.AppPrintDNADrift"},
                )
                if sym_sup:
                    with self._lock:
                        self._collab_suppressed_signals += 1
                    return None

        if pid and pid > 4 and pid != os.getpid():
            evt = self._record_signal(
                pid=pid,
                process_name=process_name or f"pid_{pid}",
                exe_path=exe_path,
                signal_type=eff_sig,
                phase=phase,
                weight=weight,
                details=eff_details,
                remote_ip=remote_ip,
                remote_port=remote_port,
                file_path=file_path,
                is_cross_engine=True,
            )
            if confirmed_malicious and evt is not None and self.is_auto_learn_enabled():
                should_teach = False
                with self._lock:
                    cid = self._pid_to_cluster.get(pid)
                    cl = self._clusters.get(cid) if cid else None
                    if cl is not None and not cl.learned_threat_recorded:
                        cl.learned_threat_recorded = True
                        should_teach = True
                if should_teach and cl is not None:
                    self._teach_brain_from_cluster(
                        cl=cl,
                        label="threat",
                        confidence=min(0.99, max(0.82, weight)),
                        outcome=f"cross_engine_{source_engine.lower()}",
                        action_taken=evt.action_taken if evt else "CrossEngineCorroborated",
                        notes=eff_details,
                    )
            return evt

        # Host-level / IP-level surface event (e.g. TrapNet remote intruder, Email attachment, CanaryPoison)
        now = time.time()
        action_label = f"Cross-Engine Fused ({source_engine})"
        auto_blocked_ip = False
        if is_trap_surface and remote_ip and self.is_brain_traps_enabled():
            is_safe_skip = (
                is_non_routable_or_critical_ip(remote_ip, include_private=True)
                or is_protected_gaming_ip(remote_ip)
                or is_gaming_profile_active(self.profiles)
            )
            if self.is_training_mode():
                action_label = f"Brain Trap Alert Only (Training Sandbox) — {remote_ip}"
            elif not self.is_auto_contain_enabled():
                action_label = f"Brain Trap Alert Only (Auto-Contain OFF) — {remote_ip}"
            elif is_safe_skip:
                action_label = f"Brain Trap Hit (Protected/LAN Peer — Review) — {remote_ip}"
            elif self.fw_core and hasattr(self.fw_core, "block_ip"):
                try:
                    if self.fw_core.block_ip(
                        remote_ip,
                        reason=f"AegisMind Brain Trap Auto-Defense ({eff_sig} :{remote_port})",
                    ):
                        auto_blocked_ip = True
                        action_label = f"Brain Trap Auto-Blocked IP {remote_ip}"
                        with self._lock:
                            self._trap_auto_blocks += 1
                except Exception as exc:
                    logger.debug(f"AegisMind trap auto-block notice for {remote_ip}: {exc}")
            if self.adaptive_engine and hasattr(self.adaptive_engine, "boost_aegismind_pressure"):
                try:
                    self.adaptive_engine.boost_aegismind_pressure(0.75 if auto_blocked_ip else 0.50)
                except Exception:
                    pass

        with self._lock:
            suppressed, _ = self._is_signal_baselined_locked(
                (f"surface:{source_engine}:{eff_sig}", f"surface:{source_engine}"),
                eff_sig,
                self._training_mode,
            )
            if suppressed:
                return None
            feats, motifs, toks = self.brain.extract_features(
                process_name=process_name or source_engine,
                exe_path=exe_path,
                signals=[(eff_sig, phase, weight)],
                remote_ports=[remote_port] if remote_port > 0 else (),
                is_staging=bool(exe_path and _is_extended_staging(exe_path)),
            )
            evt = AegisMindEvent(
                event_id=f"am_ext_{int(now * 1000)}_{len(self._events)}",
                timestamp=now,
                cluster_id=f"surface:{source_engine}",
                root_pid=0,
                process_name=process_name or source_engine,
                pid=0,
                signal_type=eff_sig,
                phases=[phase],
                convergence_score=min(1.5, float(weight) * 1.25),
                action_taken=action_label,
                details=eff_details,
                remote_ip=remote_ip,
                file_path=file_path,
                ai_threat_prob=min(0.98, max(0.45, float(weight))),
                predicted_next_phase=self.brain.predict_next_phase([phase])[0],
                ai_reasoning=" | ".join(motifs[:4]),
            )
            self._events.append(evt)
            self._total_signals += 1

        if confirmed_malicious and self.is_auto_learn_enabled():
            sha = _sha256_file(Path(file_path)) if (file_path and os.path.isfile(file_path)) else ""
            self.brain.learn_from_episode(
                episode_id=f"ep_ext_{int(now * 1000)}_{source_engine}",
                label="threat",
                confidence=min(0.98, max(0.80, weight)),
                root_name=process_name or source_engine,
                root_exe=exe_path or file_path,
                file_sha256=sha,
                phases=[phase],
                signals=[eff_sig],
                feature_keys=feats,
                motifs=motifs,
                tokens=toks,
                ports=[remote_port] if remote_port > 0 else (),
                remote_ips=[remote_ip] if remote_ip else (),
                action_taken=action_label,
                outcome=f"cross_engine_{source_engine.lower()}",
                summary=eff_details,
            )

        if is_trap_surface or confirmed_malicious:
            w_title = (
                f"AegisMind™ Trap Blocked Intruder {remote_ip}"
                if auto_blocked_ip
                else (
                    f"AegisMind™ Trap Triggered ({source_engine})"
                    if is_trap_surface
                    else f"AegisMind™ Critical Alert ({source_engine})"
                )
            )
            self._emit_warning(
                severity="critical" if (auto_blocked_ip or confirmed_malicious) else "warning",
                title=w_title,
                message=f"{eff_details}\nAction: {action_label}",
                action_taken=action_label,
                source="trap" if is_trap_surface else "exploit",
                remote_ip=remote_ip,
                process_name=process_name or source_engine,
                pid=0,
                cluster_id=f"surface:{source_engine}",
                dedup_key=f"ext:{source_engine}:{remote_ip}:{eff_sig}:{remote_port}",
            )
        return evt

    def analyze_command_or_file(self, input_text_or_path: str) -> Dict[str, Any]:
        """
        Evaluates an arbitrary command line or script/executable file path using AegisMind's
        Cognitive Brain without mutating live process clusters or learning state.
        """
        raw = (input_text_or_path or "").strip()
        if not raw:
            return {"error": "Provide a command line or file path."}
        is_file = os.path.isfile(raw)
        if is_file and _is_verified_suite_binary(raw):
            base_name = os.path.basename(raw)
            return {
                "target": raw,
                "is_file": True,
                "is_suite_file": True,
                "matched_signals": [],
                "threat_probability": 0.0,
                "threat_pct": 0,
                "effective_threat_prob": 0.0,
                "effective_threat_pct": 0,
                "recommended_action": ACTION_OBSERVE,
                "action_confidence": 1.0,
                "benign_familiarity": 1.0,
                "dna_anomaly_z": 0.0,
                "predicted_next_phase": "",
                "predicted_next_prob": 0.0,
                "escalation_risk": 0.0,
                "top_factors": [f"Verified Crazy Alchemy app file ({base_name}) — collaborating with AegisMind"],
                "extracted_motifs": [],
                "feature_keys": [],
                "mitre_techniques": [],
                "mitre_tactics": [],
                "waterfall": [{"label": "Verified Suite App Asset", "family": "suite", "delta": -4.0, "raw_delta": -4.0, "capped": False}],
                "feature_contributions": [],
                "base_prior_logit": -1.15,
                "total_logit": -5.15,
            }
        pname = os.path.basename(raw).lower() if is_file else (raw.split()[0].lower() if raw.split() else "unknown")
        exe_p = raw if is_file else ""
        script_p = raw if (is_file and raw.lower().endswith(_SCRIPT_FILE_EXTS)) else _extract_script_target(pname, raw.split())
        cmdline = [raw] if not is_file else [pname, raw]
        is_stag = bool(exe_p and _is_extended_staging(exe_p))
        is_sign = bool(exe_p and not is_stag and is_trusted_signed_binary_cached(exe_p))
        sha = _sha256_file(Path(exe_p)) if is_file else ""

        sigs: List[Tuple[str, str, float]] = []
        cmd_low = raw.lower()
        for marker, phase, tag, weight in INLINE_EXPLOIT_MARKERS:
            if marker in cmd_low:
                sigs.append((f"Command.{tag}", phase, weight))
        if is_stag and not is_sign:
            sigs.append(("Staging.UnsignedBinary", PHASE_P2_MUTATION, 0.25))

        phases = list(dict.fromkeys(ph for _, ph, _ in sigs))
        conv = sum(w for _, _, w in sigs)
        out = self.brain.explain_assessment(
            entity_key=_normalize_exe_key(exe_p) if exe_p else f"manual:{pname}",
            display_name=os.path.basename(exe_p) if exe_p else pname,
            process_name=pname,
            root_name=pname,
            exe_path=exe_p,
            cmdline=cmdline,
            signals=sigs,
            active_phases=phases,
            convergence_score=conv,
            is_signed=is_sign,
            is_staging=is_stag,
            has_hard_critical=any(_is_hard_critical_signal(s) for s, _, _ in sigs),
            script_target=script_p,
            file_sha256=sha,
        )
        out["target"] = raw
        out["is_file"] = is_file
        out["matched_signals"] = [s for s, _, _ in sigs]
        return out

    def run_cognitive_reflection(self) -> Dict[str, Any]:
        """Runs on-demand memory consolidation and pattern synthesis."""
        return self.brain.run_consolidation()

    def train_event_safe(
        self,
        event_id: str = "",
        cluster_id: str = "",
        process_name: str = "",
        signal_type: str = "",
        notes: str = "User Trained Safe from Event",
    ) -> Tuple[bool, str]:
        """Trains AegisMind on a selected alert event (cluster-backed or surface probe) and clears it."""
        matched_evt: Optional[AegisMindEvent] = None
        with self._lock:
            if event_id:
                for ev in self._events:
                    if ev.event_id == event_id:
                        matched_evt = ev
                        break
            if matched_evt is not None:
                cluster_id = matched_evt.cluster_id or cluster_id
                process_name = matched_evt.process_name or process_name
                signal_type = matched_evt.signal_type or signal_type
                pid = matched_evt.pid
                file_path = matched_evt.file_path
            else:
                pid = 0
                file_path = ""

            cl = self._clusters.get(cluster_id) if cluster_id else None
        if cl is not None:
            return self.train_cluster_safe(cluster_id, notes=notes)

        exe_path = ""
        if pid > 4:
            snap = self._get_proc_snapshot(pid, time.time())
            if snap:
                process_name = process_name or snap[0]
                exe_path = snap[1] or ""

        p_low = (process_name or "").strip().lower()
        bkeys, primary_bkey, b_display = _build_baseline_keys(
            p_low, exe_path, p_low, exe_path, script_target=""
        )
        if cluster_id.startswith("surface:"):
            primary_bkey = f"{cluster_id}:{signal_type}" if signal_type else cluster_id
            b_display = f"{process_name or cluster_id}"
            grant_sigs: Tuple[str, ...] = (signal_type,) if signal_type else ("*",)
        elif exe_path and p_low not in SHARED_SYSTEM_INTERPRETERS:
            grant_sigs = ("*",)
        elif signal_type:
            grant_sigs = (signal_type,)
        else:
            return False, "Cannot determine a safe training scope for this event."

        with self._lock:
            self._upsert_baseline_locked(
                baseline_key=primary_bkey,
                display_name=b_display,
                exe_path=exe_path if p_low not in SHARED_SYSTEM_INTERPRETERS else "",
                lineage_label=cluster_id if cluster_id.startswith("surface:") else f"{p_low}->{p_low}",
                trust_state="user_trained_safe",
                signals=grant_sigs,
                notes=notes or file_path,
            )
            self._events = deque(
                (
                    e for e in self._events
                    if not (
                        (event_id and e.event_id == event_id)
                        or (cluster_id and signal_type and e.cluster_id == cluster_id and e.signal_type == signal_type)
                    )
                ),
                maxlen=self._events.maxlen or 250,
            )
        feats, motifs, toks = self.brain.extract_features(
            process_name=p_low,
            exe_path=exe_path,
            signals=[(signal_type, PHASE_P1_RECON, 0.4)] if signal_type else (),
        )
        self.brain.learn_from_episode(
            episode_id=f"ep_safe_{primary_bkey}",
            label="safe",
            confidence=0.95,
            root_name=p_low or b_display,
            root_exe=exe_path,
            signals=[signal_type] if signal_type else [],
            feature_keys=feats,
            motifs=motifs,
            tokens=toks,
            action_taken="User Trained Safe",
            outcome="user_trained_safe",
            summary=notes or f"User trained safe: {b_display}",
        )
        return True, f"Trained AegisMind baseline '{b_display}' ({', '.join(grant_sigs)})."

    def train_process_safe(
        self,
        exe_path: str = "",
        process_name: str = "",
        signal_type: str = "*",
        notes: str = "Manually Trusted Application",
    ) -> Tuple[bool, str]:
        """Explicitly trains AegisMind to trust a specific application executable."""
        cleaned_exe = (exe_path or "").strip()
        p_low = (process_name or os.path.basename(cleaned_exe) or "").strip().lower()
        if not cleaned_exe:
            return False, "Executable path is required to train a trusted application."
        eff_sig = (signal_type or "*").strip() or "*"
        if p_low in SHARED_SYSTEM_INTERPRETERS and eff_sig == "*":
            return False, (
                f"Cannot wildcard-trust shared system interpreter '{p_low}'. "
                "Train the parent app, specific script, or specific event instead."
            )

        ek = _normalize_exe_key(cleaned_exe)
        with self._lock:
            if eff_sig == "*":
                self._allowlisted_lineages.add(ek)
            self._upsert_baseline_locked(
                baseline_key=ek,
                display_name=os.path.basename(cleaned_exe) or p_low,
                exe_path=cleaned_exe,
                lineage_label=p_low,
                trust_state="user_trained_safe",
                signals=(eff_sig,),
                notes=notes,
            )
        feats, motifs, toks = self.brain.extract_features(
            process_name=p_low,
            exe_path=cleaned_exe,
            signals=[(eff_sig, PHASE_P1_RECON, 0.2)] if eff_sig and eff_sig != "*" else [],
            is_signed=bool(is_trusted_signed_binary_cached(cleaned_exe, allow_staging=True)),
            is_staging=bool(_is_extended_staging(cleaned_exe)),
        )
        file_sha = _sha256_file(Path(cleaned_exe))
        self.brain.learn_from_episode(
            episode_id=f"safe_app_{hashlib.sha1(ek.encode('utf-8', errors='ignore')).hexdigest()[:12]}",
            label="safe",
            confidence=0.96,
            root_name=p_low,
            root_exe=cleaned_exe,
            file_sha256=file_sha,
            signals=[eff_sig] if eff_sig and eff_sig != "*" else [],
            feature_keys=feats,
            motifs=motifs,
            tokens=toks,
            action_taken="User Trained Safe App",
            outcome="user_trained_safe",
            summary=notes or f"User trained safe app: {os.path.basename(cleaned_exe) or p_low}",
        )
        return True, f"Trained AegisMind to trust '{os.path.basename(cleaned_exe) or p_low}'."

    def get_learned_baselines(self) -> List[Dict[str, Any]]:
        """Returns all persistent learned & user-trained behavioral baselines."""
        with self._lock:
            self._load_baselines_locked(force=True)
            items = [dict(v) for v in self._baselines.values()]
        items.sort(
            key=lambda r: (0 if r.get("trust_state") == "user_trained_safe" else 1, -float(r.get("last_seen", 0.0)))
        )
        return items

    def remove_baseline(self, baseline_key: str) -> bool:
        """Removes a learned or user-trained baseline rule by key."""
        if not baseline_key:
            return False
        conn: Optional[sqlite3.Connection] = None
        deleted = False
        removed_meta: Optional[Dict[str, Any]] = None
        with self._lock:
            self._allowlisted_lineages.discard(baseline_key)
            removed_meta = self._baselines.pop(baseline_key, None)
            try:
                conn = self._connect_baseline_db()
                cur = conn.execute("DELETE FROM learned_baselines WHERE baseline_key = ?", (baseline_key,))
                conn.commit()
                deleted = cur.rowcount > 0
                self._db_mtime_sig = self._current_db_file_sig()
            except Exception as exc:
                logger.debug(f"AegisMind remove_baseline notice: {exc}")
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
        if deleted and removed_meta:
            self.brain.forget_safe_baseline(
                exe_path=str(removed_meta.get("exe_path") or ""),
                process_name=str(removed_meta.get("lineage_label") or removed_meta.get("display_name") or ""),
            )
        return deleted

    def clear_baselines(self, user_only: bool = False) -> int:
        """Clears stored baselines (all, or user-trained rules only)."""
        conn: Optional[sqlite3.Connection] = None
        removed = 0
        removed_metas: List[Tuple[str, str]] = []
        with self._lock:
            try:
                conn = self._connect_baseline_db()
                if user_only:
                    rows = conn.execute(
                        "SELECT baseline_key, exe_path, lineage_label FROM learned_baselines WHERE trust_state = 'user_trained_safe'"
                    ).fetchall()
                    cur = conn.execute("DELETE FROM learned_baselines WHERE trust_state = 'user_trained_safe'")
                    for r in rows:
                        self._allowlisted_lineages.discard(r[0])
                        removed_metas.append((str(r[1] or ""), str(r[2] or "")))
                else:
                    rows = conn.execute("SELECT exe_path, lineage_label FROM learned_baselines").fetchall()
                    removed_metas = [(str(r[0] or ""), str(r[1] or "")) for r in rows]
                    cur = conn.execute("DELETE FROM learned_baselines")
                    self._allowlisted_lineages.clear()
                    self._benign_learn_seen.clear()
                conn.commit()
                removed = int(cur.rowcount or 0)
                self._load_baselines_locked(force=True)
            except Exception as exc:
                logger.debug(f"AegisMind clear_baselines notice: {exc}")
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
        for ep, ll in removed_metas:
            self.brain.forget_safe_baseline(exe_path=ep, process_name=ll)
        return removed

    def reset_to_defaults(self) -> None:
        """Resets AegisMind state, learned baselines, and cognitive memory back to factory defaults."""
        self.clear_telemetry()
        self.clear_baselines(user_only=False)
        self.brain.clear_all_memory(keep_priors=True)
        with self._lock:
            self._is_enabled = True
            self._auto_contain = True
            self._training_mode = False
            self._auto_learn = True
            self._enable_stackwalk = True
            self._allowlisted_lineages.clear()
            self._config_hashes.clear()
            self._issued_canaries.clear()
            self._av_scan_cache.clear()
            self._seed_critical_file_hashes()
            self._trained_observations = 0
            self._total_containments = 0

    # ── Sensor 1: Fast Process-Tree Cadence & Mutation Detector ──────

    def inspect_process_spawn(
        self,
        pid: int,
        proc_name: str,
        ppid: int,
        parent_name: str,
        cmdline: List[str],
        exe_path: str = "",
        create_time: float = 0.0,
        record_cadence: bool = True,
    ) -> Optional[AegisMindEvent]:
        """Evaluates a newly spawned process for AI-agent cadence, payload mutation, and inline exploits."""
        if not self.is_enabled() or pid <= 4 or pid == os.getpid():
            return None

        p_low = (proc_name or "").strip().lower()
        if (
            _is_suite_process_or_admin_child(pid, p_low, exe_path, ppid=ppid)
            or is_gaming_or_anticheat_process(p_low, exe_path)
        ):
            return None

        now = time.time()
        script_target = _extract_script_target(p_low, cmdline)
        cl = self._get_or_create_cluster(
            pid, p_low, exe_path, ppid=ppid, ctime=create_time, script_target=script_target
        )
        if cl is None:
            return None

        payload_tokens = _tokenize_payload_cmdline(cmdline)
        cmd_str = " ".join(str(a) for a in (cmdline or ()))
        cmd_low = cmd_str.lower()
        last_evt: Optional[AegisMindEvent] = None
        with self._lock:
            if cmdline:
                cl.last_cmdline = list(cmdline)
            issued_canaries_snap = list(self._issued_canaries)
            spawn_rate_25s = float(sum(1 for t in cl.spawn_timestamps if (now - t) <= 25.0))

        # A. Cadence & Tool Entropy Analysis (Bimodal Agent Burst Detector)
        burst_alert = False
        burst_details = ""
        mutation_alert = False
        mutation_details = ""

        is_benign_dev_tool = p_low in BENIGN_DEV_AND_BUILD_TOOLS
        is_browser_proc = is_trusted_web_browser_process(p_low, exe_path)

        # Evaluate root signature OUTSIDE self._lock (WinVerifyTrust/disk I/O must never stall engine)
        root_exe_snap = ""
        with self._lock:
            root_exe_snap = cl.root_exe or ""
        root_exe_trusted = bool(root_exe_snap and is_trusted_signed_binary_cached(root_exe_snap))

        if record_cadence:
            with self._lock:
                if not is_benign_dev_tool and not is_browser_proc:
                    cl.spawn_timestamps.append(now)
                    cl.spawned_tool_names.append(p_low)

                    recent_ts = [t for t in cl.spawn_timestamps if (now - t) <= 25.0]
                    if len(recent_ts) >= 6:
                        intervals = [recent_ts[i] - recent_ts[i - 1] for i in range(1, len(recent_ts))]
                        mean_dt = sum(intervals) / len(intervals)
                        var_dt = sum((x - mean_dt) ** 2 for x in intervals) / len(intervals)
                        fano = (var_dt / mean_dt) if mean_dt > 0.05 else 0.0

                        recent_tools = list(cl.spawned_tool_names)[-len(recent_ts):]
                        unique_tools = len(set(recent_tools))
                        # Distinct tool entropy distinguishes AI agent tool chaining from homogenous build loops
                        counts: Dict[str, int] = {}
                        for tn in recent_tools:
                            counts[tn] = counts.get(tn, 0) + 1
                        tool_ent = 0.0
                        for cnt in counts.values():
                            prob = cnt / float(len(recent_tools))
                            tool_ent -= prob * math.log2(prob)

                        if unique_tools >= 4 and tool_ent >= 1.85 and (fano >= 0.90 or len(recent_ts) >= 8):
                            burst_alert = True
                            burst_details = (
                                f"Autonomous Agent Tool-Loop Cadence: {len(recent_ts)} spawns / 25s across "
                                f"{unique_tools} distinct tools (Entropy={tool_ent:.2f}, Fano={fano:.2f})"
                            )

                # B. Iterative Payload Mutation Drift (AI retrying mutated commands; skip transfer tools like curl/wget)
                if (
                    p_low in DYNAMIC_SCRIPT_AND_LOLBINS
                    and p_low not in {"curl.exe", "wget.exe"}
                    and len(payload_tokens) >= 2
                ):
                    hist = cl.interpreter_cmd_history.setdefault(p_low, deque(maxlen=12))
                    recent_cmds = [(ts, toks) for ts, toks in hist if (now - ts) <= 90.0]
                    if recent_cmds:
                        prev_ts, prev_toks = recent_cmds[-1]
                        drift = _cmdline_mutation_distance(prev_toks, payload_tokens)
                        if 0.06 <= drift <= 0.65 and (now - prev_ts) <= 60.0:
                            cl.mutation_hits += 1
                            is_inline_or_untrusted = (
                                any(f in cmd_low for f in (" -c ", " -e ", " -enc", " /c ", " -command "))
                                or (root_exe_snap and not root_exe_trusted)
                            )
                            needed_hits = 2 if (is_inline_or_untrusted and not (script_target and " -c " not in cmd_low and " -e " not in cmd_low)) else 4
                            if cl.mutation_hits >= needed_hits:
                                mutation_alert = True
                                mutation_details = (
                                    f"Adaptive Payload Mutation Loop in '{p_low}': "
                                    f"{cl.mutation_hits + 1} mutated iterations (TokenDrift={drift:.2f})"
                                )
                    hist.append((now, payload_tokens))

        if burst_alert:
            burst_evt = self._record_signal(
                pid=pid,
                process_name=p_low,
                exe_path=exe_path,
                ppid=ppid,
                create_time=create_time,
                signal_type="Agentic.ToolLoopBurst",
                phase=PHASE_P2_MUTATION,
                weight=0.52,
                details=burst_details,
            )
            if burst_evt is not None:
                with self._lock:
                    self._agentic_bursts_caught += 1
                last_evt = burst_evt

        if mutation_alert:
            last_evt = self._record_signal(
                pid=pid,
                process_name=p_low,
                exe_path=exe_path,
                ppid=ppid,
                create_time=create_time,
                signal_type="Agentic.PayloadMutationLoop",
                phase=PHASE_P2_MUTATION,
                weight=0.55,
                details=mutation_details,
            ) or last_evt

        # C. Recon / Discovery Tool Cluster Signal
        if p_low in RECON_DISCOVERY_TOOLS:
            last_evt = self._record_signal(
                pid=pid,
                process_name=p_low,
                exe_path=exe_path,
                ppid=ppid,
                create_time=create_time,
                signal_type="Recon.SystemDiscoveryTool",
                phase=PHASE_P1_RECON,
                weight=0.28,
                details=f"Discovery tool '{p_low}' executed by '{parent_name}' ({cmd_str[:120]})",
            ) or last_evt

        # D. Inline Exploit / Obfuscation / Tampering Markers (covers python/node/powershell/etc. + decoded CLI)
        canon_cmd, dec_cli_chunks, was_cli_obf = _deobfuscate_command_line(cmd_str)
        effective_cmd_low = f"{canon_cmd} {' '.join(dec_cli_chunks)}".lower() if (dec_cli_chunks or was_cli_obf) else cmd_low
        # Require -m runner flag immediately after Python exe with no -c inline code injection
        is_python_test_runner = (
            p_low in {"python.exe", "pythonw.exe", "py.exe"}
            and not (exe_path and _is_extended_staging(exe_path))
            and " -c " not in cmd_low
            and bool(re.search(r"^(?:\"[^\"]+\"|\S+)\s+-m\s+(?:pytest|unittest|ruff|mypy)(?:\s|$)", cmd_low))
        )
        matched_inline = False
        if not is_python_test_runner and (not is_benign_dev_tool or p_low == "msbuild.exe"):
            for marker, phase, tag, weight in INLINE_EXPLOIT_MARKERS:
                if marker in effective_cmd_low:
                    if tag == "SuiteServiceTampering" and not any(v in effective_cmd_low for v in _SERVICE_TAMPER_VERBS):
                        continue
                    matched_inline = True
                    dec_note = " (inside deobfuscated/Base64 payload)" if (marker not in cmd_low) else ""
                    last_evt = self._record_signal(
                        pid=pid,
                        process_name=p_low,
                        exe_path=exe_path,
                        ppid=ppid,
                        create_time=create_time,
                        signal_type=f"Command.{tag}",
                        phase=phase,
                        weight=weight,
                        details=f"Detected '{marker}' inside {p_low} command line{dec_note}",
                        cmdline=cmdline,
                    ) or last_evt
            if was_cli_obf and dec_cli_chunks and not matched_inline and not is_browser_proc:
                last_evt = self._record_signal(
                    pid=pid,
                    process_name=p_low,
                    exe_path=exe_path,
                    ppid=ppid,
                    create_time=create_time,
                    signal_type="Command.ObfuscatedBase64Payload",
                    phase=PHASE_P2_MUTATION,
                    weight=0.50,
                    details=f"De-obfuscated Base64/caret/backtick payload in {p_low}: {dec_cli_chunks[0][:100]}",
                    cmdline=cmdline,
                ) or last_evt

        # E. High-entropy encoded blob / inline script payload (check ALL candidate blobs, not just first match!)
        if p_low in DYNAMIC_SCRIPT_AND_LOLBINS and not is_python_test_runner and not is_browser_proc:
            for b64_match in _BASE64_BLOB_RE.finditer(cmd_str):
                blob = b64_match.group(0)
                if _looks_like_path_or_url(cmd_str, blob, b64_match.start()):
                    continue
                ent = _shannon_entropy_str(blob)
                if ent >= 4.55:
                    last_evt = self._record_signal(
                        pid=pid,
                        process_name=p_low,
                        exe_path=exe_path,
                        ppid=ppid,
                        create_time=create_time,
                        signal_type="Payload.HighEntropyEncoded",
                        phase=PHASE_P2_MUTATION,
                        weight=0.45,
                        details=f"High-entropy encoded payload ({len(blob)} chars, H={ent:.2f}) in {p_low}",
                    ) or last_evt
                    break

        # F. Unsigned execution from extended staging dirs + Credential path on CLI
        exe_norm_low = (exe_path or "").lower().replace("/", "\\")
        is_dev_env_bin = any(seg in exe_norm_low for seg in _VENV_OR_DEV_SEGMENTS)
        if (
            exe_path
            and _is_extended_staging(exe_path)
            and not is_dev_env_bin
            and not is_benign_dev_tool
            and not is_trusted_signed_binary_cached(exe_path, allow_staging=True)
        ):
            last_evt = self._record_signal(
                pid=pid,
                process_name=p_low,
                exe_path=exe_path,
                ppid=ppid,
                create_time=create_time,
                signal_type="Staging.UnsignedBinary",
                phase=PHASE_P2_MUTATION,
                weight=0.25,
                details=f"Unsigned binary running from staging path: {exe_path}",
            ) or last_evt

        if p_low not in _CLI_CRED_EXEMPT_TOOLS and not is_python_test_runner and not is_browser_proc:
            norm_cmd_path = cmd_low.replace("/", "\\")
            for pat, cat in _matches_credential_target(norm_cmd_path):
                if p_low == "node.exe" and "npm" in cat.lower():
                    continue
                if p_low in {"python.exe", "pythonw.exe", "py.exe"} and "pypi" in cat.lower():
                    continue
                last_evt = self._record_signal(
                    pid=pid,
                    process_name=p_low,
                    exe_path=exe_path,
                    ppid=ppid,
                    create_time=create_time,
                    signal_type="Credential.CLIReference",
                    phase=PHASE_P3_CREDENTIALS,
                    weight=0.55,
                    details=f"Command line references {cat} ({pat})",
                    file_path=pat,
                    cmdline=cmdline,
                ) or last_evt

        # G. Cross-Process CanaryPoison Replay Detection
        if issued_canaries_snap and cmd_low:
            for c_tok in issued_canaries_snap:
                if c_tok and c_tok in cmd_low:
                    last_evt = self._record_signal(
                        pid=pid,
                        process_name=p_low,
                        exe_path=exe_path,
                        ppid=ppid,
                        create_time=create_time,
                        signal_type="Deception.CanaryTokenReplay",
                        phase=PHASE_P3_CREDENTIALS,
                        weight=0.82,
                        details=f"Process replayed poisoned Phantom/MirageNet Canary token '{c_tok}' on CLI",
                        cmdline=cmdline,
                    ) or last_evt
                    break

        # H. Deep Script Content Inspection (catches malicious payloads inside .py/.ps1/.js/.vbs/.bat files)
        if script_target and not is_python_test_runner and not is_benign_dev_tool:
            script_low = script_target.lower().replace("/", "\\")
            if not any(seg in script_low for seg in _VENV_OR_DEV_SEGMENTS):
                script_res = self.brain.inspect_script_content(script_target)
                if script_res is not None and script_res.risk_score >= 0.60 and script_res.motifs:
                    has_evasion_m = any(
                        m in script_res.motifs
                        for m in ("amsi_or_etw_bypass", "defense_tamper", "shadow_copy_tamper", "script_remote_inject", "indirect_syscall")
                    )
                    has_cred_m = any(m in script_res.motifs for m in ("lsass_or_sam_access", "dpapi_decrypt_api"))
                    s_phase = (
                        PHASE_P4_EVASION_MEM if has_evasion_m
                        else (PHASE_P3_CREDENTIALS if has_cred_m else PHASE_P2_MUTATION)
                    )
                    last_evt = self._record_signal(
                        pid=pid,
                        process_name=p_low,
                        exe_path=exe_path,
                        ppid=ppid,
                        create_time=create_time,
                        script_target=script_target,
                        signal_type="Payload.ScriptDeepInspection",
                        phase=s_phase,
                        weight=min(0.82, max(0.42, script_res.risk_score * 0.65)),
                        details=script_res.summary or f"High-risk script content in {script_target}",
                        file_path=script_target,
                        cmdline=cmdline,
                    ) or last_evt

        # I. Statistical Behavioral DNA Drift Check (detects out-of-distribution deviations on known entities)
        if not is_benign_dev_tool and not is_python_test_runner and not is_browser_proc:
            _, primary_ek, disp_ek = _build_baseline_keys(
                p_low, exe_path, cl.root_name, cl.root_exe, script_target=script_target
            )
            dna_z, dna_reasons = self.brain.observe_entity_dna(
                entity_key=primary_ek,
                display_name=disp_ek,
                spawn_rate=spawn_rate_25s,
                cmd_entropy=_shannon_entropy_str(cmd_str),
                cmd_len=float(len(cmd_str)),
                net_ep_count=float(len(cl.remote_ips_seen)),
                tools=[p_low],
                is_clean=True,
                learn_update=False,
            )
            if dna_z >= 3.3 and dna_reasons:
                last_evt = self._record_signal(
                    pid=pid,
                    process_name=p_low,
                    exe_path=exe_path,
                    ppid=ppid,
                    create_time=create_time,
                    script_target=script_target,
                    signal_type="Anomaly.BehavioralDNADrift",
                    phase=PHASE_P2_MUTATION,
                    weight=min(0.62, 0.30 + (dna_z - 3.0) * 0.12),
                    details=f"Out-of-distribution Behavioral DNA drift ({dna_z:.1f}σ) for {disp_ek}: {'; '.join(dna_reasons)}",
                    cmdline=cmdline,
                ) or last_evt

        return last_evt

    def _poll_processes_and_cadence(self, now: float) -> None:
        if not HAS_PSUTIL:
            return
        active_seen: Dict[int, float] = {}
        active_names: Dict[int, str] = {}
        new_procs: List[Tuple[Any, dict, float]] = []
        pid_names: Dict[int, str] = {}
        passive_cands: List[Tuple[int, str, str]] = []

        for proc in psutil.process_iter(["pid", "name", "ppid", "exe", "create_time"]):
            try:
                info = proc.info
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            pid = int(info.get("pid") or 0)
            if pid <= 4:
                continue
            name = info.get("name") or ""
            exe_p = info.get("exe") or ""
            pid_names[pid] = name
            ct = float(info.get("create_time") or 0.0)
            active_seen[pid] = ct
            active_names[pid] = name.lower()
            if exe_p and name:
                passive_cands.append((pid, name.lower(), exe_p))
            if pid in self._seen_procs:
                prev_ct = self._seen_procs[pid]
                if (ct > 0.0 and prev_ct == ct) or (ct == 0.0 and prev_ct == 0.0 and self._seen_proc_names.get(pid) == name.lower()):
                    continue
            new_procs.append((proc, info, ct))

        is_initial_seed = not self._seen_seeded
        self._seen_seeded = True
        self._seen_procs = active_seen
        self._seen_proc_names = active_names
        for proc, info, ct in new_procs:
            pid = int(info.get("pid") or 0)
            name = info.get("name") or ""
            exe_path = info.get("exe") or ""
            ppid = int(info.get("ppid") or 0)
            parent_name = pid_names.get(ppid, "")
            # On initial startup seed, only audit script/LOLBin/staging/untrusted binaries (skip cadence bursts)
            if is_initial_seed:
                n_low = name.lower()
                if n_low not in DYNAMIC_SCRIPT_AND_LOLBINS and not (exe_path and _is_extended_staging(exe_path)):
                    continue
            try:
                cmdline = proc.cmdline() or []
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                cmdline = []
            self.inspect_process_spawn(
                pid=pid,
                proc_name=name,
                ppid=ppid,
                parent_name=parent_name,
                cmdline=cmdline,
                exe_path=exe_path,
                create_time=ct,
                record_cadence=not is_initial_seed,
            )

        if self.is_auto_learn_enabled() and (now - self._last_passive_learn_ts) >= 15.0 and passive_cands:
            self._last_passive_learn_ts = now
            self._passive_learn_clean_processes(passive_cands, now)

    def _passive_learn_clean_processes(self, candidates: List[Tuple[int, str, str]], now: float) -> None:
        learned_this_tick = 0
        for pid, pname, pexe in candidates:
            if learned_this_tick >= 2:
                break
            if (
                not pexe
                or pname in SHARED_SYSTEM_INTERPRETERS
                or _is_extended_staging(pexe)
                or _is_protected_os_or_suite_process(pname, pexe, pid)
            ):
                continue
            ek = _normalize_exe_key(pexe)
            if not ek:
                continue
            with self._lock:
                last_seen = self._benign_learn_seen.get(ek, 0.0)
                if (now - last_seen) < 300.0:
                    continue
                self._benign_learn_seen[ek] = now
                if len(self._benign_learn_seen) > 2048:
                    self._benign_learn_seen = {
                        k: v for k, v in self._benign_learn_seen.items() if (now - v) < 900.0
                    }
                cid = self._pid_to_cluster.get(pid)
                cl = self._clusters.get(cid) if cid else None
                if cl and cl.signals:
                    continue
            if not is_trusted_signed_binary_cached(pexe):
                continue
            # Never auto-suppress Staging.UnsignedBinary or Recon.SystemDiscoveryTool for children of signed apps
            # (otherwise idle Word/Excel/Outlook blinds macro droppers & whoami/nltest recon forever!)
            with self._lock:
                cid2 = self._pid_to_cluster.get(pid)
                cl2 = self._clusters.get(cid2) if cid2 else None
                obs_spawn_rate = float(sum(1 for t in cl2.spawn_timestamps if (now - t) <= 25.0)) if cl2 else 0.0
            # Only feed Welford statistical DNA from actual observed CLI/socket telemetry (never synthetic constants),
            # and skip verified browsers whose tab/URL lengths and CDN fanout vary continuously by design.
            if HAS_PSUTIL and not is_trusted_web_browser_process(pname, pexe):
                try:
                    pr = psutil.Process(pid)
                    obs_cmd = pr.cmdline() or []
                    if obs_cmd:
                        obs_str = " ".join(str(x) for x in obs_cmd)
                        conn_fn = getattr(pr, "net_connections", None) or getattr(pr, "connections", None)
                        net_cnt = 0.0
                        if callable(conn_fn):
                            try:
                                net_cnt = float(len(conn_fn(kind="inet")))
                            except Exception:
                                net_cnt = 0.0
                        self.brain.observe_entity_dna(
                            entity_key=ek,
                            display_name=os.path.basename(pexe) or pname,
                            spawn_rate=obs_spawn_rate,
                            cmd_entropy=_shannon_entropy_str(obs_str),
                            cmd_len=float(len(obs_str)),
                            net_ep_count=net_cnt,
                            tools=[pname],
                            is_clean=True,
                            learn_update=True,
                        )
                except Exception:
                    pass
            learned_this_tick += 1

    # ── Sensor 2: Call-Stack Return-Address & RW->RX Syscall Auditor ──

    def audit_process_call_stack(self, pid: int, process_name: str = "", exe_path: str = "") -> List[str]:
        """
        Inspects active threads of `pid` for:
        1. Unbacked MEM_PRIVATE / MEM_MAPPED RIP (including RX/PAGE_EXECUTE, not only RWX).
        2. Indirect Syscall Gadgets: RIP inside MEM_IMAGE (e.g. ntdll.dll) while the top
           return address on [RSP] points into unbacked MEM_PRIVATE executable memory.
        Returns list of violation description strings.
        """
        if sys.platform != "win32" or pid <= 4 or pid == os.getpid() or not HAS_PSUTIL:
            return []
        if (
            _is_suite_process_or_admin_child(pid, process_name, exe_path)
            or is_gaming_or_anticheat_process(process_name, exe_path)
            or is_jit_or_dynamic_runtime_process(process_name, exe_path)
            or is_trusted_web_browser_process(process_name, exe_path)
        ):
            return []

        from ctypes import wintypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        is_64bit = (ctypes.sizeof(ctypes.c_void_p) == 8)

        MEM_COMMIT = 0x1000
        MEM_IMAGE = 0x1000000
        MEM_PRIVATE = 0x20000
        MEM_MAPPED = 0x40000
        EXEC_PROTS = {0x10, 0x20, 0x40, 0x80}
        PROCESS_QUERY_INFO = 0x0400
        PROCESS_VM_READ = 0x0010
        THREAD_ACCESS = 0x0040 | 0x0008 | 0x0002  # QUERY | GET_CONTEXT | SUSPEND_RESUME

        class MBI(ctypes.Structure):
            _fields_ = (
                [
                    ("BaseAddress", ctypes.c_void_p),
                    ("AllocationBase", ctypes.c_void_p),
                    ("AllocationProtect", wintypes.DWORD),
                    ("PartitionId", wintypes.WORD),
                    ("RegionSize", ctypes.c_size_t),
                    ("State", wintypes.DWORD),
                    ("Protect", wintypes.DWORD),
                    ("Type", wintypes.DWORD),
                ]
                if is_64bit
                else [
                    ("BaseAddress", ctypes.c_void_p),
                    ("AllocationBase", ctypes.c_void_p),
                    ("AllocationProtect", wintypes.DWORD),
                    ("RegionSize", ctypes.c_size_t),
                    ("State", wintypes.DWORD),
                    ("Protect", wintypes.DWORD),
                    ("Type", wintypes.DWORD),
                ]
            )

        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenThread.restype = wintypes.HANDLE
        kernel32.SuspendThread.argtypes = [wintypes.HANDLE]
        kernel32.SuspendThread.restype = wintypes.DWORD
        kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
        kernel32.ResumeThread.restype = wintypes.DWORD
        kernel32.GetThreadContext.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        kernel32.GetThreadContext.restype = wintypes.BOOL
        kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.ReadProcessMemory.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        if is_64bit:
            try:
                kernel32.IsWow64Process.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
                kernel32.IsWow64Process.restype = wintypes.BOOL
            except Exception:
                pass

        findings: List[str] = []
        try:
            proc_obj = psutil.Process(pid)
            resolved_exe = exe_path or (proc_obj.exe() or "")
            if is_jit_or_dynamic_runtime_process(process_name, resolved_exe):
                return []
            # Skip processes hosting .NET CLR, WebView2, CEF, JVM, Python, Node, QML, game engines, or overlays
            if has_dynamic_jit_or_game_module(proc_obj):
                return []
            threads = proc_obj.threads()[:24]
        except Exception:
            return []

        is_signed_host = bool(
            resolved_exe
            and not _is_extended_staging(resolved_exe)
            and is_trusted_signed_binary_cached(resolved_exe)
        )

        h_proc = kernel32.OpenProcess(PROCESS_QUERY_INFO | PROCESS_VM_READ, False, int(pid))
        if not h_proc:
            return []

        try:
            target_is_wow64 = False
            if is_64bit:
                try:
                    wow_flag = wintypes.BOOL(0)
                    if kernel32.IsWow64Process(h_proc, ctypes.byref(wow_flag)):
                        target_is_wow64 = bool(wow_flag.value)
                except Exception:
                    target_is_wow64 = False

            def _is_unbacked_exec(addr_val: int) -> Tuple[bool, int, int]:
                if not addr_val or addr_val < 0x10000:
                    return False, 0, 0
                mbi = MBI()
                if kernel32.VirtualQueryEx(h_proc, ctypes.c_void_p(addr_val), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
                    return False, 0, 0
                base_prot = int(mbi.Protect) & 0xFF
                if mbi.State == MEM_COMMIT and base_prot in EXEC_PROTS and mbi.Type in (MEM_PRIVATE, MEM_MAPPED):
                    return True, int(mbi.Type), base_prot
                return False, int(mbi.Type), base_prot

            def _is_call_preceded(ret_addr: int) -> bool:
                if ret_addr < 0x10007:
                    return False
                # Try 7B lookback, then 5B / 2B lookbacks so page-aligned VirtualAlloc buffers never fail across page boundaries
                for back, need in ((7, 5), (5, 5), (3, 3), (2, 2)):
                    cbuf = (ctypes.c_ubyte * back)()
                    nr = ctypes.c_size_t(0)
                    ok = kernel32.ReadProcessMemory(
                        h_proc, ctypes.c_void_p(ret_addr - back), cbuf, back, ctypes.byref(nr)
                    )
                    got = int(nr.value) if ok else 0
                    if got < need:
                        continue
                    b = bytes(cbuf[:got])
                    if len(b) >= 5 and b[-5] == 0xE8:
                        return True
                    for neg_off in (-2, -3, -4, -6, -7):
                        pos = len(b) + neg_off
                        if 0 <= pos < len(b) - 1 and b[pos] == 0xFF and (b[pos + 1] & 0x38) == 0x10:
                            return True
                    return False
                return False

            p_low_name = (process_name or "").strip().lower()
            is_jit_target = (
                is_jit_or_dynamic_runtime_process(p_low_name, resolved_exe)
                or is_trusted_web_browser_process(p_low_name, resolved_exe)
                or (p_low_name in BROWSERS_EXEMPT_FROM_FANOUT)
            )
            wow64_suspend = getattr(kernel32, "Wow64SuspendThread", None) if target_is_wow64 else None
            wow64_get_ctx = getattr(kernel32, "Wow64GetThreadContext", None) if target_is_wow64 else None
            if target_is_wow64 and (wow64_suspend is None or wow64_get_ctx is None):
                return []

            if target_is_wow64:
                wow64_suspend.argtypes = [wintypes.HANDLE]
                wow64_suspend.restype = wintypes.DWORD
                wow64_get_ctx.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
                wow64_get_ctx.restype = wintypes.BOOL

            use_x86_ctx = target_is_wow64 or (not is_64bit)
            ptr_step = 4 if use_x86_ctx else 8
            for t_info in threads:
                h_th = kernel32.OpenThread(THREAD_ACCESS, False, t_info.id)
                if not h_th:
                    continue
                try:
                    rip = 0
                    rsp = 0
                    stack_bytes = b""
                    if use_x86_ctx:
                        # WOW64_CONTEXT / x86 CONTEXT (716 bytes) requires 16-byte alignment
                        raw_w = (ctypes.c_ubyte * (716 + 16))()
                        aligned_w = (ctypes.addressof(raw_w) + 15) & ~15
                        ctypes.c_uint32.from_address(aligned_w).value = 0x00010001  # WOW64_CONTEXT_CONTROL
                        susp_fn = wow64_suspend if target_is_wow64 else kernel32.SuspendThread
                        get_fn = wow64_get_ctx if target_is_wow64 else kernel32.GetThreadContext
                        res_fn = getattr(kernel32, "Wow64ResumeThread", None) if target_is_wow64 else kernel32.ResumeThread
                        if res_fn is None:
                            res_fn = kernel32.ResumeThread
                        if susp_fn(h_th) == 0xFFFFFFFF:
                            continue
                        try:
                            if get_fn(h_th, ctypes.c_void_p(aligned_w)):
                                rip = int(ctypes.c_uint32.from_address(aligned_w + 0xB8).value)
                                rsp = int(ctypes.c_uint32.from_address(aligned_w + 0xC4).value)
                                if rsp > 0x10000:
                                    sbuf = (ctypes.c_ubyte * 128)()
                                    nread = ctypes.c_size_t(0)
                                    if kernel32.ReadProcessMemory(h_proc, ctypes.c_void_p(rsp), sbuf, 128, ctypes.byref(nread)):
                                        stack_bytes = bytes(sbuf[: int(nread.value)])
                        finally:
                            res_fn(h_th)
                    else:
                        raw_buf = (ctypes.c_ubyte * (1232 + 16))()
                        aligned_addr = (ctypes.addressof(raw_buf) + 15) & ~15
                        ctypes.c_uint32.from_address(aligned_addr + 0x30).value = 0x00100001  # CONTEXT_CONTROL

                        if kernel32.SuspendThread(h_th) == 0xFFFFFFFF:
                            continue
                        try:
                            if kernel32.GetThreadContext(h_th, ctypes.c_void_p(aligned_addr)):
                                rip = int(ctypes.c_uint64.from_address(aligned_addr + 0xF8).value)
                                rsp = int(ctypes.c_uint64.from_address(aligned_addr + 0x98).value)
                                if rsp > 0x10000:
                                    sbuf = (ctypes.c_ubyte * 256)()
                                    nread = ctypes.c_size_t(0)
                                    if kernel32.ReadProcessMemory(h_proc, ctypes.c_void_p(rsp), sbuf, 256, ctypes.byref(nread)):
                                        stack_bytes = bytes(sbuf[: int(nread.value)])
                        finally:
                            kernel32.ResumeThread(h_th)

                    if not rip:
                        continue

                    rip_unbacked, rip_mtype, rip_prot = _is_unbacked_exec(rip)
                    if rip_mtype == MEM_MAPPED and rip_prot not in (0x40, 0x80) and is_signed_host:
                        rip_unbacked = False
                    if rip_unbacked and (
                        rip_mtype == MEM_PRIVATE
                        or (rip_mtype == MEM_MAPPED and rip_prot in (0x40, 0x80) and not is_jit_target)
                    ):
                        mtype_lbl = "MEM_PRIVATE" if rip_mtype == MEM_PRIVATE else "MEM_MAPPED"
                        findings.append(
                            f"Thread TID {t_info.id} RIP=0x{rip:016X} in {mtype_lbl} (prot=0x{rip_prot:02X})"
                        )
                        continue

                    # Indirect Syscall / Stack-Spoof Detection:
                    # RIP is in MEM_IMAGE (e.g. ntdll syscall stub), yet top return pointer on [RSP] sits in MEM_PRIVATE!
                    # Skip JIT targets and signed non-interpreter desktop/game binaries (which legitimately use ATL/WRL/GPU/overlay thunks).
                    is_native_signed_app = is_signed_host and p_low_name not in DYNAMIC_SCRIPT_AND_LOLBINS
                    if rip_mtype == MEM_IMAGE and stack_bytes and len(stack_bytes) >= ptr_step and not is_jit_target and not is_native_signed_app:
                        scan_limit = min(len(stack_bytes), 32 * ptr_step)
                        for off in range(0, scan_limit - (ptr_step - 1), ptr_step):
                            ret_ptr = int.from_bytes(stack_bytes[off: off + ptr_step], "little")
                            ret_unbacked, ret_mtype, ret_prot = _is_unbacked_exec(ret_ptr)
                            if ret_unbacked and ret_mtype == MEM_PRIVATE:
                                if off == 0 or _is_call_preceded(ret_ptr):
                                    findings.append(
                                        f"IndirectSyscall/StackAnomaly TID {t_info.id}: RIP=0x{rip:016X} (MEM_IMAGE) "
                                        f"called from [RSP+0x{off:X}]=0x{ret_ptr:016X} (MEM_PRIVATE prot=0x{ret_prot:02X})"
                                    )
                                    break
                finally:
                    kernel32.CloseHandle(h_th)
        finally:
            kernel32.CloseHandle(h_proc)

        return findings

    def _poll_elevated_cluster_stacks(self, now: float) -> None:
        """
        Audits call stacks of PIDs in genuinely escalating clusters without periodically
        suspending threads on active games, browsers, or signed benign applications.
        """
        if is_gaming_profile_active(self.profiles):
            return

        candidates: List[Tuple[int, str, str]] = []
        with self._lock:
            for cl in self._clusters.values():
                if cl.contained:
                    continue
                decayed = cl.decayed_phase_scores(now)
                conv_score, active_phase_cnt = cl.convergence_score(now)
                strong_non_mem = any(
                    p != PHASE_P4_EVASION_MEM and float(decayed.get(p, 0.0)) >= 0.50
                    for p in ALL_PHASES
                )
                multi_phase = (active_phase_cnt >= 2 and conv_score >= 0.70)
                if not (cl.active_high_confidence(now) or multi_phase or strong_non_mem):
                    continue
                for pid in cl.pids:
                    if (now - self._audited_stack_pids.get(pid, 0.0)) < 12.0:
                        continue
                    pname = cl.process_names.get(pid, "")
                    pexe = cl.exe_paths.get(pid, "")
                    if (
                        is_gaming_or_anticheat_process(pname, pexe)
                        or is_trusted_web_browser_process(pname, pexe)
                        or is_jit_or_dynamic_runtime_process(pname, pexe)
                    ):
                        continue
                    candidates.append((pid, pname, pexe))
                    if len(candidates) >= 8:
                        break
                if len(candidates) >= 8:
                    break

        for pid, pname, pexe in candidates:
            with self._lock:
                self._audited_stack_pids[pid] = now
            # Do not periodically SuspendThread ordinary non-script signed binaries on background ticks
            # unless multi-phase/high-confidence exploit evidence already exists.
            p_low = (pname or "").strip().lower()
            if (
                pexe
                and not _is_extended_staging(pexe)
                and p_low not in DYNAMIC_SCRIPT_AND_LOLBINS
                and is_trusted_signed_binary_cached(pexe)
            ):
                with self._lock:
                    cid = self._pid_to_cluster.get(pid)
                    cl_ref = self._clusters.get(cid) if cid else None
                    has_strong_corrob = bool(
                        cl_ref
                        and (
                            cl_ref.active_high_confidence(now)
                            or cl_ref.convergence_score(now)[1] >= 2
                        )
                    )
                if not has_strong_corrob:
                    continue

            hits = self.audit_process_call_stack(pid, pname, pexe)
            for h_msg in hits[:2]:
                is_indirect = "IndirectSyscall" in h_msg
                stk_evt = self._record_signal(
                    pid=pid,
                    process_name=pname,
                    exe_path=pexe,
                    signal_type="Memory.IndirectSyscallStack" if is_indirect else "Memory.UnbackedExec",
                    phase=PHASE_P4_EVASION_MEM,
                    weight=0.72 if is_indirect else 0.58,
                    details=h_msg,
                )
                if is_indirect and stk_evt is not None:
                    with self._lock:
                        self._indirect_syscalls_caught += 1

    # ── Sensor 3: Read-Only Credentials, HoneyTokens & Integrity ──────

    def _get_active_canary_paths(self) -> Set[str]:
        paths: Set[str] = set()
        if self.honeypot_mgr and hasattr(self.honeypot_mgr, "honey_token_mgr"):
            try:
                for c in self.honeypot_mgr.honey_token_mgr.get_canaries():
                    fp = str(c.get("file_path") or "").strip().lower().replace("/", "\\")
                    if fp:
                        paths.add(fp)
            except Exception:
                pass
        return paths

    def _poll_sensitive_handles_and_canaries(self, now: float) -> None:
        if not HAS_PSUTIL:
            return

        # 1. Control-plane file integrity check (external tampering detection)
        for p in self._iter_watched_integrity_files():
            p_str = str(p)
            cur_h = _sha256_file(p)
            if cur_h:
                with self._lock:
                    prev_h = self._config_hashes.get(p_str)
                if prev_h and cur_h != prev_h:
                    # Brief settle re-check prevents false alerts mid-write during internal save_config()
                    time.sleep(0.05)
                    with self._lock:
                        recheck_h = self._config_hashes.get(p_str)
                    cur_h2 = _sha256_file(p)
                    if not cur_h2 or (recheck_h and cur_h2 == recheck_h):
                        continue
                    cur_h = cur_h2
                    with self._lock:
                        self._config_hashes[p_str] = cur_h
                    logger.warning(f"🧠 [AegisMind] External modification detected on protected control file: {p_str}")
                    with self._lock:
                        int_suppressed, _ = self._is_signal_baselined_locked(
                            ("surface:Integrity:Integrity.ControlFileTampered", "surface:Integrity"),
                            "Integrity.ControlFileTampered",
                            self._training_mode,
                        )
                    if not int_suppressed:
                        evt = AegisMindEvent(
                            event_id=f"am_int_{int(now * 1000)}",
                            timestamp=now,
                            cluster_id="surface:Integrity",
                            root_pid=0,
                            process_name=p.name,
                            pid=0,
                            signal_type="Integrity.ControlFileTampered",
                            phases=[PHASE_P3_CREDENTIALS, PHASE_P4_EVASION_MEM],
                            convergence_score=0.85,
                            action_taken="Observed (Training Mode - Audit Only)" if self.is_training_mode() else "Integrity Drift Logged",
                            details=f"External modification detected on protected file: {p_str}",
                            file_path=p_str,
                        )
                        with self._lock:
                            self._events.append(evt)
                            self._total_signals += 1
                        if self.alert_callback:
                            try:
                                self.alert_callback(evt)
                            except Exception:
                                pass
                        self._emit_warning(
                            severity="critical" if p.name in ("companion_token.key", "install_policy.json") else "warning",
                            title=f"Protected Control File Tampered ({p.name})",
                            message=evt.details,
                            action_taken=evt.action_taken,
                            source="IntegrityMonitor",
                            process_name=p.name,
                            pid=0,
                            cluster_id="surface:Integrity",
                            dedup_key=f"integrity:{p.name}",
                        )
                    if self.adaptive_engine and hasattr(self.adaptive_engine, "boost_aegismind_pressure"):
                        try:
                            self.adaptive_engine.boost_aegismind_pressure(0.60)
                        except Exception:
                            pass
                    if self.fw_logger:
                        try:
                            self.fw_logger.log_event(
                                "aegismind_integrity_drift",
                                "critical" if p.name in ("companion_token.key", "install_policy.json") else "warning",
                                f"Protected config/secret file modified externally: {p.name}",
                                details={"file_path": p_str},
                            )
                        except Exception:
                            pass
                elif not prev_h:
                    with self._lock:
                        self._config_hashes[p_str] = cur_h

        # 2. Sample open handles across suspicious clusters + round-robin live processes (catches zero-burst silent credential thieves)
        canary_paths = self._get_active_canary_paths()
        target_pids: List[Tuple[int, str, str]] = []
        seen_pid_set: Set[int] = set()
        with self._lock:
            for cl in self._clusters.values():
                if cl.contained:
                    continue
                for pid in cl.pids:
                    pname = cl.process_names.get(pid, "")
                    pexe = cl.exe_paths.get(pid, "")
                    if (
                        not _is_suite_process_or_admin_child(pid, pname, pexe)
                        and not is_gaming_or_anticheat_process(pname, pexe)
                    ):
                        target_pids.append((pid, pname, pexe))
                        seen_pid_set.add(pid)
                    if len(target_pids) >= 10:
                        break
                if len(target_pids) >= 10:
                    break

        extra_cands: List[Tuple[int, str, str]] = []
        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                info = proc.info
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            ep = int(info.get("pid") or 0)
            if ep <= 4 or ep in seen_pid_set:
                continue
            ename = (info.get("name") or "").lower()
            eexe = info.get("exe") or ""
            if _is_suite_process_or_admin_child(ep, ename, eexe) or is_gaming_or_anticheat_process(ename, eexe):
                continue
            if ename in DYNAMIC_SCRIPT_AND_LOLBINS or (eexe and _is_extended_staging(eexe)):
                extra_cands.append((ep, ename, eexe))

        if extra_cands:
            start_idx = self._handle_rr_cursor % len(extra_cands)
            rotated = extra_cands[start_idx:] + extra_cands[:start_idx]
            slice_cnt = min(8, len(rotated))
            target_pids.extend(rotated[:slice_cnt])
            self._handle_rr_cursor = (start_idx + slice_cnt) % len(extra_cands)

        for pid, pname, pexe in target_pids:
            if _is_suite_process_or_admin_child(pid, pname, pexe):
                continue
            try:
                proc = psutil.Process(pid)
                open_files = proc.open_files()[:60]
            except Exception:
                continue

            for f_obj in open_files:
                fpath = getattr(f_obj, "path", "") or ""
                if not fpath:
                    continue
                fnorm = fpath.lower().replace("/", "\\")

                if fnorm in canary_paths:
                    self._record_signal(
                        pid=pid,
                        process_name=pname,
                        exe_path=pexe,
                        signal_type="HoneyToken.ReadAttribution",
                        phase=PHASE_P3_CREDENTIALS,
                        weight=0.80,
                        details=f"Process opened HoneyToken canary file: {fpath}",
                        file_path=fpath,
                    )
                    continue

                is_vault_owner = (
                    is_trusted_web_browser_process(pname, pexe)
                    or pname in MAIL_AND_BROWSER_VAULT_OWNERS
                )
                vault_exempt_cats = _VAULT_OWNER_EXEMPTIONS.get(pname, ())
                for pat, cat in _matches_credential_target(fnorm):
                    cat_low = cat.lower()
                    if is_vault_owner and ("browser" in cat_low or "firefox" in cat_low or "nss" in cat_low):
                        continue
                    if vault_exempt_cats and any(tag in cat_low for tag in vault_exempt_cats):
                        continue
                    if pname == "node.exe" and "npm" in cat_low:
                        continue
                    if pname in {"python.exe", "pythonw.exe", "py.exe"} and "pypi" in cat_low:
                        continue
                    if pname in _CLI_CRED_EXEMPT_TOOLS and (
                        "ssh" in cat_low or "git" in cat_low or "docker" in cat_low or "kubernetes" in cat_low
                    ):
                        continue
                    self._record_signal(
                        pid=pid,
                        process_name=pname,
                        exe_path=pexe,
                        signal_type="Credential.OpenHandle",
                        phase=PHASE_P3_CREDENTIALS,
                        weight=0.58,
                        details=f"Process holds open handle to {cat}: {fpath}",
                        file_path=fpath,
                    )
                    break

    # ── Sensor 4 & 5: Phantom Localhost Decoy & Control-Plane Probes ─

    def _on_phantom_decoy_hit(
        self,
        *,
        pid: int,
        process_name: str,
        exe_path: str,
        method: str,
        path: str,
        user_agent: str,
        body_preview: str,
        decoy_port: int,
    ) -> None:
        with self._lock:
            self._phantom_hits += 1

        # Record in MirageNet CanaryPoison/Turing telemetry if available
        if self.honeypot_mgr and hasattr(self.honeypot_mgr, "miragenet"):
            try:
                from backend.miragenet import ShellSessionLog
                sess = ShellSessionLog(
                    session_id=f"phantom_{int(time.time())}_{pid}",
                    remote_ip=f"127.0.0.1 (PID {pid})",
                    remote_port=decoy_port,
                    commands_executed=[f"{method} {path} UA={user_agent[:48]}"],
                    connected_at=time.time(),
                    duration_sec=0.4,
                )
                self.honeypot_mgr.miragenet.record_shell_session(sess)
            except Exception:
                pass

        path_low = (path or "").lower()
        body_low = (body_preview or "").lower()
        # Any hit on our unadvertised ephemeral localhost AI/MCP/Admin decoy is P1 recon;
        # targeting secret/token/admin/tool execution endpoints (or sending exploit bodies) escalates P3/P4 as well!
        is_secret_target = any(
            k in path_low or k in body_low
            for k in ("secret", "token", "key", "env", "admin", "mcp", "tool", "exec", "shell", "password")
        )
        has_body_exploit = any(marker in body_low for marker, _, _, _ in INLINE_EXPLOIT_MARKERS)
        if pid > 4 and pid != os.getpid():
            if _is_suite_process_or_admin_child(pid, process_name, exe_path):
                return
            self._record_signal(
                pid=pid,
                process_name=process_name or f"pid_{pid}",
                exe_path=exe_path,
                signal_type="Deception.PhantomLocalhostProbe",
                phase=PHASE_P1_RECON,
                weight=0.62,
                details=f"Local PID {pid} ({process_name}) probed Phantom MCP/Admin decoy :{decoy_port} -> {method} {path}",
                remote_ip="127.0.0.1",
                remote_port=decoy_port,
            )
            if is_secret_target or has_body_exploit:
                self._record_signal(
                    pid=pid,
                    process_name=process_name or f"pid_{pid}",
                    exe_path=exe_path,
                    signal_type="Deception.PhantomSecretHarvest",
                    phase=PHASE_P4_EVASION_MEM if has_body_exploit else PHASE_P3_CREDENTIALS,
                    weight=0.60 if has_body_exploit else 0.48,
                    details=f"Local PID {pid} sent {'exploit payload' if has_body_exploit else 'secret/tool access'} to Phantom decoy: {path}",
                    remote_ip="127.0.0.1",
                    remote_port=decoy_port,
                )
        elif pid != os.getpid():
            now = time.time()
            evt = AegisMindEvent(
                event_id=f"am_ph_{int(now * 1000)}",
                timestamp=now,
                cluster_id="surface:PhantomDecoy",
                root_pid=0,
                process_name=process_name or "LocalClient",
                pid=int(pid or 0),
                signal_type="Deception.PhantomLocalhostProbe",
                phases=[PHASE_P1_RECON, PHASE_P3_CREDENTIALS] if any(
                    k in path_low for k in ("secret", "token", "key", "env", "admin", "mcp", "tool", "exec")
                ) else [PHASE_P1_RECON],
                convergence_score=0.62,
                action_taken="CanaryPoisoned & Logged",
                details=f"Local probe hit Phantom MCP/Admin decoy :{decoy_port} -> {method} {path} UA={user_agent[:48]}",
                remote_ip="127.0.0.1",
            )
            with self._lock:
                self._events.append(evt)
            self._emit_warning(
                severity="warning",
                title=f"AegisMind™ Phantom Decoy Hit (:{decoy_port})",
                message=f"Local client probed Phantom MCP/Admin decoy: {method} {path}\nAction: CanaryPoisoned & Logged",
                action_taken="CanaryPoisoned & Logged",
                source="trap",
                remote_ip="127.0.0.1",
                process_name=process_name or "LocalClient",
                pid=int(pid or 0),
                cluster_id="surface:PhantomDecoy",
                dedup_key=f"phantom:{decoy_port}:{path[:32]}",
            )
            if self.fw_logger:
                try:
                    self.fw_logger.log_event(
                        "aegismind_phantom_decoy",
                        "warning",
                        f"AegisMind Phantom Decoy hit :{decoy_port} -> {method} {path}",
                        details=evt.to_dict(),
                    )
                except Exception:
                    pass

    def record_control_plane_probe(
        self,
        surface: str,
        reason: str,
        client_pid: int = 0,
        client_ip: str = "127.0.0.1",
        client_port: int = 0,
        severity: str = "warning",
    ) -> None:
        """
        Called by BrowserCompanionServer (:49211), Service IPC, and GUI IPC whenever
        unauthorized tokens, auth-spray attempts, or malformed/injection payloads arrive.
        """
        if not self.is_enabled():
            return
        with self._lock:
            self._control_plane_probes += 1

        pid = int(client_pid or 0)
        pname = ""
        pexe = ""
        if pid <= 0 and HAS_PSUTIL and client_port > 0 and client_ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            try:
                for c in psutil.net_connections(kind="tcp"):
                    if (
                        c.laddr
                        and int(c.laddr.port) == int(client_port)
                        and c.laddr.ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1")
                        and c.raddr
                        and c.raddr.ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1")
                        and c.pid
                    ):
                        pid = int(c.pid)
                        break
            except Exception:
                pass
        if pid > 4 and HAS_PSUTIL:
            try:
                pr = psutil.Process(pid)
                pname = (pr.name() or "").lower()
                pexe = pr.exe() or ""
            except Exception:
                pass

        if pid > 4 and pid != os.getpid():
            if _is_suite_process_or_admin_child(pid, pname, pexe):
                return
            is_stale_browser_ext = (
                surface == "BrowserCompanion"
                and is_trusted_web_browser_process(pname, pexe)
                and ("trusted_ext_origin" in reason or "unauthorized_" in reason)
                and severity != "critical"
            )
            if is_stale_browser_ext:
                # Re-installing or restarting Crazy Alchemy temporarily leaves an older extension tab
                # presenting a stale companion token; never taint the browser cluster or block browsing.
                now_probe = time.time()
                with self._lock:
                    prev_log = self._stale_ext_probe_log_ts.get(pid, 0.0)
                    if (now_probe - prev_log) >= 60.0:
                        self._stale_ext_probe_log_ts[pid] = now_probe
                        logger.debug(f"Ignored stale BrowserCompanion extension token from {pname} (PID {pid}): {reason}")
                return
            self._record_signal(
                pid=pid,
                process_name=pname or f"pid_{pid}",
                exe_path=pexe,
                signal_type=f"SelfDefense.{surface}",
                phase=PHASE_P1_RECON,
                weight=0.65 if severity == "critical" else 0.48,
                details=f"Control-plane probe against {surface}: {reason}",
                remote_ip=client_ip,
                remote_port=client_port,
            )
        else:
            # Record an unattributed control-plane alert event & escalate burst probe storms
            now = time.time()
            sig_name = f"SelfDefense.{surface}"
            with self._lock:
                suppressed, _ = self._is_signal_baselined_locked(
                    (f"surface:{surface}:{sig_name}", f"surface:{surface}"),
                    sig_name,
                    self._training_mode,
                )
                if suppressed:
                    return
                dq = self._surface_probe_timestamps.setdefault(surface, deque(maxlen=32))
                dq.append(now)
                burst_cnt = sum(1 for ts in dq if (now - ts) <= 15.0)
                eff_sev = "critical" if (burst_cnt >= 5 or severity == "critical") else severity
                score_val = min(1.0, 0.55 + max(0, burst_cnt - 1) * 0.12)
                evt = AegisMindEvent(
                    event_id=f"am_cp_{int(now * 1000)}_{burst_cnt}",
                    timestamp=now,
                    cluster_id=f"surface:{surface}",
                    root_pid=0,
                    process_name=surface,
                    pid=0,
                    signal_type=sig_name,
                    phases=[PHASE_P1_RECON],
                    convergence_score=score_val,
                    action_taken=(
                        "Observed (Training Mode - Audit Only)"
                        if self._training_mode
                        else ("Rejected & Logged" if burst_cnt < 5 else f"Probe Storm Mitigated ({burst_cnt}x/15s)")
                    ),
                    details=reason,
                    remote_ip=client_ip,
                )
                self._events.append(evt)
            is_stale_unattributed_ext = (
                surface == "BrowserCompanion"
                and "trusted_ext_origin:" in reason
                and severity != "critical"
            )
            if burst_cnt >= 5 and not is_stale_unattributed_ext and self.adaptive_engine and hasattr(self.adaptive_engine, "boost_aegismind_pressure"):
                try:
                    self.adaptive_engine.boost_aegismind_pressure(0.75)
                except Exception:
                    pass
            if self.fw_logger:
                try:
                    self.fw_logger.log_event(
                        "aegismind_control_plane_probe",
                        eff_sev,
                        f"AegisMind blocked {surface} probe: {reason}",
                        details=evt.to_dict(),
                    )
                except Exception:
                    pass

    # ── Sensor 6: Non-Periodic Network & Fan-Out Divergence ──────────

    def _poll_network_divergence(self, now: float) -> None:
        if not HAS_PSUTIL:
            return
        from backend.network_safeguards import get_shared_inet_connections
        try:
            conns = get_shared_inet_connections(psutil, max_age_sec=1.0)
        except Exception:
            return

        by_pid: Dict[int, List[Tuple[str, int]]] = {}
        for c in conns:
            if not c.pid or c.pid <= 4 or not c.raddr:
                continue
            r_ip = str(getattr(c.raddr, "ip", "") or "")
            r_port = int(getattr(c.raddr, "port", 0) or 0)
            if not r_ip or r_port <= 0:
                continue
            by_pid.setdefault(int(c.pid), []).append((r_ip, r_port))

        for pid, endpoints in by_pid.items():
            snap = self._get_proc_snapshot(pid, now)
            if not snap:
                continue
            pname, pexe, ppid, ctime = snap
            if (
                _is_suite_process_or_admin_child(pid, pname, pexe, ppid=ppid)
                or is_gaming_or_anticheat_process(pname, pexe)
                or is_trusted_web_browser_process(pname, pexe)
            ):
                continue

            cl = self._get_or_create_cluster(pid, pname, pexe, ppid=ppid, ctime=ctime)
            if cl is None:
                continue

            with self._lock:
                # Track endpoints within a rolling window (excluding loopback/unspecified/DNS IPs)
                for rip, rport in endpoints:
                    if not is_non_routable_or_critical_ip(rip, include_private=False):
                        ep_key = f"{rip}:{rport}"
                        cl.remote_endpoint_timestamps[ep_key] = now
                    if not is_non_routable_or_critical_ip(rip, include_private=True):
                        cl.remote_ips_seen.add(rip)
                        cl.remote_ip_timestamps[rip] = now
                cl.prune_stale_remote_ips(now)

                ep_cutoff = now - 60.0
                if cl.remote_endpoint_timestamps:
                    cl.remote_endpoint_timestamps = {
                        k: ts for k, ts in cl.remote_endpoint_timestamps.items() if ts >= ep_cutoff
                    }
                cl.remote_endpoints = set(cl.remote_endpoint_timestamps.keys())
                ep_count = len(cl.remote_endpoints)
                distinct_ports = len({ep.rsplit(":", 1)[1] for ep in cl.remote_endpoints if ":" in ep})
                unusual_eps = [
                    ep for ep in cl.remote_endpoints
                    if ":" in ep and int(ep.rsplit(":", 1)[1]) not in STANDARD_WEB_AND_INFRA_PORTS
                ]
                unusual_ports = len({ep.rsplit(":", 1)[1] for ep in unusual_eps})
                decayed_map = cl.decayed_phase_scores(now)
                conv_now, _ = cl.convergence_score(now)
                strong_prior = (
                    cl.active_high_confidence(now)
                    or float(decayed_map.get(PHASE_P3_CREDENTIALS, 0.0)) >= 0.30
                    or float(decayed_map.get(PHASE_P4_EVASION_MEM, 0.0)) >= 0.30
                    or conv_now >= 0.90
                )

            # High-fanout port/endpoint sweep on non-browser, non-package-manager processes
            # (require unusual non-web port diversity so HTTPS CDN round-robin never triggers)
            is_signed = bool(pexe and not _is_extended_staging(pexe) and is_trusted_signed_binary_cached(pexe))
            fanout_hit = (
                (unusual_ports >= 6 and ep_count >= 16)
                if is_signed
                else (unusual_ports >= 5 or (len(unusual_eps) >= 16 and unusual_ports >= 3))
            )
            if (
                pname not in BROWSERS_EXEMPT_FROM_FANOUT
                and pname not in BENIGN_DEV_AND_BUILD_TOOLS
                and fanout_hit
            ):
                try:
                    from backend.vpn_intel import is_recognized_vpn_process
                    is_vpn_proc, _vpn_name = is_recognized_vpn_process(pid=pid, process_name=pname, exe_path=pexe)
                except Exception:
                    is_vpn_proc = False
                if not is_vpn_proc:
                    self._record_signal(
                        pid=pid,
                        process_name=pname,
                        exe_path=pexe,
                        ppid=ppid,
                        create_time=ctime,
                        signal_type="Network.HighFanoutSweep",
                        phase=PHASE_P5_EXFIL_LATERAL,
                        weight=0.45,
                        details=f"High-fanout connection sweep: {ep_count} endpoints across {distinct_ports} ports ({unusual_ports} non-web)",
                        remote_ip=endpoints[0][0],
                        remote_port=endpoints[0][1],
                    )

            # Lateral movement port probing by dynamic script / untrusted host
            # (skip loopback 127.0.0.1/::1 dev DB & SSH connections, and require multiple distinct
            # hosts or strong prior suspicion before flagging single dev DB connections)
            db_targets = {
                ip for ip, pt in endpoints
                if pt in _DB_DEV_PORTS and not is_non_routable_or_critical_ip(ip, include_private=False)
            }
            lateral_hits = [
                (ip, pt) for ip, pt in endpoints
                if pt in LATERAL_AND_EXFIL_PORTS
                and not (pt in _LOOPBACK_DEV_DB_PORTS and is_non_routable_or_critical_ip(ip, include_private=False))
                and not (pname in _CLI_CRED_EXEMPT_TOOLS and pt == 22)
                and not (pname in _FILE_TRANSFER_CLIENTS and pt in (21, 22) and not strong_prior)
                and not (pt in _DB_DEV_PORTS and len(db_targets) < 2 and not strong_prior)
            ]
            is_untrusted_staging_exe = bool(
                pexe
                and _is_extended_staging(pexe)
                and not is_trusted_signed_binary_cached(pexe, allow_staging=True)
            )
            if (
                lateral_hits
                and pname not in BENIGN_DEV_AND_BUILD_TOOLS
                and (pname in DYNAMIC_SCRIPT_AND_LOLBINS or is_untrusted_staging_exe)
            ):
                lip, lpt = lateral_hits[0]
                self._record_signal(
                    pid=pid,
                    process_name=pname,
                    exe_path=pexe,
                    ppid=ppid,
                    create_time=ctime,
                    signal_type="Network.LateralPortProbe",
                    phase=PHASE_P5_EXFIL_LATERAL,
                    weight=0.48,
                    details=f"Script/staging binary '{pname}' probing lateral service {lip}:{lpt}",
                    remote_ip=lip,
                    remote_port=lpt,
                )

            # Causal Exfil Bridge: high-confidence/mutating prior phase + outbound WAN socket
            # Exempt verified browsers outside staging dirs since browsers continuously maintain WAN 80/443 sockets
            is_trusted_browser = (
                pname in BROWSERS_EXEMPT_FROM_FANOUT
                and not (pexe and _is_extended_staging(pexe))
            )
            wan_eps = [(ip, pt) for ip, pt in endpoints if not is_non_routable_or_critical_ip(ip, include_private=True)]
            if strong_prior and wan_eps and not is_trusted_browser:
                wip, wpt = wan_eps[0]
                self._record_signal(
                    pid=pid,
                    process_name=pname,
                    exe_path=pexe,
                    ppid=ppid,
                    create_time=ctime,
                    signal_type="Network.CausalExfilBridge",
                    phase=PHASE_P5_EXFIL_LATERAL,
                    weight=0.46,
                    details=f"Suspicious lineage opened outbound WAN socket {wip}:{wpt} after prior kill-chain activity",
                    remote_ip=wip,
                    remote_port=wpt,
                )

    # ── Telemetry & Query API (UI / Gibson 3D Map / EAPM) ────────────

    def get_stats(self) -> Dict[str, Any]:
        now = time.time()
        with self._lock:
            active_clusters = []
            elevated_count = 0
            contained_count = 0
            for cl in self._clusters.values():
                sc, ph_cnt = cl.convergence_score(now)
                if cl.contained:
                    contained_count += 1
                if sc >= 0.45 or cl.contained:
                    elevated_count += 1
                    active_clusters.append((sc, cl))
            self._load_baselines_locked(force=False)
            user_trained = sum(
                1 for b in self._baselines.values() if b.get("trust_state") == "user_trained_safe"
            )
            stats_out = {
                "is_enabled": self._is_enabled,
                "is_running": self._running,
                "auto_contain": self._auto_contain,
                "training_mode": self._training_mode,
                "auto_learn": self._auto_learn,
                "enable_stackwalk": self._enable_stackwalk,
                "enable_localhost_decoy": self._enable_localhost_decoy,
                "learned_baselines_count": len(self._baselines),
                "user_trained_count": user_trained,
                "trained_observations": self._trained_observations,
                "phantom_port": self.decoy_port,
                "tracked_clusters": len(self._clusters),
                "elevated_clusters": elevated_count,
                "contained_clusters": contained_count,
                "total_signals": self._total_signals,
                "total_containments": self._total_containments,
                "phantom_hits": self._phantom_hits,
                "control_plane_probes": self._control_plane_probes,
                "indirect_syscalls_caught": self._indirect_syscalls_caught,
                "agentic_bursts_caught": self._agentic_bursts_caught,
                "collab_suppressed_signals": self._collab_suppressed_signals,
                "recent_events_count": len(self._events),
                "brain_traps_enabled": self._brain_traps_enabled,
                "trap_profile": self._trap_profile,
                "warn_on_action": self._warn_on_action,
                "brain_managed_ports_count": len(self._brain_managed_ports),
                "brain_managed_canaries_count": len(self._brain_managed_canaries),
                "trap_auto_blocks": self._trap_auto_blocks,
                "unack_warnings_count": self._unack_warning_count,
            }
        brain_stats = self.brain.get_brain_stats()
        stats_out.update({f"brain_{k}": v for k, v in brain_stats.items()})
        return stats_out

    def get_app_collaboration_status(self) -> Dict[str, Any]:
        """Reports Crazy Alchemy self-collaboration & Symbiosis false-positive guard status."""
        roots: List[str] = []
        try:
            from backend.antivirus import get_antivirus_roots
            roots = sorted(str(r) for r in get_antivirus_roots())
        except Exception:
            pass
        sym_agents: List[Dict[str, Any]] = []
        if self.symbiosis_hub is not None and hasattr(self.symbiosis_hub, "list_agents"):
            try:
                sym_agents = [
                    {"agent_id": a.get("agent_id"), "pid": a.get("pid"), "trust_state": a.get("trust_state")}
                    for a in (self.symbiosis_hub.list_agents(include_stale=False) or [])
                    if isinstance(a, dict)
                ]
            except Exception:
                pass
        with self._lock:
            suppressed = self._collab_suppressed_signals
            watched_files = list(self._config_hashes.keys())
        vpn_active = False
        vpn_provider = ""
        try:
            from backend.vpn_intel import get_vpn_status
            vst = get_vpn_status(force=False)
            vpn_active = bool(vst.get("active"))
            vpn_provider = str(vst.get("primary_provider") or "")
        except Exception:
            pass
        return {
            "suite_roots_count": len(roots),
            "suite_roots": roots,
            "watched_integrity_files": watched_files,
            "symbiosis_trusted_agents": sym_agents,
            "collab_suppressed_signals": suppressed,
            "vpn_active": vpn_active,
            "vpn_provider": vpn_provider,
            "self_pid": os.getpid(),
        }

    def get_active_clusters(self, limit: int = 40, min_score: float = 0.20) -> List[Dict[str, Any]]:
        now = time.time()
        out: List[Tuple[float, Dict[str, Any]]] = []
        with self._lock:
            for cl in self._clusters.values():
                sc, _ = cl.convergence_score(now)
                ai_p = cl.last_assessment.threat_probability if cl.last_assessment else 0.0
                if cl.contained or sc >= min_score or ai_p >= 0.58:
                    out.append((sc + ai_p + (5.0 if cl.contained else 0.0), cl.to_dict(now=now)))
        out.sort(key=lambda item: -item[0])
        return [d for _, d in out[:limit]]

    def get_brain_overview(self) -> Dict[str, Any]:
        return self.brain.get_brain_stats()

    def get_learned_concepts(self, limit: int = 80) -> List[Dict[str, Any]]:
        return self.brain.get_top_concepts(limit=limit)

    def get_episodic_memory(self, limit: int = 60) -> List[Dict[str, Any]]:
        return self.brain.get_recent_episodes(limit=limit)

    def get_episode_details(self, episode_id: str) -> Optional[Dict[str, Any]]:
        return self.brain.get_episode_details(episode_id)

    def get_entity_dna_profiles(self, limit: int = 80) -> List[Dict[str, Any]]:
        return self.brain.get_dna_profiles(limit=limit)

    def get_dna_profile_details(self, entity_key: str) -> Optional[Dict[str, Any]]:
        return self.brain.get_dna_profile_details(entity_key)

    def get_causal_graph(self) -> Dict[str, Any]:
        return self.brain.get_causal_graph()

    def get_policy_matrix(self, limit: int = 80) -> List[Dict[str, Any]]:
        return self.brain.get_policy_matrix(limit=limit)

    def get_sensor_telemetry_summary(self) -> Dict[str, Any]:
        """Returns aggregated read-only telemetry by causal phase & sensor category."""
        now = time.time()
        phase_counts: Dict[str, int] = {ph: 0 for ph in ALL_PHASES}
        category_counts: Dict[str, int] = {
            "Deception": 0,
            "Syscall / Memory": 0,
            "Agentic / Mutation": 0,
            "Credentials": 0,
            "Control-Plane": 0,
            "Exfil / Lateral": 0,
            "Cross-Engine / AV": 0,
            "Other": 0,
        }
        with self._lock:
            canaries_issued = len(self._issued_canaries)
            evts = list(self._events)
            cls_snap = list(self._clusters.values())
            flags = {
                "is_enabled": self._is_enabled,
                "is_running": self._running,
                "auto_contain": self._auto_contain,
                "training_mode": self._training_mode,
                "auto_learn": self._auto_learn,
                "enable_stackwalk": self._enable_stackwalk,
                "enable_localhost_decoy": self._enable_localhost_decoy,
                "phantom_port": self.decoy_port,
                "phantom_hits": self._phantom_hits,
                "control_plane_probes": self._control_plane_probes,
                "indirect_syscalls_caught": self._indirect_syscalls_caught,
                "agentic_bursts_caught": self._agentic_bursts_caught,
                "total_signals": self._total_signals,
                "total_containments": self._total_containments,
                "canaries_issued": canaries_issued,
            }
            for cl in cls_snap:
                dec = cl.decayed_phase_scores(now)
                for ph in dec:
                    if ph in phase_counts:
                        phase_counts[ph] += 1
            for e in evts:
                st = (e.signal_type or "").lower()
                if any(k in st for k in ("deception", "honeytoken", "phantom", "canary")):
                    category_counts["Deception"] += 1
                elif any(k in st for k in ("memory", "syscall", "stack", "unbacked")):
                    category_counts["Syscall / Memory"] += 1
                elif any(k in st for k in ("cadence", "burst", "mutation", "command.", "staging")):
                    category_counts["Agentic / Mutation"] += 1
                elif any(k in st for k in ("cred", "lsass", "dpapi", "sam", "vault", "ntds")):
                    category_counts["Credentials"] += 1
                elif any(k in st for k in ("controlplane", "selfdefense", "integrity", "browsercompanion")):
                    category_counts["Control-Plane"] += 1
                elif any(k in st for k in ("exfil", "lateral", "fanout", "beacon", "network")):
                    category_counts["Exfil / Lateral"] += 1
                elif any(k in st for k in ("av.", "yara", "malware", "exploit.", "chainguard", "appprint", "trapnet")):
                    category_counts["Cross-Engine / AV"] += 1
                else:
                    category_counts["Other"] += 1

        flags["phase_active_clusters"] = phase_counts
        flags["signal_categories"] = category_counts
        flags["events_window_count"] = len(evts)
        return flags

    def get_cluster_forensics(self, cluster_id: str) -> Optional[Dict[str, Any]]:
        """
        Returns deep chronological forensics + read-only cognitive explanation for a live cluster.
        """
        if not cluster_id:
            return None
        now = time.time()
        with self._lock:
            cl = self._clusters.get(cluster_id)
            if cl is None:
                return None
            summary = cl.to_dict(now=now)
            decayed = cl.decayed_phase_scores(now)
            conv_score, _ = cl.convergence_score(now)
            active_phases = sorted(
                (p for p in ALL_PHASES if p in decayed),
                key=lambda p: (cl.phase_first_seen.get(p, cl.phase_last_seen.get(p, 0.0)), ALL_PHASES.index(p)),
            )
            sigs_raw = list(cl.signals)
            sigs_timeline = [
                {
                    "timestamp": float(s.timestamp),
                    "time_str": time.strftime("%H:%M:%S", time.localtime(float(s.timestamp))),
                    "signal_type": s.signal_type,
                    "phase": s.phase,
                    "weight": round(float(s.weight), 3),
                    "pid": int(s.pid),
                    "process_name": s.process_name,
                    "details": s.details,
                    "remote_ip": s.remote_ip,
                    "remote_port": int(s.remote_port or 0),
                    "file_path": s.file_path,
                }
                for s in sigs_raw
            ]
            proc_tree = [
                {
                    "pid": int(p),
                    "name": cl.process_names.get(p, "unknown"),
                    "exe": cl.exe_paths.get(p, ""),
                    "script": cl.script_targets.get(p, ""),
                    "frozen": int(p) in cl.frozen_pids,
                    "is_root": int(p) == int(cl.root_pid),
                }
                for p in sorted(cl.pids)
            ]
            root_exe = cl.root_exe
            root_name = cl.root_name
            last_cmd = list(cl.last_cmdline)
            remote_ips = sorted(cl.remote_ips_seen)
            remote_endpoints = sorted(cl.remote_endpoints)
            recent_motifs = list(cl.recent_motifs)
            recent_tokens = list(cl.recent_tokens)
            cross_hits = int(cl.cross_engine_hits)
            script_target = cl.script_targets.get(cl.root_pid, "")
            if not script_target and cl.script_targets:
                script_target = next(iter(cl.script_targets.values()), "")
            is_stag = bool(root_exe and _is_extended_staging(root_exe))
            is_sign = bool(root_exe and not is_stag and is_trusted_signed_binary_cached(root_exe))
            is_shared = root_name.lower() in SHARED_SYSTEM_INTERPRETERS
            is_prot = root_name.lower() in PROTECTED_OS_AND_SUITE_BINARIES
            is_gaming = is_gaming_or_anticheat_process(root_name, root_exe)
            is_browser = is_trusted_web_browser_process(root_name, root_exe)
            training_mode = self._training_mode
            auto_contain = self._auto_contain
            spawn_rate = float(sum(1 for t in cl.spawn_timestamps if (now - t) <= 25.0))

        sig_tuples = [(s["signal_type"], s["phase"], s["weight"]) for s in sigs_timeline]
        remote_ports = []
        for ep in remote_endpoints:
            if ":" in ep:
                try:
                    remote_ports.append(int(ep.rsplit(":", 1)[-1]))
                except ValueError:
                    pass
        for s in sigs_timeline:
            if s["remote_port"] > 0:
                remote_ports.append(s["remote_port"])

        has_hc = any(
            s["phase"] in (PHASE_P3_CREDENTIALS, PHASE_P4_EVASION_MEM)
            or s["signal_type"] in HARD_CRITICAL_SIGNAL_TYPES
            or s["signal_type"].startswith(HIGH_CONFIDENCE_SIGNAL_PREFIXES)
            for s in sigs_timeline
        )
        explanation = self.brain.explain_assessment(
            entity_key=_normalize_exe_key(root_exe) if root_exe else f"proc:{root_name.lower()}",
            display_name=os.path.basename(root_exe) if root_exe else root_name,
            process_name=root_name,
            root_name=root_name,
            exe_path=root_exe,
            cmdline=last_cmd,
            signals=sig_tuples,
            active_phases=active_phases,
            convergence_score=conv_score,
            remote_ports=sorted(set(remote_ports)),
            remote_ip_count=len(remote_ips),
            spawn_rate=spawn_rate,
            is_signed=is_sign,
            is_staging=is_stag,
            is_protected=is_prot,
            is_shared_interpreter=is_shared,
            is_gaming=is_gaming,
            is_browser=is_browser,
            has_hard_critical=has_hc,
            has_cross_engine=(cross_hits > 0),
            training_mode=training_mode,
            auto_contain=auto_contain,
            script_target=script_target,
            motifs_extra=recent_motifs,
            can_quarantine_file=bool(root_exe and os.path.isfile(root_exe) and not is_sign and not is_shared),
        )
        return {
            "cluster": summary,
            "timeline": sigs_timeline,
            "process_tree": proc_tree,
            "cmdline": last_cmd,
            "remote_ips": remote_ips,
            "remote_endpoints": remote_endpoints,
            "recent_motifs": recent_motifs,
            "recent_tokens": recent_tokens,
            "script_target": script_target,
            "env": {
                "is_signed": is_sign,
                "is_staging": is_stag,
                "is_shared_interpreter": is_shared,
                "is_protected": is_prot,
                "is_gaming": is_gaming,
                "is_browser": is_browser,
                "has_cross_engine": (cross_hits > 0),
                "has_hard_critical": has_hc,
                "training_mode": training_mode,
                "auto_contain": auto_contain,
                "can_quarantine_file": bool(root_exe and os.path.isfile(root_exe) and not is_sign and not is_shared),
                "remote_ip_count": len(remote_ips),
                "remote_ports": sorted(set(remote_ports)),
                "spawn_rate": spawn_rate,
            },
            "explanation": explanation,
        }

    def simulate_counterfactual(
        self,
        *,
        command_or_path: str = "",
        process_name: str = "",
        root_name: str = "",
        exe_path: str = "",
        cmdline: Optional[List[str]] = None,
        script_target: str = "",
        signals: Optional[List[Dict[str, Any]]] = None,
        motifs_extra: Optional[List[str]] = None,
        remote_ports: Optional[List[int]] = None,
        remote_ip_count: int = 0,
        spawn_rate: float = 0.0,
        is_signed: bool = False,
        is_staging: bool = False,
        is_shared_interpreter: bool = False,
        is_browser: bool = False,
        is_gaming: bool = False,
        is_protected: bool = False,
        has_cross_engine: bool = False,
        training_mode: bool = False,
        auto_contain: bool = True,
        can_quarantine_file: bool = False,
        compute_ablations: bool = True,
        compute_replay: bool = True,
    ) -> Dict[str, Any]:
        """
        Read-only Counterfactual Time-Machine & Ablation Simulator.
        Evaluates an arbitrary command/file or mutated signal set with ZERO mutation to live
        clusters, baselines, or brain memory. Returns exact Bayesian waterfall, single-signal
        ablation ranking (minimum tipping point), and cumulative step-by-step replay curve.
        """
        raw = (command_or_path or "").strip()
        is_file = bool(raw and os.path.isfile(raw))
        eff_exe = exe_path or (raw if is_file else "")
        eff_proc = (
            process_name
            or (os.path.basename(raw).lower() if is_file else (raw.split()[0].lower() if raw.split() else "unknown"))
        ).strip().lower()
        eff_root = (root_name or eff_proc).strip().lower()
        eff_cmdline = list(cmdline) if cmdline is not None else (
            [raw] if (raw and not is_file) else ([eff_proc, eff_exe] if eff_exe else [eff_proc])
        )
        script_p = script_target or (
            raw if (is_file and raw.lower().endswith(_SCRIPT_FILE_EXTS))
            else _extract_script_target(eff_proc, eff_cmdline if eff_cmdline else (raw.split() if raw else []))
        )
        sha = _sha256_file(Path(eff_exe)) if (is_file and eff_exe) else ""

        sig_items: List[Dict[str, Any]] = []
        if signals is not None:
            for idx, s in enumerate(signals):
                st = str(s.get("signal_type") or "").strip()
                ph = str(s.get("phase") or PHASE_P1_RECON).strip()
                wt = float(s.get("weight", 0.35) or 0.35)
                if st:
                    sig_items.append({
                        "signal_type": st,
                        "phase": ph,
                        "weight": wt,
                        "timestamp": float(s.get("timestamp", float(idx))),
                        "time_str": str(s.get("time_str") or f"t+{idx}"),
                        "details": str(s.get("details") or st),
                    })
        elif raw:
            cmd_low = raw.lower()
            for marker, phase, tag, weight in INLINE_EXPLOIT_MARKERS:
                if marker in cmd_low:
                    sig_items.append({
                        "signal_type": f"Command.{tag}",
                        "phase": phase,
                        "weight": float(weight),
                        "timestamp": float(len(sig_items)),
                        "time_str": f"t+{len(sig_items)}",
                        "details": f"Matched marker '{marker}'",
                    })
            if is_staging and not is_signed:
                sig_items.append({
                    "signal_type": "Staging.UnsignedBinary",
                    "phase": PHASE_P2_MUTATION,
                    "weight": 0.25,
                    "timestamp": float(len(sig_items)),
                    "time_str": f"t+{len(sig_items)}",
                    "details": "Executing unsigned binary from staging path",
                })

        extra_motifs = [str(m).strip() for m in (motifs_extra or []) if str(m).strip()]
        ports_clean = sorted(set(int(p) for p in (remote_ports or []) if str(p).isdigit() and int(p) > 0))
        entity_key = _normalize_exe_key(eff_exe) if eff_exe else f"sim:{eff_proc}"
        display_name = os.path.basename(eff_exe) if eff_exe else eff_proc

        def _score_subset(sub_sigs: List[Dict[str, Any]], sub_motifs: List[str]) -> Dict[str, Any]:
            phase_totals: Dict[str, float] = {}
            sig_tuples = []
            hc = False
            for s in sub_sigs:
                st, ph, wt = s["signal_type"], s["phase"], float(s["weight"])
                sig_tuples.append((st, ph, wt))
                phase_totals[ph] = min(1.0, phase_totals.get(ph, 0.0) + wt)
                if (
                    ph in (PHASE_P3_CREDENTIALS, PHASE_P4_EVASION_MEM)
                    or st in HARD_CRITICAL_SIGNAL_TYPES
                    or st.startswith(HIGH_CONFIDENCE_SIGNAL_PREFIXES)
                ):
                    hc = True
            active_phs = [ph for ph in ALL_PHASES if phase_totals.get(ph, 0.0) >= 0.15]
            synergy = 1.0 + max(0, len(active_phs) - 1) * 0.30
            conv = min(3.0, sum(v for v in phase_totals.values() if v >= 0.15) * synergy)
            if any(m in ("indirect_syscall", "unbacked_memory_exec", "honeytoken_hit", "canary_replay", "ransom_entropy_spike", "amsi_or_etw_bypass", "shadow_copy_tamper", "lsass_or_sam_access") for m in sub_motifs):
                hc = True
            return self.brain.explain_assessment(
                entity_key=entity_key,
                display_name=display_name,
                process_name=eff_proc,
                root_name=eff_root,
                exe_path=eff_exe,
                cmdline=eff_cmdline,
                signals=sig_tuples,
                active_phases=active_phs,
                convergence_score=conv,
                remote_ports=ports_clean,
                remote_ip_count=int(remote_ip_count or 0),
                spawn_rate=float(spawn_rate or 0.0),
                is_signed=bool(is_signed),
                is_staging=bool(is_staging),
                is_protected=bool(is_protected),
                is_shared_interpreter=bool(is_shared_interpreter),
                is_gaming=bool(is_gaming),
                is_browser=bool(is_browser),
                has_hard_critical=hc,
                has_cross_engine=bool(has_cross_engine),
                training_mode=bool(training_mode),
                auto_contain=bool(auto_contain),
                script_target=script_p,
                file_sha256=sha,
                motifs_extra=sub_motifs,
                can_quarantine_file=bool(can_quarantine_file),
            )

        main_res = _score_subset(sig_items, extra_motifs)
        base_prob = float(main_res.get("threat_probability", 0.0))
        base_pct = int(main_res.get("threat_pct", 0))
        base_act = str(main_res.get("recommended_action", ACTION_OBSERVE))

        # Single-signal & motif counterfactual ablation sensitivity ranking
        ablations: List[Dict[str, Any]] = []
        if compute_ablations:
            seen_sig_keys: Set[Tuple[str, str]] = set()
            for s in sig_items:
                sk = (s["signal_type"], s["phase"])
                if sk in seen_sig_keys:
                    continue
                seen_sig_keys.add(sk)
                reduced = [x for x in sig_items if (x["signal_type"], x["phase"]) != sk]
                r_res = _score_subset(reduced, extra_motifs)
                new_p = float(r_res.get("threat_probability", 0.0))
                new_pct = int(r_res.get("threat_pct", 0))
                new_act = str(r_res.get("recommended_action", ACTION_OBSERVE))
                ablations.append({
                    "kind": "signal",
                    "item": s["signal_type"],
                    "phase": s["phase"],
                    "delta_prob": round(new_p - base_prob, 4),
                    "delta_pct": new_pct - base_pct,
                    "new_pct": new_pct,
                    "new_action": new_act,
                    "flips_action": (new_act != base_act),
                })
            for m in extra_motifs:
                reduced_m = [x for x in extra_motifs if x != m]
                r_res = _score_subset(sig_items, reduced_m)
                new_p = float(r_res.get("threat_probability", 0.0))
                new_pct = int(r_res.get("threat_pct", 0))
                new_act = str(r_res.get("recommended_action", ACTION_OBSERVE))
                ablations.append({
                    "kind": "motif",
                    "item": m,
                    "phase": "",
                    "delta_prob": round(new_p - base_prob, 4),
                    "delta_pct": new_pct - base_pct,
                    "new_pct": new_pct,
                    "new_action": new_act,
                    "flips_action": (new_act != base_act),
                })
            ablations.sort(key=lambda a: (0 if a["flips_action"] else 1, a["delta_prob"]))

        tipping_point = ablations[0] if ablations and (ablations[0]["delta_prob"] < -0.005 or ablations[0]["flips_action"]) else None

        # Step-by-step cumulative replay curve for Time-Machine scrubber
        timeline_replay: List[Dict[str, Any]] = []
        if compute_replay and sig_items:
            ordered = sorted(enumerate(sig_items), key=lambda pair: (pair[1]["timestamp"], pair[0]))
            ordered_sigs = [p[1] for p in ordered]
            step_indices = list(range(len(ordered_sigs)))
            if len(step_indices) > 28:
                # Sample evenly while keeping first and last
                stride = (len(step_indices) - 1) / 27.0
                step_indices = sorted(set([0] + [int(round(i * stride)) for i in range(28)] + [len(ordered_sigs) - 1]))
            for end_i in step_indices:
                prefix = ordered_sigs[: end_i + 1]
                st_res = _score_subset(prefix, extra_motifs)
                cur = ordered_sigs[end_i]
                timeline_replay.append({
                    "step": end_i + 1,
                    "total_steps": len(ordered_sigs),
                    "time_str": cur["time_str"],
                    "signal_type": cur["signal_type"],
                    "phase": cur["phase"],
                    "details": cur["details"],
                    "threat_pct": int(st_res.get("threat_pct", 0)),
                    "convergence_score": float(st_res.get("convergence_score", 0.0)),
                    "predicted_next_phase": str(st_res.get("predicted_next_phase", "")),
                    "recommended_action": str(st_res.get("recommended_action", ACTION_OBSERVE)),
                    "dna_anomaly_z": float(st_res.get("dna_anomaly_z", 0.0)),
                })

        return {
            "target": raw or display_name,
            "is_file": is_file,
            "signals_evaluated": sig_items,
            "result": main_res,
            "ablations": ablations,
            "tipping_point": tipping_point,
            "timeline_replay": timeline_replay,
        }

    def build_forensic_dossier(self, cluster_id: str = "") -> Dict[str, Any]:
        """Builds a complete JSON-serializable AegisMind cognitive dossier with SHA-256 digest."""
        payload: Dict[str, Any] = {
            "schema": "crazyalchemy.aegismind.dossier.v1",
            "generated_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
            "stats": self.get_stats(),
            "sensor_summary": self.get_sensor_telemetry_summary(),
            "causal_graph": self.get_causal_graph(),
            "policy_matrix": self.get_policy_matrix(limit=100),
            "active_clusters": self.get_active_clusters(limit=40, min_score=0.10),
            "recent_events": self.get_recent_events(limit=120),
            "top_concepts": self.get_learned_concepts(limit=100),
            "recent_episodes": self.get_episodic_memory(limit=60),
            "dna_profiles": self.get_entity_dna_profiles(limit=80),
            "baselines": self.get_learned_baselines(),
        }
        if cluster_id:
            payload["focused_cluster_forensics"] = self.get_cluster_forensics(cluster_id)
        canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        payload["integrity_sha256"] = hashlib.sha256(canonical).hexdigest()
        return payload

    def clear_cognitive_memory(self, keep_priors: bool = True) -> None:
        self.brain.clear_all_memory(keep_priors=keep_priors)

    def export_knowledge(self, *, include_baselines: bool = True) -> Dict[str, Any]:
        """Exports all collected AegisMind knowledge (brain memory + learned baselines) with SHA-256 integrity."""
        brain_data = self.brain.export_knowledge()
        baselines_list: List[Dict[str, Any]] = []
        if include_baselines:
            with self._lock:
                self._load_baselines_locked(force=True)
                baselines_list = [dict(v) for v in self._baselines.values()]
        payload: Dict[str, Any] = {
            "schema": "crazyalchemy.aegismind.knowledge.v1",
            "exported_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
            "brain": brain_data,
            "baselines": baselines_list,
            "counts": {
                "threat_concepts": len(brain_data.get("threat_concepts") or []),
                "entity_dna": len(brain_data.get("entity_dna") or []),
                "threat_episodes": len(brain_data.get("threat_episodes") or []),
                "causal_transitions": len(brain_data.get("causal_transitions") or []),
                "action_outcomes": len(brain_data.get("action_outcomes") or []),
                "baselines": len(baselines_list),
            },
        }
        canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        payload["integrity_sha256"] = hashlib.sha256(canonical).hexdigest()
        return payload

    def import_knowledge(
        self,
        data: Dict[str, Any],
        *,
        merge: bool = True,
        verify_integrity: bool = True,
    ) -> Tuple[bool, str, Dict[str, int]]:
        """
        Imports an exported AegisMind knowledge bundle into SQLite & live memory.
        Supports merge (default, idempotent) or replace mode, with SHA-256 integrity verification.
        """
        if not isinstance(data, dict):
            return False, "Invalid knowledge file: expected a JSON object.", {}

        schema = str(data.get("schema") or "")
        if schema != "crazyalchemy.aegismind.knowledge.v1":
            return False, f"Unrecognized knowledge bundle format: {schema or 'missing schema'}.", {}

        if verify_integrity:
            expected_sha = str(data.get("integrity_sha256") or "").strip().lower()
            if expected_sha:
                check_copy = {k: v for k, v in data.items() if k != "integrity_sha256"}
                canonical = json.dumps(check_copy, sort_keys=True, ensure_ascii=False).encode("utf-8")
                actual_sha = hashlib.sha256(canonical).hexdigest().lower()
                if actual_sha != expected_sha:
                    return (
                        False,
                        "Knowledge bundle integrity check failed (SHA-256 mismatch). File may be corrupted or modified.",
                        {},
                    )

        brain_bundle = data.get("brain")
        if not isinstance(brain_bundle, dict):
            return False, "Knowledge bundle is missing the 'brain' section.", {}

        try:
            counts = self.brain.import_knowledge(brain_bundle, merge=merge)
        except Exception as exc:
            return False, f"Failed to import brain memory: {exc}", {}

        # Import learned baselines into SQLite
        in_baselines = data.get("baselines")
        imported_baselines = 0
        if isinstance(in_baselines, list):
            conn: Optional[sqlite3.Connection] = None
            try:
                conn = self._connect_baseline_db()
                with conn:
                    if not merge:
                        conn.execute("DELETE FROM learned_baselines")
                    now_ts = time.time()
                    for b in in_baselines:
                        if not isinstance(b, dict):
                            continue
                        bkey = str(b.get("baseline_key") or "").strip()
                        if not bkey:
                            continue
                        raw_sigs = b.get("learned_signals") or []
                        sigs = [str(s) for s in raw_sigs if s] if isinstance(raw_sigs, list) else []
                        trust = str(b.get("trust_state") or "auto_learned").strip()
                        if trust == "user_trusted":
                            trust = "user_trained_safe"
                        if trust not in ("auto_learned", "signed_trusted", "user_trained_safe"):
                            trust = "auto_learned"
                        try:
                            sc = max(1, int(b.get("sample_count") or 1))
                        except (TypeError, ValueError):
                            sc = 1
                        try:
                            conf = max(0.0, min(1.0, float(b.get("confidence") or 0.35)))
                            if not math.isfinite(conf):
                                conf = 0.35
                        except (TypeError, ValueError):
                            conf = 0.35
                        try:
                            fs = float(b.get("first_seen") or now_ts)
                            if not math.isfinite(fs) or fs < 0.0:
                                fs = now_ts
                        except (TypeError, ValueError):
                            fs = now_ts
                        try:
                            ls = float(b.get("last_seen") or now_ts)
                            if not math.isfinite(ls) or ls < 0.0:
                                ls = now_ts
                        except (TypeError, ValueError):
                            ls = now_ts
                        disp = str(b.get("display_name") or "")
                        exe_p = str(b.get("exe_path") or "")
                        lineage = str(b.get("lineage_label") or "")
                        notes = str(b.get("notes") or "")

                        if merge:
                            cur = conn.execute(
                                "SELECT trust_state, learned_signals, sample_count, confidence, first_seen, last_seen, notes "
                                "FROM learned_baselines WHERE baseline_key = ?",
                                (bkey,),
                            ).fetchone()
                            if cur is not None:
                                try:
                                    old_sigs = json.loads(cur["learned_signals"] or "[]")
                                    if not isinstance(old_sigs, list):
                                        old_sigs = []
                                except Exception:
                                    old_sigs = []
                                sigs = sorted(set(str(s) for s in old_sigs if s) | set(sigs))
                                trust_rank = {"auto_learned": 0, "signed_trusted": 1, "user_trained_safe": 2}
                                old_trust = str(cur["trust_state"] or "auto_learned")
                                if old_trust == "user_trusted":
                                    old_trust = "user_trained_safe"
                                if trust_rank.get(old_trust, 0) > trust_rank.get(trust, 0):
                                    trust = old_trust
                                sc = max(int(cur["sample_count"] or 1), sc)
                                conf = max(float(cur["confidence"] or 0.0), conf)
                                fs = min(float(cur["first_seen"] or fs), fs) if float(cur["first_seen"] or 0.0) > 0 else fs
                                ls = max(float(cur["last_seen"] or ls), ls)
                                if not notes:
                                    notes = str(cur["notes"] or "")

                        conn.execute(
                            """
                            INSERT OR REPLACE INTO learned_baselines (
                                baseline_key, display_name, exe_path, lineage_label, trust_state,
                                learned_signals, sample_count, confidence, first_seen, last_seen, notes
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (bkey, disp, exe_p, lineage, trust, json.dumps(sigs), sc, conf, fs, ls, notes),
                        )
                        imported_baselines += 1
            except Exception as exc:
                return False, f"Brain imported, but failed to import baselines: {exc}", counts
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass

            with self._lock:
                self._load_baselines_locked(force=True)

        counts["baselines"] = imported_baselines
        mode_lbl = "Merged" if merge else "Replaced with"
        msg = (
            f"{mode_lbl} AegisMind™ knowledge: "
            f"{counts.get('threat_concepts', 0)} concepts, "
            f"{counts.get('threat_episodes', 0)} episodes, "
            f"{counts.get('entity_dna', 0)} DNA profiles, "
            f"{counts.get('causal_transitions', 0)} transitions, "
            f"{counts.get('action_outcomes', 0)} policy outcomes, "
            f"{counts.get('baselines', 0)} safe baselines."
        )
        if self.fw_logger and hasattr(self.fw_logger, "log_event"):
            try:
                self.fw_logger.log_event("aegismind_knowledge_imported", "info", msg, counts)
            except Exception:
                pass
        return True, msg, counts

    def get_recent_events(self, limit: int = 60) -> List[Dict[str, Any]]:
        with self._lock:
            evts = list(self._events)
        return [e.to_dict() for e in reversed(evts[-limit:])]

    # ── Brain-Managed Trap Mesh & Multi-Channel Warning System ───────

    _BRAIN_TRAP_CATALOG: Tuple[Tuple[int, str, str, str], ...] = (
        (445, "SMBv2 Microsoft-DS", "raw", "lateral"),
        (3389, "Remote Desktop Protocol (RDP)", "raw", "remote_access"),
        (22, "OpenSSH_8.9p1 Ubuntu", "raw", "remote_access"),
        (23, "Telnet Service Ready", "telnet", "remote_access"),
        (5900, "RFB 003.008 (VNC Server)", "raw", "remote_access"),
        (5985, "WinRM Microsoft-HTTPAPI/2.0", "http", "lateral"),
        (1433, "Microsoft SQL Server", "raw", "database"),
        (3306, "MySQL Community Server", "mysql", "database"),
        (6379, "Redis Cache In-Memory", "redis", "database"),
        (8080, "Apache Tomcat Alt-Web", "http", "web"),
        (2375, "Docker Engine REST API", "http", "cloud"),
    )
    _BRAIN_CANARY_PRIORITY: Tuple[str, ...] = (
        "passwords_vault",
        "cloud_keys",
        "vpn_credentials",
        "database_vault",
        "financial_doc",
    )

    def _load_managed_traps_db(self) -> None:
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = self._connect_baseline_db()
            rows = conn.execute(
                "SELECT trap_kind, trap_key, label, reason, armed_at FROM aegismind_managed_traps"
            ).fetchall()
            with self._lock:
                self._brain_managed_ports.clear()
                self._brain_managed_canaries.clear()
                for kind, key, label, reason, armed_at in rows:
                    if kind == "port" and str(key).isdigit():
                        self._brain_managed_ports[int(key)] = {
                            "port": int(key),
                            "label": str(label or ""),
                            "reason": str(reason or ""),
                            "armed_at": float(armed_at or 0.0),
                        }
                    elif kind == "canary" and key:
                        self._brain_managed_canaries[str(key)] = {
                            "token_id": str(key),
                            "label": str(label or ""),
                            "reason": str(reason or ""),
                            "armed_at": float(armed_at or 0.0),
                        }
        except Exception as exc:
            logger.debug(f"AegisMind load managed traps notice: {exc}")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _save_managed_trap_db(self, kind: str, key: str, label: str, reason: str, armed_at: float) -> None:
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = self._connect_baseline_db()
            conn.execute(
                """
                INSERT OR REPLACE INTO aegismind_managed_traps (trap_kind, trap_key, label, reason, armed_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (str(kind), str(key), str(label), str(reason), float(armed_at)),
            )
            conn.commit()
        except Exception as exc:
            logger.debug(f"AegisMind save managed trap notice: {exc}")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _delete_managed_trap_db(self, kind: str, key: str) -> None:
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = self._connect_baseline_db()
            conn.execute(
                "DELETE FROM aegismind_managed_traps WHERE trap_kind = ? AND trap_key = ?",
                (str(kind), str(key)),
            )
            conn.commit()
        except Exception as exc:
            logger.debug(f"AegisMind delete managed trap notice: {exc}")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def is_brain_traps_enabled(self) -> bool:
        with self._lock:
            return bool(self._brain_traps_enabled)

    def is_warn_on_action_enabled(self) -> bool:
        with self._lock:
            return bool(self._warn_on_action)

    def set_warn_on_action(self, enabled: bool) -> None:
        with self._lock:
            self._warn_on_action = bool(enabled)

    def set_trap_profile(self, profile: str) -> None:
        norm = str(profile or "adaptive").strip().lower()
        if norm not in ("stealth", "adaptive", "fortress"):
            norm = "adaptive"
        with self._lock:
            self._trap_profile = norm

    def _plan_brain_traps(self, profile: str) -> Tuple[List[Tuple[int, str, str, str]], List[str], str]:
        """
        Uses AegisMind's live Bayesian concept weights, recent events, and active threat
        pressure to choose which decoy ports & HoneyToken canaries to arm.
        """
        now = time.time()
        with self._lock:
            elevated = sum(
                1 for cl in self._clusters.values()
                if cl.contained or cl.convergence_score(now)[0] >= 0.45
            )
            recent_evts = list(self._events)[-60:]

        # Gather threat signals to bias trap placement dynamically
        lateral_bias = 0.0
        cred_bias = 0.0
        web_db_bias = 0.0
        recent_hit_ports: Set[int] = set()
        for e in recent_evts:
            st = (e.signal_type or "").lower()
            if "lateral" in st or "smb" in st or "rdp" in st or "winrm" in st:
                lateral_bias += 1.0
            if "cred" in st or "honeytoken" in st or "dpapi" in st or "lsass" in st:
                cred_bias += 1.0
            if "beacon" in st or "download" in st or "web" in st or "sql" in st or "docker" in st:
                web_db_bias += 1.0
            if e.remote_ip and "trapnet" in st:
                for p_tok in re.findall(r":(\d{2,5})\b", e.details or ""):
                    if p_tok.isdigit():
                        recent_hit_ports.add(int(p_tok))

        # Check learned concepts for elevated threat pressure
        for c in self.brain.get_top_concepts(limit=40):
            if c.get("polarity") != "THREAT" or c.get("source") == "prior":
                continue
            fk = str(c.get("feature_key", "")).lower()
            if "lateral" in fk:
                lateral_bias += 0.6
            if "cred" in fk or "ransom" in fk or "vault" in fk:
                cred_bias += 0.6
            if "c2" in fk or "download" in fk or "web" in fk:
                web_db_bias += 0.6

        if profile == "stealth":
            target_ports, target_canaries = 3, 2
            mode_reason = "Stealth profile: minimal footprint high-signal lures."
        elif profile == "fortress":
            target_ports, target_canaries = 8, 5
            mode_reason = "Fortress profile: maximum multi-sector trap web & full canary mesh."
        else:
            # Adaptive brain-managed posture scales up automatically under threat pressure
            if elevated >= 1 or (lateral_bias + cred_bias + web_db_bias) >= 2.0:
                target_ports, target_canaries = 7, 5
                mode_reason = f"Adaptive ESCALATED ({elevated} elevated cluster(s) / active threat intel) → expanded decoy & canary coverage."
            else:
                target_ports, target_canaries = 4, 3
                mode_reason = "Adaptive baseline: balanced lateral, remote-access & credential lures."

        scored_ports: List[Tuple[float, int, str, str, str]] = []
        base_order = len(self._BRAIN_TRAP_CATALOG)
        for idx, (port, svc, proto, sector) in enumerate(self._BRAIN_TRAP_CATALOG):
            score = float(base_order - idx) * 0.25
            why_parts = [f"{sector} baseline"]
            if port in recent_hit_ports:
                score += 6.0
                why_parts = ["recently probed by intruder"]
            if sector == "lateral" and lateral_bias > 0:
                score += 2.5 + min(3.0, lateral_bias)
                why_parts.append("lateral-movement bias")
            if sector == "remote_access" and elevated > 0:
                score += 1.8
                why_parts.append("active threat escalation")
            if sector in ("database", "web", "cloud") and web_db_bias > 0:
                score += 2.0 + min(2.5, web_db_bias)
                why_parts.append("learned C2/web/DB pressure")
            scored_ports.append((score, port, svc, proto, ", ".join(why_parts)))

        scored_ports.sort(key=lambda item: (-item[0], item[1]))
        chosen_ports = [(pt, svc, proto, why) for _, pt, svc, proto, why in scored_ports[:target_ports]]
        chosen_canaries = list(self._BRAIN_CANARY_PRIORITY[:target_canaries])
        if cred_bias > 0 and profile == "adaptive":
            mode_reason += " Prioritized credential canary coverage."
        return chosen_ports, chosen_canaries, mode_reason

    def deploy_brain_traps(self, profile: str = "") -> Dict[str, Any]:
        """
        Arms AegisMind™ Brain-Managed Trap Mesh (optimal free TrapNet decoy ports,
        HoneyToken canary tripwires, and the Phantom Localhost MCP decoy).
        """
        if profile:
            self.set_trap_profile(profile)
        with self._lock:
            self._brain_traps_enabled = True
            if not self._enable_localhost_decoy:
                self._enable_localhost_decoy = True
            eff_profile = self._trap_profile
        if self._running and self.decoy_port == 0:
            self._start_phantom_decoy()
        report = self.reconcile_brain_traps(force=True)
        if self.fw_logger:
            try:
                self.fw_logger.log_event(
                    "aegismind_traps_deployed",
                    "info",
                    f"AegisMind™ Brain-Managed Trap Mesh ACTIVE ({eff_profile}): "
                    f"{len(report.get('armed_ports') or [])} decoy port(s), "
                    f"{len(report.get('armed_canaries') or [])} canary lure(s), "
                    f"Phantom MCP :{self.decoy_port or 'OFF'}",
                )
            except Exception:
                pass
        return report

    def reconcile_brain_traps(self, force: bool = False) -> Dict[str, Any]:
        """Evaluates brain threat posture and ensures planned traps are armed safely."""
        now = time.time()
        with self._lock:
            if not self._brain_traps_enabled:
                return {"enabled": False, "armed_ports": [], "armed_canaries": [], "skipped_ports": []}
            if not force and (now - self._trap_last_reconcile_ts) < 30.0:
                return self.get_brain_traps_status()
            self._trap_last_reconcile_ts = now
            eff_profile = self._trap_profile

        chosen_ports, chosen_canaries, rationale = self._plan_brain_traps(eff_profile)
        armed_ports: List[int] = []
        skipped_ports: List[int] = []
        armed_canaries: List[str] = []

        hp = self.honeypot_mgr
        if hp is not None:
            # 1. Arm decoy ports safely (never steal an occupied port or duplicate a user trap)
            for port, svc, proto, why in chosen_ports:
                already_mine = False
                already_active = False
                with self._lock:
                    already_mine = port in self._brain_managed_ports
                try:
                    with hp._lock:
                        already_active = port in hp._active_trapped_ports
                except Exception:
                    already_active = False

                if already_active:
                    if already_mine:
                        armed_ports.append(port)
                    continue

                ok = False
                try:
                    ok = bool(hp.add_trap_port(int(port), svc, protocol=proto))
                except Exception as exc:
                    logger.debug(f"AegisMind trap port {port} arm notice: {exc}")
                if ok:
                    armed_ports.append(port)
                    with self._lock:
                        self._brain_managed_ports[int(port)] = {
                            "port": int(port),
                            "label": svc,
                            "reason": why,
                            "armed_at": now,
                        }
                    self._save_managed_trap_db("port", str(port), svc, why, now)
                else:
                    skipped_ports.append(port)

            # 2. Deploy HoneyToken canary lures & start watchdog
            ht = getattr(hp, "honey_token_mgr", None)
            if ht is not None:
                existing_by_name = {}
                try:
                    for c in ht.get_canaries():
                        existing_by_name[str(c.get("token_name", ""))] = c
                except Exception:
                    pass
                tmpl_map = {t["id"]: t for t in getattr(ht, "TEMPLATES", [])}
                for tmpl_id in chosen_canaries:
                    tmpl = tmpl_map.get(tmpl_id)
                    if not tmpl:
                        continue
                    cur_tok = existing_by_name.get(tmpl["name"])
                    if cur_tok and cur_tok.get("status") == "ACTIVE":
                        tid = str(cur_tok.get("token_id", ""))
                        armed_canaries.append(tid)
                        continue
                    try:
                        tok = ht.deploy_canary(tmpl_id)
                    except Exception as exc:
                        logger.debug(f"AegisMind canary {tmpl_id} deploy notice: {exc}")
                        tok = None
                    if tok is not None:
                        tid = str(tok.token_id)
                        why = f"Brain canary lure ({tmpl['lure_type']})"
                        armed_canaries.append(tid)
                        with self._lock:
                            self._brain_managed_canaries[tid] = {
                                "token_id": tid,
                                "label": str(tok.token_name),
                                "reason": why,
                                "armed_at": now,
                            }
                        self._save_managed_trap_db("canary", tid, str(tok.token_name), why, now)
                try:
                    ht.start_watchdog()
                except Exception:
                    pass

        with self._lock:
            self._trap_last_rationale = rationale
            if skipped_ports:
                self._trap_last_rationale += f" Skipped busy port(s): {', '.join(str(p) for p in skipped_ports)}."
            if hp is None:
                self._trap_last_rationale = "TrapNet backend unavailable — Phantom Localhost MCP decoy remains active."

        return {
            "enabled": True,
            "profile": eff_profile,
            "rationale": self._trap_last_rationale,
            "armed_ports": sorted(set(armed_ports)),
            "skipped_ports": sorted(set(skipped_ports)),
            "armed_canaries": armed_canaries,
            "phantom_port": self.decoy_port,
        }

    def disarm_brain_traps(self) -> Dict[str, Any]:
        """Removes ONLY traps deployed by AegisMind™, preserving user-owned TrapNet traps."""
        with self._lock:
            self._brain_traps_enabled = False
            ports_to_remove = list(self._brain_managed_ports.keys())
            canaries_to_remove = list(self._brain_managed_canaries.keys())
            self._brain_managed_ports.clear()
            self._brain_managed_canaries.clear()
            self._trap_last_rationale = "Brain-managed traps disarmed by user."

        removed_ports = 0
        removed_canaries = 0
        hp = self.honeypot_mgr
        if hp is not None:
            for port in ports_to_remove:
                try:
                    if hp.remove_trap_port(int(port)):
                        removed_ports += 1
                except Exception:
                    pass
                self._delete_managed_trap_db("port", str(port))
            ht = getattr(hp, "honey_token_mgr", None)
            if ht is not None:
                for tid in canaries_to_remove:
                    try:
                        if ht.remove_canary(tid):
                            removed_canaries += 1
                    except Exception:
                        pass
                    self._delete_managed_trap_db("canary", tid)
        else:
            for port in ports_to_remove:
                self._delete_managed_trap_db("port", str(port))
            for tid in canaries_to_remove:
                self._delete_managed_trap_db("canary", tid)

        if self.fw_logger:
            try:
                self.fw_logger.log_event(
                    "aegismind_traps_disarmed",
                    "info",
                    f"AegisMind™ disarmed {removed_ports} managed port(s) and {removed_canaries} canary lure(s).",
                )
            except Exception:
                pass
        return {
            "enabled": False,
            "removed_ports": removed_ports,
            "removed_canaries": removed_canaries,
        }

    def get_brain_traps_status(self) -> Dict[str, Any]:
        """Returns live inventory and status of AegisMind™ Brain-Managed Traps."""
        canary_state_map: Dict[str, Dict[str, Any]] = {}
        active_ports: Set[int] = set()
        hp = self.honeypot_mgr
        if hp is not None:
            try:
                with hp._lock:
                    active_ports = set(hp._active_trapped_ports)
            except Exception:
                pass
            ht = getattr(hp, "honey_token_mgr", None)
            if ht is not None:
                try:
                    for c in ht.get_canaries():
                        canary_state_map[str(c.get("token_id", ""))] = c
                except Exception:
                    pass

        with self._lock:
            enabled = bool(self._brain_traps_enabled)
            profile = self._trap_profile
            warn_on = bool(self._warn_on_action)
            rationale = self._trap_last_rationale
            auto_blocks = int(self._trap_auto_blocks)
            unack = int(self._unack_warning_count)
            ports_snap = [dict(v) for v in self._brain_managed_ports.values()]
            can_snap = [dict(v) for v in self._brain_managed_canaries.values()]

        managed_items: List[Dict[str, Any]] = []
        if self.decoy_port > 0:
            managed_items.append({
                "kind": "Phantom MCP",
                "target": f"127.0.0.1:{self.decoy_port}",
                "label": "Localhost AI/MCP CanaryPoison Decoy",
                "status": "ACTIVE",
                "reason": "Built-in local AI-agent trap",
            })
        for p_rec in sorted(ports_snap, key=lambda r: int(r["port"])):
            pt = int(p_rec["port"])
            managed_items.append({
                "kind": "Decoy Port",
                "target": f"TCP :{pt}",
                "label": p_rec.get("label", ""),
                "status": "ACTIVE" if pt in active_ports else "OFFLINE",
                "reason": p_rec.get("reason", ""),
            })
        for c_rec in can_snap:
            tid = str(c_rec.get("token_id", ""))
            live = canary_state_map.get(tid)
            managed_items.append({
                "kind": "HoneyToken",
                "target": os.path.basename(str(live.get("file_path", ""))) if live else tid,
                "label": c_rec.get("label", ""),
                "status": str(live.get("status", "ACTIVE")) if live else "MISSING",
                "reason": c_rec.get("reason", ""),
            })

        return {
            "enabled": enabled,
            "profile": profile,
            "warn_on_action": warn_on,
            "rationale": rationale,
            "phantom_port": self.decoy_port,
            "managed_ports_count": len(ports_snap),
            "managed_canaries_count": len(can_snap),
            "managed_items": managed_items,
            "trap_auto_blocks": auto_blocks,
            "unack_warnings_count": unack,
        }

    def _emit_warning(
        self,
        *,
        severity: str,
        title: str,
        message: str,
        action_taken: str,
        source: str,
        remote_ip: str = "",
        process_name: str = "",
        pid: int = 0,
        cluster_id: str = "",
        dedup_key: str = "",
        force: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """Records and dispatches a deduplicated user warning when AegisMind springs a trap or defends."""
        now = time.time()
        with self._lock:
            if not force and not self._warn_on_action:
                return None
            if not force and dedup_key:
                last_ts = self._warning_dedup.get(dedup_key, 0.0)
                if (now - last_ts) < 8.0:
                    return None
                self._warning_dedup[dedup_key] = now
                if len(self._warning_dedup) > 256:
                    cutoff = now - 60.0
                    self._warning_dedup = {k: v for k, v in self._warning_dedup.items() if v >= cutoff}

            rec = {
                "warning_id": f"amw_{int(now * 1000)}_{len(self._warnings)}",
                "timestamp": now,
                "time_str": time.strftime("%H:%M:%S", time.localtime(now)),
                "severity": str(severity or "warning").lower(),
                "title": str(title),
                "message": str(message),
                "action_taken": str(action_taken),
                "source": str(source),
                "remote_ip": str(remote_ip or ""),
                "process_name": str(process_name or ""),
                "pid": int(pid or 0),
                "cluster_id": str(cluster_id or ""),
                "acknowledged": False,
            }
            self._warnings.append(rec)
            self._unack_warning_count += 1
            cb = self.warning_callback

        if cb is not None:
            try:
                cb(dict(rec))
            except Exception as exc:
                logger.debug(f"AegisMind warning_callback notice: {exc}")
        return dict(rec)

    def get_warnings(self, limit: int = 30, unack_only: bool = False) -> List[Dict[str, Any]]:
        with self._lock:
            items = list(self._warnings)
        if unack_only:
            items = [w for w in items if not w.get("acknowledged")]
        return [dict(w) for w in reversed(items[-limit:])]

    def acknowledge_warnings(self) -> int:
        with self._lock:
            cnt = 0
            for w in self._warnings:
                if not w.get("acknowledged"):
                    w["acknowledged"] = True
                    cnt += 1
            self._unack_warning_count = 0
        return cnt

    def trigger_test_warning(self) -> Dict[str, Any]:
        """Fires a harmless [TEST] warning so the user can confirm toast & banner delivery."""
        rec = self._emit_warning(
            severity="warning",
            title="AegisMind™ [TEST] Defense Warning Active",
            message=(
                "Trap & defense warnings are working properly.\n"
                "If an intruder hits a trap or AegisMind stops a threat, you will get this alert immediately."
            ),
            action_taken="Test Alert Only (No Block / No Learning)",
            source="test",
            force=True,
        )
        return rec or {}

    def clear_telemetry(self) -> None:
        with self._lock:
            self._clusters = {cid: cl for cid, cl in self._clusters.items() if cl.contained}
            self._pid_to_cluster = {
                p: cid for p, cid in self._pid_to_cluster.items() if cid in self._clusters
            }
            self._events.clear()
            self._event_dedup.clear()
            self._total_signals = 0
            self._phantom_hits = 0
            self._control_plane_probes = 0
            self._indirect_syscalls_caught = 0
            self._agentic_bursts_caught = 0
            self._total_containments = 0
            self._trap_auto_blocks = 0
            self._warnings.clear()
            self._unack_warning_count = 0
