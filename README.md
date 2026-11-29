# ⚡ Crazy Alchemy v3.1.7 LadyZi
### Next-Generation Windows 11 Firewall, Threat Defense & Active Cyber Deception Suite

[![Platform](https://img.shields.io/badge/Platform-Windows%2011%20%7C%20Windows%2010%20(x64)-0078D4?style=flat&logo=windows)](https://microsoft.com/windows)
[![Python](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12-3776AB?style=flat&logo=python&logoColor=white)](https://python.org)
[![PyQt](https://img.shields.io/badge/GUI-PyQt6-41CD52?style=flat&logo=qt)](https://riverbankcomputing.com/software/pyqt)
[![YARA](https://img.shields.io/badge/Signatures-YARA%20v4.3%2B-red?style=flat)](https://virustotal.github.io/yara/)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

---

## 🌟 Executive Summary

**Crazy Alchemy v3.1.7 LadyZi** (architected by **Vitorius**) is an enterprise-grade endpoint security, firewall orchestration, and proactive deception defense suite engineered specifically for modern Windows 64-bit platforms (Windows 11 & Windows 10). Designed to overcome the opacity, telemetry bloat, and operational limitations of default operating system defenses, Crazy Alchemy combines the granular packet and rule controls of enterprise firewalls with a multi-layered **Tri-Engine Antivirus**, **TrapNet Active Deception Honeypots**, **HoneyToken Ransomware Canaries**, **Cross-Browser Network Guard with Native Ad-Blocking**, and behavioral **Process Lineage Verification**.

Whether deployed in a zero-trust enterprise environment, an untrusted public Wi-Fi hotspot, a developer workstation with local agentic AI tools, or an esports gaming station requiring ultra-low latency, Crazy Alchemy delivers complete situational awareness and autonomous threat neutralization without degrading system performance.

---

## 🚀 What's New in Version 3.1.7 LadyZi

- 🧱 **Application Allow / Block Reliability & Live Scanner Synchronization**:
  - Fixed the bug where allowing a previously blocked application could leave Windows Firewall Block rules active while displaying **Allowed** in the UI: [`AppsPage._toggle_app_permission`](ui/pages/apps.py) now verifies `unblock_app()` / `remove_port_rule()` success before updating status, enables explicit Allow rules automatically under Block-Outbound postures, and syncs cached scanner states directly with live Windows Firewall rules.
  - Upgraded [`WindowsFirewallCore`](backend/core_win.py) (`allow_app`, `unblock_app`, `block_app`) with Windows path normalization (`C:/` → `C:\`), collision-safe Unicode rule IDs, automatic Block-rule cleanup before creating Allow rules (preventing Windows Block > Allow precedence conflicts), partial-direction rollback on failures, full binary-path/stem matching, and Background Service IPC fallbacks across rule/port/IP operations.
  - Fixed `RulesPage` **Port / Program** column display so application rules show their executable path instead of `"any"`, and guarded rule dialogs on backend return status.
- 🔐 **Service IPC Authorization, Vault Security & Shared Storage**:
  - Secured `VitoriusFirewallService` (`\\.\pipe\VitoriusFirewallWinIPC`) with Win32 named-pipe client impersonation (`ImpersonateNamedPipeClient` verifying `BUILTIN\Administrators` / `LocalSystem`) plus rate-limited ephemeral admin tokens (`AUTHENTICATE_ADMIN`), preventing unauthorized privileged mutations from non-admin/Guest sessions.
  - Upgraded `QuarantineManager` to per-sample nonce + HMAC-SHA256 authenticated encryption backed by a Windows DPAPI-protected vault key (`VFWQ2`, with seamless backward-compatible restoration for legacy XOR samples), and unified `DarkWebMonitor`, `OfflineScanManager`, and `QuarantineManager` onto `ensure_seeded_data()` with automatic legacy migration.
- 🛡️ **Antivirus Signature Trust, ChronoVault™ Rollback & Memory Scanning**:
  - Enabled certificate chain revocation checks (`WTD_REVOKE_WHOLECHAIN`) in `verify_file_signature()` and prevented signed malicious hashes/YARA hits (such as abused signed BYOVD drivers) from being suppressed.
  - Fixed ChronoVault `pid=0` blackhole trapping, seeded real in-RAM pre-write baselines from `RealtimeShield`, excluded valid-header compressed formats from single-write false positives, added unbacked user-mode memory YARA/heuristic scanning in `scan_running_processes()`, and verified `ExploitShield` OS exit status before reporting enforcement.
- 🖥️ **UI Performance, Web Shield Sync & Build / Installer Alignment**:
  - Eliminated 4-second inactive-tab table rebuild stalls in `MonitorPage` and button reparenting in `DashboardPage`, removed duplicate Admin auth prompts and duplicate OS propagation calls in `SettingsPage`, wired `declarativeNetRequest` ruleset toggling and `/api/config` sync into the Manifest V3 Web Shield extension, and aligned `build_win.spec` (`CrazyAlchemy.exe`), `installer.iss` (`VitoriusFirewallService` + `/tr` `--minimized` quoting), `setup_win.py`, and `--offline-scan --init-only` handling.

<details>
<summary>📋 Earlier Highlights from v3.1.6 LadyZi</summary>

- 🍯 **TrapNet™ Decoy Listener Opt-In Startup & Manual Controls**:
  - Disabled automatic startup of TrapNet decoy listener emulators by default (`honeypot_autostart: false`) and added **🚀 Auto-Start Decoy Listener Emulators on App Startup** in **Settings**.
  - Added **▶ Start All Emulators**, **⏹ Stop All Emulators**, and per-row **Start / Stop / Remove** controls in **Network Monitor → TrapNet Deception → Active Decoy Listeners & Emulators** so decoys can be started or stopped anytime without deleting configured ports.
- 🔑 **Abuse.ch / MalwareBazaar / ThreatFox / URLhaus Hash & Domain Sync Fixes**:
  - Fixed Abuse.ch CSV export parsing (`skipinitialspace=True` + quote stripping for `, ` delimited exports) and added streamed `.zip` archive ingestion for `ThreatFox` (`full.csv.zip`) and `MalwareBazaar` (`full.csv.zip`) so authenticated updates fetch **significantly more** signatures than keyless mirror mode while still merging verified community mirrors.
  - Added Windows `ROOT`/`CA` certificate store loading & origin-only Schannel AIA warming (`urlopen_with_windows_ca`) so `urlhaus-api.abuse.ch` payload/URL feeds succeed reliably on Windows, and replaced retired HTTP 410 URLhaus download links with active mirrors.

</details>

<details>
<summary>📋 Earlier Highlights from v3.1.5 LadyZi</summary>

- 🚀 **Windows Autostart Control & Live Verification in Settings**:
  - Dedicated **Start Automatically with Windows (Autostart)** switch in Settings displaying live Task Scheduler / Windows Run registry registration status, synchronized with **Start Minimized to System Tray**.
  - Respects user autostart preferences across elevated relaunches (never silently re-enabling disabled logon tasks) and falls back cleanly to `HKCU\...\Run` when running without Administrator privileges.
- 🧱 **Windows Service, Win32 API & Memory Guard Hardening**:
  - Upgraded the `VitoriusFirewallService` named pipe IPC loop for true overlapped I/O (`ConnectNamedPipe` `ERROR_PIPE_CONNECTED` / `ERROR_IO_PENDING` + overlapped `ReadFile`/`WriteFile` with `GetOverlappedResult`).
  - Added strict 64-bit Win32 `argtypes`/`restype` prototypes and `use_last_error=True` error handling across Authenticode/Catalog verification, `LogonUserW`, `MoveFileExW`, and single-instance mutex locks, plus missing module-level imports in Defender Manager, Network Monitor, and System Tray UI.
  - Hardened `GhostGate™` with 16-byte-aligned 1232-byte x64 `CONTEXT` buffers, WOW64 thread inspection, self-PID/JIT guards, and live `LineageGuard™` unbacked-thread inspection (`NtQueryInformationThread`).
- 🎯 **Threat Engine Accuracy & False-Positive Protection**:
  - Scoped suite/signature file exemptions strictly to authorized suite and data directories, added `on_moved` rename watching and polling fallbacks for Real-Time & Email Shields, and excluded mail-client internals (e.g., Thunderbird `prefs.js`, `.msf`, `.sqlite`) from attachment quarantine.
  - Resolved MD5-only signature primary-key collisions in `SignatureUpdater`, prevented `update_signatures()` from overwriting `last_sync` on offline failures, enabled single-file Explorer `--scan` targets, and preserved DarkWeb breach states across network errors.
  - Mapped `ExploitShield` system mitigations (`ForceRelocateImages`, `BottomUp`, `HighEntropy`, `StrictHandle`), verified Core Isolation registry defaults, and differentiated `Recommended` vs. `Strict` hardening profiles.
- 🕸️ **MirageNet™ Deception, C2 Analysis & Web Shield Sync**:
  - Wired `MirageNet™` (`QuantumTarpit` scanner traps and `TuringHoneypot` virtual shell) into `TrapNet` and `AegisChameleon™` EAPM pressure telemetry, and enabled SQLite WAL concurrency.
  - Corrected `BeaconEntropyShaper™` coherent timestamp phase analysis around median cadence, synced companion Web Shield toggles to persistent profile settings, and switched Manifest V3 worker heartbeats to `chrome.alarms`.
- 🖥️ **Non-Blocking PyQt6 Interface & Application Blocking**:
  - Replaced background-thread `QTimer.singleShot` callbacks and synchronous UI stalls (hash lookups, GhostGate audits, DarkWeb checks, Defender status polling) with PyQt signals, eliminated 4-second profile card flickering, resolved Registry `InstallLocation` folders to actual `.exe` paths, and fixed missing `QSpinBox` / QSS widget repolishing.

</details>

<details>
<summary>📋 Earlier Highlights from v3.1.2 LadyZi</summary>

- 🛡️ **Zero Unintended Tool Blocking (Developer Safety)**: Permanent kernel-level loopback (`127.0.0.1`, `::1`) allow rules and protected binary registry (`code.exe`, `cursor.exe`, `python.exe`, `node.exe`, `git.exe`).
- 🎮 **Re-engineered Security Posture Profiles**: **Gaming**, **Corporate** (SOC 2), **Home**, **Public**, and **Maximum Security**.
- 📡 **Intelligent BeaconEntropyShaper™ (Zero False Positives)**: Evaluates newly established connections to prevent false C2 alarms on persistent sockets.
- 🌐 **Web Browser Detection & 1-Click Launch**: Auto-detects Brave, Chrome, Edge, Firefox, Opera, and Vivaldi with native Windows PE icon extraction.
- 🗑️ **Robust Native Win32 Uninstaller Engine**: Clean Control Panel unregistration, service teardown, firewall cleanup, and self-deletion support.

</details>

---

## 🛡️ Core Architectural Pillars

```
                     ┌─────────────────────────────────────────────────────────┐
                     │          Crazy Alchemy Unified Security Engine          │
                     └────────────────────────────┬────────────────────────────┘
                                                  │
         ┌────────────────────────┬───────────────┴───────────────┬────────────────────────┐
         │                        │                               │                        │
         ▼                        ▼                               ▼                        ▼
┌──────────────────┐    ┌──────────────────┐            ┌──────────────────┐    ┌──────────────────┐
│ Windows Firewall │    │    Tri-Engine    │            │     TrapNet      │    │  Browser Shield  │
│  Orchestration   │    │ Antivirus & YARA │            │ Active Deception │    │  & Ad-Block Hub  │
├──────────────────┤    ├──────────────────┤            ├──────────────────┤    ├──────────────────┤
│ • netsh & COM   │    │ • Core Hash DB   │            │ • 9 Decoy Sockets │    │ • Chrome/Edge/Brave│
│ • Panic Lockdown│    │ • Shannon Entropy│            │ • Canary Baits    │    │ • Firefox / Opera  │
│ • Socket Monitor│    │ • Encrypted Vault│            │ • Auto-Banning    │    │ • Telemetry Strip  │
│ • 5 Posture Profiles││ • Offline Cleaner│            │ • Payload Sniffer │    │ • DNS-Level Drop   │
└──────────────────┘    └──────────────────┘            └──────────────────┘    └──────────────────┘
         │                        │                               │                        │
         └────────────────────────┼───────────────────────────────┼────────────────────────┘
                                  │
         ┌────────────────────────┴───────────────────────────────┐
         ▼                                                        ▼
┌───────────────────────────────────────┐        ┌───────────────────────────────────────┐
│     Novel Breakthrough Defenses       │        │     Adaptive Security Framework       │
├───────────────────────────────────────┤        ├───────────────────────────────────────┤
│• ChronoVault™ CoW Ransomware Rollback │        │• AegisChameleon™ Intent Hardening     │
│• GhostGate™ Unbacked Stack Telemetry  │        │• Financial Bastion Mode               │
│• LineageGuard™ LOLBin Ancestry Shield │        │• Ephemeral Dev-Port Leases            │
│• BeaconEntropyShaper™ C2 Tarpit       │        │• MirageNet™ Virtual Decoy Shell & Maze│
└───────────────────────────────────────┘        └───────────────────────────────────────┘
```

---

## 🚀 Key Feature Breakdown

### 1. Dual-Engine Firewall & Network Orchestration
- **Native WFP & AdvFirewall Control:** Direct interface with the Windows Advanced Firewall and Windows Filtering Platform (`netsh advfirewall` & COM APIs). Programmatically manages inbound and outbound rules, custom port policies, executable permissions, and protocol filtering.
- **Loopback & Developer Tool Protection:** Automatically reserves loopback traffic (`127.0.0.1`, `::1`) in both directions. Never severs local agent communication, IDE backends, or development servers.
- **Panic Lockdown Protocol (`Alt + P`):** Immediate emergency circuit breaker. Instantly severs network communications across all adapters without crashing active network interfaces.
- **ICMP Stealth Masking:** One-click suppression of ICMPv4 and ICMPv6 echo requests, rendering your machine invisible to unauthorized reconnaissance scans.
- **Live Socket, Service & Bandwidth Forensics:** High-frequency socket watcher (`psutil`) displaying remote IPs, destination ports, connection state (`ESTABLISHED`, `LISTENING`), real-time per-adapter transfer speeds, and executable paths mapped directly to PID, alongside Windows service/daemon discovery.

### 2. Tri-Engine Antivirus, Real-Time Shield & Offline Remediator
- **Local Hash Signature SQLite Database + Online Sync:** Offline-capable SQLite database seeded with curated baseline threat hashes (SHA-256 and MD5) and expandable via scheduled incremental live synchronization (every 2, 5, 12, or 24 hours) from Abuse.ch MalwareBazaar, ThreatFox, and URLhaus.
- **YARA Dynamic Heuristic Scanner:** Embedded YARA v4.3+ ruleset specifically tuned for detecting malicious payloads, process injection tools, ransomware ransom notes, infostealers, Discord token extractors, and cryptocurrency miners.
- **Shannon Entropy Analysis:** Deep Portable Executable (PE) inspection calculating file section entropy. Flags stealthy, packed, crypted, or obfuscated payloads (entropy score > 7.2) typically missed by standard signature scanning.
- **Real-Time File System Shield:** Monitors critical entry points (Downloads, Temp, Startup, Desktop) using Windows `ReadDirectoryChangesW` filesystem events to intercept and isolate threats instantly.
- **Encrypted Quarantine Vault:** Malicious binaries are isolated, encrypted with per-file nonces, HMAC-SHA256 integrity tags, and Windows DPAPI-protected vault keys (`VFWQ2`), and indexed safely. Supports forensic inspection, permanent deletion, or verified false-positive restoration.
- **Offline Boot Remediator (Defender-Style):** Schedules an isolated, zero-network sanitization routine executed at system reboot via Windows `RunOnce` and Task Scheduler. Force-terminates persistent rootkits, removes malicious autoruns, and executes low-level `MoveFileExW` boot-time purges.

### 3. Anti-Exploit, Memory & Process Lineage Defenses
- **Windows Anti-Exploit & Core Isolation (`exploit_shield.py`):** Full management of modern Windows exploit mitigations (DEP, Mandatory/Bottom-Up/High-Entropy ASLR, CFG, SEHOP, ACG, CIG, EAF/EAF+, IAF), Attack Surface Reduction (ASR) rules, and Windows 11 Core Isolation (HVCI, RunAsPPL, Driver Blocklist, CET Shadow Stacks).
- **GhostGate™ Syscall & Stack Telemetry:** Detects advanced EDR-bypassing evasions in user-mode, including direct syscalls (SysWhispers, Hell's Gate, Halo's Gate, TartarusGate), indirect syscall gadget execution, unbacked dynamic executable memory (`MEM_PRIVATE` / `RWX`), and synthetic stack frame spoofing.
- **LineageGuard™ & ChainGuard Process Ancestry:** Tracks full process genealogical ancestry (Parent → Grandparent → Root), detects Living-off-the-Land Binaries (LOLBins) and macro weaponization chains (e.g., Office/PDF → PowerShell/Cmd/Mshta), flags unbacked socket threads, and automatically severs hostile process sockets.

### 4. Ransomware Rollback & C2 Neutralization
- **ChronoVault™ CoW Ransomware Rollback:** Predictive, zero-data-loss ransomware neutralization using an in-memory copy-on-write (CoW) pre-commit ring buffer, real-time sliding-window Shannon entropy derivative analysis ($\Delta H$), sub-millisecond process suspension (`NtSuspendProcess`), micro-rollback restoration from RAM, and an in-RAM synthetic black-hole trap.
- **BeaconEntropyShaper™ C2 Tarpit:** Mathematical detection and neutralization of covert periodic C2 beacons using Fast Fourier Transform (FFT), Power Spectral Density (PSD), and Coefficient of Variation (CV) modeling on connection inter-arrival deltas ($\Delta t$), trapping hostile C2 communication in zero-window rate-clamps.
- **AppPrint™ Network DNA Fingerprinting:** Learns the baseline behavioral network DNA of each desktop application over time to spot zero-day anomalies, supply-chain compromises, trojanized updates, and crypto-mining communication.

### 5. Active Cyber Deception: TrapNet™ & MirageNet™
Instead of merely defending against attacks, Crazy Alchemy actively deceives and entraps network intruders:
- **TrapNet™ Multi-Protocol Decoy Listeners:** Dynamically binds simulated deception honeypots across high-value attack surfaces (HTTP, FTP, Telnet, Redis, MySQL, SSH, RDP, SMB) using `SO_EXCLUSIVEADDRUSE`. Sniffs intruder payloads and automatically blacklists attacker IPs with Windows Firewall rules.
- **HoneyToken Canary Baits:** Deploys simulated high-value target files (e.g., `passwords_production_backup.xlsx`, `aws_master_keys.json`, `corporate_vpn_credentials.env`) into sensitive user directories, triggering immediate critical incident alarms on unauthorized access or encryption.
- **MirageNet™ Counter-Intelligence:**
  - **TuringHoneypot:** Interactive virtualized command shell (SSH/Telnet) that emulates Linux/Windows administration terminals without executing real host processes.
  - **CanaryPoison:** Polymorphic exfiltration tokens (AWS, Stripe, `.env`) with tracking webhooks that capture an attacker's public IP, ISP, and User-Agent when leaked.
  - **QuantumTarpit:** Procedural infinite HTTP directory maze and rate-clamping labyrinth that exhausts automated vulnerability scanners (Nikto, SQLmap, Gobuster, Nmap).

### 6. Browser, Email & Dark Web Protection
- **Cross-Browser Security Companion & Native Ad Blocker:** Manifest V3-compatible companions for **Brave**, **Google Chrome**, **Microsoft Edge**, **Opera**, **Mozilla Firefox**, and **Vivaldi** with real-time malicious URL filtering and declarative ad/tracker/cryptojacking blocking.
- **Email Client Antivirus Shield:** Dedicated protection for **Microsoft Outlook**, **Mozilla Thunderbird**, **Windows Mail / New Outlook**, **eM Client**, and **Mailbird** to intercept and neutralize malicious attachments and phishing payloads.
- **Dark Web & Data Breach Monitor:** Monitors up to 999 user email addresses against continuously updated dark web threat feeds, compromised credential dumps, and breach intelligence sources.

### 7. Adaptive Security, Service & Access Control
- **AegisChameleon™ Adaptive Profiles (`adaptive_profiles.py`):** Context-driven security postures featuring **Financial Bastion Mode** (ephemeral zero-trust hardening for banking/crypto sessions), **Ephemeral Dev-Port Leases** (timed firewall leases for developer ports), **Environmental Adversary Pressure Metric (EAPM)**, and autonomous multi-tier escalation (*Baseline → Stealth → Lockdown → Panic Fortress*).
- **Calibrated Static Security Profiles (`profiles_win.py`):** One-click posture switching across **Home (Private)**, **Public (Untrusted Hotspot)**, **Corporate (SOC 2 / ISO 27001 / NIST)**, **Gaming (Low-Latency Ultra)**, and **Maximum Security (Paranoid / HIPAA)**.
- **Multi-User Guest Lock & Admin Auth (`admin_auth.py`):** Enforces Windows Administrator credential verification whenever a Guest or non-Admin account attempts to modify settings, firewall rules, profiles, quarantine, deception decoys, or exit protection.
- **Windows Defender Coexistence (`defender_manager.py`):** Cleanly manages Windows Defender operating modes (Disabled, Passive/Limited Periodic Scanning, or Co-Active Parallel Operation with mutual exclusions).
- **Persistent Background Service (`vitorius_service.py`):** Runs under `LocalSystem` to maintain persistent firewall enforcement and real-time file system protection even before any user logs in.

---

## 💻 Technical Specifications

| Component | Technical Implementation |
| :--- | :--- |
| **GUI Framework** | PyQt6 with custom dynamic QSS stylesheet engine |
| **Target OS** | Windows 11 (21H2, 22H2, 23H2, 24H2) / Windows 10 (64-bit) |
| **Signature Engine** | SQLite3 indexed SHA-256 & MD5 hash database with Abuse.ch live sync |
| **Heuristics & Rules** | YARA v4.3+ engine with custom rule compiler |
| **Filesystem Watcher** | Multi-threaded Windows `ReadDirectoryChangesW` via `watchdog` |
| **Network Control** | Windows Filtering Platform (WFP) & `netsh advfirewall` CLI |
| **Deception Layer** | Python `socket` with `SO_EXCLUSIVEADDRUSE` & WFP rule injector |
| **Browser Bridge** | Localhost HTTP / WebSocket companion daemon with Manifest V3 |
| **Runtime Dependencies** | `PyQt6`, `psutil`, `watchdog`, `yara-python`, `pywin32` |
| **Build Dependency** | `pyinstaller>=6.0.0` (packaging only, separated from runtime) |

---

## 📥 Installation & Quick Start

### Quick 1-Click Setup (Recommended)
1. Clone or download the repository to your local drive (e.g., `D:\Crazy_Alchemy_3_0`).
2. *(Optional - For Offline/Air-gapped Setups)* Run `download_prerequisites.bat` to automatically download the official Python installer and all binary wheels into `prerequisites\`.
3. Double-click `setup.bat` (or execute `CrazyAlchemy.bat`) to install or launch the application.

### Manual Setup via Command Prompt
```powershell
# 1. Clone repository
git clone https://github.com/Vitorius-Crazy-Alchemy/Crazy-Alchemy-AV
cd Crazy-Alchemy-AV

# 2. Install runtime dependencies
pip install -r requirements.txt

# 3. Seed baseline malware signatures (if not pre-populated)
python data\signatures\seed_hashes.py

# 4. Launch Crazy Alchemy v3.1.7 LadyZi
python main_win.py
```

### Uninstallation
Run `uninstall.bat` as Administrator or launch uninstaller via Windows Control Panel / Installed Apps.

---

## 🔒 Security & Privacy Guarantee

- **Zero Cloud Data Telemetry:** Crazy Alchemy collects zero personal files, browsing histories, or user identifiers. All hash lookups, entropy analyses, and firewall decisions execute 100% locally on your machine.
- **Open-Source Transparency:** Every component—from DPAPI/HMAC-authenticated quarantine vault routines to deception decoy listeners—is fully auditable in pure Python and Win32 APIs.

---

## 📄 License & Credits

- **Author & Architect:** Vitorius
- **Edition:** Crazy Alchemy v3.1.7
- **License:** Released under the [MIT License](LICENSE).
