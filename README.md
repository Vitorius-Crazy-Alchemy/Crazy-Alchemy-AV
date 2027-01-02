# ⚡ Crazy Alchemy 27 v1.0.2 — Brain Damage GEOS
### Next-Generation Windows 11 Firewall, Threat Defense & Active Cyber Deception Suite

[![Platform](https://img.shields.io/badge/Platform-Windows%2011%20%7C%20Windows%2010%20(x64)-0078D4?style=flat&logo=windows)](https://microsoft.com/windows)
[![Python](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12-3776AB?style=flat&logo=python&logoColor=white)](https://python.org)
[![PyQt](https://img.shields.io/badge/GUI-PyQt6-41CD52?style=flat&logo=qt)](https://riverbankcomputing.com/software/pyqt)
[![YARA](https://img.shields.io/badge/Signatures-YARA%20v4.3%2B-red?style=flat)](https://virustotal.github.io/yara/)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

---

## 🌟 Executive Summary

**Crazy Alchemy 27 v1.0.2 (Brain Damage GEOS)** (architected by **Vitorius**) is an enterprise-grade endpoint security, firewall orchestration, LAN fleet management (**AlchemyMesh™**), PC maintenance & DNS hardening (**Device Options**), VPN correlation intelligence, and proactive deception defense suite engineered specifically for modern Windows 64-bit platforms (Windows 11 & Windows 10). Designed to overcome the opacity, telemetry bloat, and operational limitations of default operating system defenses, Crazy Alchemy combines the granular packet and rule controls of enterprise firewalls with **AegisMind™ AI Command Deck & Super-Learning Exploit Defense**, a **Versioned Plugin Architecture**, a multi-layered **Tri-Engine Antivirus**, **Email Client Shield**, **Cross-Browser Web Shield & AdBlock**, **Audit Enterprise Telemetry & File-Correlation Center**, **ALCHEMAP™ Gibson 3D Cyber-City Map**, **167 Forensics Live Packet & Wire Sonar Engine**, **TrapNet Active Deception Honeypots**, **HoneyToken Ransomware Canaries**, and behavioral **Process Lineage Verification**.

Whether deployed in a zero-trust enterprise environment, an untrusted public Wi-Fi hotspot, a developer workstation with local agentic AI tools, or an esports gaming station or older dual-core workstation requiring responsive low-overhead protection, Crazy Alchemy delivers complete situational awareness and autonomous threat neutralization without stalling the desktop UI.

---

## 🚀 What's New in Crazy Alchemy 27 v1.0.2 (Brain Damage GEOS)

- ⚡ **Multi-Threaded Abuse.ch Full Export Downloader & Truncation Fix ([`backend/antivirus_updater.py`](backend/antivirus_updater.py)):**
  - Replaced single-stream full export downloads with an adaptive segmented HTTP `Range` downloader (default **`32` max threads**, starting at `16` and ramping up automatically; override via `CRAZYALCHEMY_DOWNLOAD_THREADS`, `1..64`) using persistent per-thread keep-alive TLS sockets, safe cross-host `Auth-Key` stripping, and system proxy fallback.
  - Added a zero-body-byte `HEAD` check (ignoring cross-host `403`/`405`/`501` for GET-only presigned URLs), `64 KB` `Range` probe with zero wasted bytes, and instant abort/cooldown handling on daily-quota `429` responses to respect Abuse.ch's 4× file-size/UTC-day byte limit.
  - Added interval-based `completed_ranges` resume metadata (automatically migrating legacy `downloaded` `.part.meta.json` files), retries for `408`/`425`/`500`/`502`/`503`/`504` on full exports, higher `no_progress_limit` (`5`), `IncompleteRead.partial` preservation, and safe corrupt-archive cleanup during ZIP/gzip extraction.
  - Parallelized community threat feed downloads (`_sync_community_feeds_to_db`, up to **`24` threads**) feeding the single SQLite WAL writer thread, and added live `MB/s` + thread-count telemetry for both MalwareBazaar Full and ThreatFox Full exports.
- 🧹 **Release Cleanup & Version Alignment (`v1.0.2` — `Brain Damage GEOS`):** Cleared caches, temp, and log files, bumped app metadata, launcher source/manifest, installer/uninstaller, browser extension, signature DB metadata, and docs to **`1.0.2`**.

### Previous History (v1.0.1 — Brain Damage GEOS)

- 🪟 **Windows Defender Coexistence, Auto-Apply & Event Log Correlation ([`backend/defender_manager.py`](backend/defender_manager.py), [`ui/pages/settings.py`](ui/pages/settings.py), [`backend/aegismind_advisor.py`](backend/aegismind_advisor.py), [`main_win.py`](main_win.py), [`ui/app_win.py`](ui/app_win.py)):**
  - Separates desired coexistence mode from live OS state (`AMRunningMode`, `RealTimeProtectionEnabled`, `BehaviorMonitorEnabled`, `TamperProtection`, `sync_state`, and actionable guidance), replacing silent `-ErrorAction SilentlyContinue` checks with explicit `try/catch` error reporting and `Get-MpPreference` exclusion verification.
  - Fixes `-DisableBlockAtFirstSeen $false` restoration when leaving `disabled` mode, configures weekly quick scans in `passive_secondary` mode, and adds an on-demand **🔎 Quick Scan** trigger (`MpCmdRun.exe -Scan -ScanType 1` / `Start-MpScan`) plus **🔄 Verify** button in Settings.
  - Arms a lightweight registry Tamper Protection watcher that skips Event `5013`-inducing writes while Tamper Protection is ON and automatically applies + verifies `passive_secondary` or `disabled` the moment Tamper Protection is switched Off in Windows Security.
  - Polls `Microsoft-Windows-Windows Defender/Operational` read-only via `wevtutil.exe` (Event IDs `1000`–`1002`, `1116`–`1119`, `5001`, `5007`, `5013`) with a persisted `RecordId` watermark, correlating threats, remediation failures, tamper blocks, and `active_coexist` drift into `fw_logger`, **AegisMind™**, **Enterprise Audit** (`DEFENDER_THREAT` / `DEFENDER_REMEDIATION_FAILED` / `DEFENDER_TAMPER_BLOCKED` / `DEFENDER_DRIFT`), **Fleet HerdPulse**, and AegisMind Advisor (`/defender`).
- 📧🌐 **Email Scanner ↔ Browser Extension ↔ Main App Correlation ([`backend/email_shield.py`](backend/email_shield.py), [`backend/browser_shield.py`](backend/browser_shield.py), [`backend/enterprise_audit.py`](backend/enterprise_audit.py), [`data/browser_extension/`](data/browser_extension/)):**
  - Added Unicode bidirectional override (`\u202e`, etc.) & padded double-extension spoofing detection, Windows extended-path (`\\?\`) hashing fix for bidi-spoofed `.exe` attachments, expanded high-risk payload extensions (`.vhdx`, `.chm`, `.msi`, `.xll`, `.one`, macro docs, etc.), conservative HTML/SVG phishing inspection, `:Zone.Identifier` origin URL recovery, partial-download skipping, locked-file retries, and symlink-safe `os.scandir()` polling.
  - Added a persistent, safe-domain-guarded correlated threat domain store shared bidirectionally between **Email Shield**, **Browser Companion Server**, **MV3 Browser Extension** (including offline caching via `/api/adblock_rules`), **AegisMind™**, **Enterprise Audit** (`EMAIL_THREAT` / `BROWSER_THREAT`), and **Fleet HerdPulse**.
  - Fixed `check_url_threat()` to audit all candidate domains (URL host + supplied domain), added punycode homograph and ClickFix/fake-CAPTCHA heuristics, upgraded `background.js` (SPA/redirect `changeInfo.url`, dedup, subdomain whitelist, accurate `ON`/`PAU`/`OFF`/`LOC` badges), `content.js` (throttled `MutationObserver`, `WeakSet` counting across all cosmetic selectors, live toggle updates), and `popup.html`/`popup.js` (Correlated IOC & Email Shield counters).
  - Expanded MV3 Declarative Net Request rulesets: **48** malware/stealer/ClickFix/drainer domains (`malware_rules.json`), **27** cryptojacking domains (`miner_rules.json`) + expanded MAIN-world `miner_block.js`, and **109** ad, popunder, fingerprinting, and tracker domains (`rules.json`).
- 🔒 **Offline VPN Provider Intelligence & Correlation ([`backend/vpn_intel.py`](backend/vpn_intel.py)):** Recognizes 27 VPN providers offline and correlates active VPN tunnels across AegisMind™, BeaconShaper, AppPrint, AegisMind Advisor (`/vpn`), Dashboard, Tray, Monitor, and Device Options (added `backend.vpn_intel` to PyInstaller packaging in [`build/build_win.spec`](build/build_win.spec)).
- 🔁 **Persistent Secure DNS & Optimize Win 11 Settings ([`backend/device_options.py`](backend/device_options.py), [`ui/pages/device_options.py`](ui/pages/device_options.py), [`main_win.py`](main_win.py), [`service/vitorius_service.py`](service/vitorius_service.py)):** Saved Secure DNS selections (`restore_saved_secure_dns`) and Win 11 optimization tweaks (`restore_saved_win11_optimizations`, splitting `HKCU` vs `HKLM`/power/hibernation) automatically re-apply on startup/reboot until changed.
- 📐 **Device Options Resizable Tables & Full-Text Inspectors ([`ui/pages/device_options.py`](ui/pages/device_options.py)):** Upgraded **Startup Programs**, **Temp Cleaner**, and **Registry Cleaner** tables with draggable rows/columns, word wrapping, no elision, and full-text process/entry inspectors.
- 🤝 **AegisMind™ App & Process Collaboration:** Prevents Crazy Alchemy's own files, processes, child admin tools, and verified Symbiosis AI agents from appearing as threat false positives.
- 🧹 **Release Cleanup & Version Alignment (`v1.0.1` — `Brain Damage GEOS`):** Cleaned caches/temp files, bumped app metadata, launcher (`CrazyAlchemy.exe`, `build/launcher_win.cs`, `build/launcher.manifest`), installer/uninstaller, browser extension, signature DB metadata, and docs to **`1.0.1`**.

### Previous History (v1.0.0 — Brain Damage GEOS)

- 🧠 **AegisMind™ AI Intelligence, Grounding & Security Upgrades:** Continuous Beta-Binomial concept scoring, boundary-anchored PowerShell Base64 deobfuscation, class-lineage chain priors (`office->shell`, etc.), expanded LOLBin/tamper markers, RAM/SQLite consolidation consistency, strict LLM `<untrusted_telemetry_data>` framing & grounding checks, C2/lateral/tamper playbooks, and safe Security Court abort on LLM failure.
- ⚡ **NVMe/SSD Turbo Antivirus & Full-App Optimization:** Hardware storage detection (`IOCTL_STORAGE_QUERY_PROPERTY`) scaling up to 32 workers on NVMe, streaming `os.scandir()` + single-pass overlapped YARA for >16 MB files, pooled mmap SQLite hash DBs, and truncated-transfer resilience across MalwareBazaar and community mirrors.
- 🛡️ **Suite-Wide Hardening & Cleanup:** Closed IPC/pipe/plugin security gaps, rebuilt bundled `.caplugin` archives with all latest fixes, removed dead/legacy files and stale caches, and unified branding under **Crazy Alchemy 27 v1.0 (Brain Damage GEOS)** (codename retained for this and future versions).

### Previous History (v4.3.3 Symbiosis)

- 🛠️ **Device Options & DISM/SFC Reliability Fixes ([`backend/device_options.py`](backend/device_options.py), [`ui/pages/device_options.py`](ui/pages/device_options.py)):**
  - **Fixed UTF-16LE Chinese/CJK Mojibake in `sfc.exe` Output:** Replaced raw byte `readline()` splitting with unbuffered chunked streaming (`bufsize=0`) and `codecs.getincrementaldecoder("utf-16-le" / "utf-16-be")` so un-BOMmed UTF-16LE output is never byte-shifted across lines.
  - **Forced English Output for DISM & OEM Code Page Fallback:** Added `/English` to all four `DISM.exe` servicing commands (`CheckHealth`, `ScanHealth`, `RestoreHealth`, `StartComponentCleanup`), switched `_run_hidden` / streaming fallback to the Windows OEM code page (`GetOEMCP()`), and added UTF-8 console encoding for PowerShell helpers.
  - **Immediate Stop/Cancel, Admin Pre-Checks & Output Polish:** Added a watchdog thread to terminate full process trees on cancel, pre-checked `is_admin()` with clear exit-code explanations (`0`, `3010`, `740`, HRESULT hex), switched `txt_repair_out` / `txt_logs_out` / `txt_net_out` to literal plain-text insertion (no HTML swallowing of `<...>`), resolved `Sysnative` for 32-bit hosts, used `SystemDrive` instead of hardcoded `C:`, switched `ssd_trim` to safe HDD analysis vs SSD `-ReTrim`, updated `netsh dnsclient` commands, and used a language-independent `powercfg /list` GUID regex.
- 🛡️ **Security Profiles Hardening & Fixes ([`backend/core_win.py`](backend/core_win.py), [`backend/profiles_win.py`](backend/profiles_win.py), [`data/default_config_win.json`](data/default_config_win.json), [`backend/adaptive_profiles.py`](backend/adaptive_profiles.py), [`ui/app_win.py`](ui/app_win.py), [`ui/pages/profiles.py`](ui/pages/profiles.py)):**
  - **Scoped `Loopback` Service to `127.0.0.1,::1`:** Fixed a critical bug where `Maximum Security` (and Financial Bastion Mode) created wide-open ANY/ANY Allow rules with no remote IP filter. Added canonicalized `remote_ip` diffing to COM and `netsh` fallback so existing rules are automatically replaced.
  - **Fixed Outbound Direction for Built-in `allowed_ports`:** Updated `Corporate` and `Maximum Security` built-in `allowed_ports` to explicit `direction: "out"` with idempotent migration for existing `config.json` files, preserved `port/protocol/direction` in the Edit dialog, and expanded `port/any` entries into separate `TCP` and `UDP` rules.
  - **Adaptive Engine, Validation & UI Fixes:** Fixed `add_port_rule` to use `remoteport=` for outbound rules, validated `Dev-Port Lease` port/protocol, preserved manual profile switches when disengaging Financial Bastion, added `skip_auth` to eliminate double password prompts on active profile Edit/Import/Reset, re-applied imported active profiles immediately, and surfaced failures for Financial Bastion and lease revocation.
- 🔍 **Audit Enterprise & Telemetry Shield Fixes ([`backend/enterprise_audit.py`](backend/enterprise_audit.py), [`backend/telemetry_shield.py`](backend/telemetry_shield.py), [`ui/pages/audit_enterprise.py`](ui/pages/audit_enterprise.py)):**
  - **Containment Seal & CSV Safety:** Prevented `contain_incident()` from marking failed actions as `CONTAINED`, escaped all CSV dossier sections (`IP_HISTORY`, `FILE_ACCESS`, `INCIDENT`) against formula injection, and fixed doubled CRLF newlines.
  - **Watchlist, Multi-Profile Browser & Dedup Fixes:** Preserved `CRITICAL` custom watchlist sensitivity, added multi-profile Chromium credential detection (`Profile 1`, `Profile 2`, etc.), ensured `honeytoken`/`chronovault`/`aegismind` alerts bypass 30s handle dedup, avoided setting `telemetry_harden_windows_os=True` on failed registry writes, and added `KEY_WOW64_64KEY` to `HKLM` telemetry audit reads.
- 🧠 **AegisMind™ Collected Knowledge Export & Import ([`backend/aegismind_brain.py`](backend/aegismind_brain.py), [`backend/aegismind.py`](backend/aegismind.py), [`ui/pages/aegismind.py`](ui/pages/aegismind.py), [`ui/pages/settings.py`](ui/pages/settings.py)):**
  - Added **📤 Export Knowledge** and **📥 Import Knowledge** buttons in both **AegisMind → Brain & Memory** and **Settings → AegisMind Options**.
  - Exports/imports a SHA-256 verified JSON bundle (`crazyalchemy.aegismind.knowledge.v1`) containing all Bayesian concepts, Welford DNA profiles, episodic memory, causal Markov transitions, RL action outcomes, brain counters, and persistent safe baselines, with idempotent **Merge (Recommended)** and **Replace** modes.
- 🏷️ **Release Alignment (`v4.3.3 Symbiosis`):** Bumped app metadata, launcher source/manifest, browser extension (`manifest.json`, `popup.html`), Inno Setup installer, uninstall cleanup markers (retaining `4.3.2` and earlier), and docs to `4.3.3`.

<details>
<summary>📋 Earlier Highlights from v4.3.2, v4.3.1, v4.3.0, v4.2.4, v4.2.3, v4.2.2, v4.2.1 & v4.2.0 Symbiosis</summary>

### Version 4.3.2 Symbiosis


- 🏙️ **ALCHEMAP™ Gibson 3D Map Clickability, Highlight & Deep Forensics Overhaul ([`backend/cyber_map_engine.py`](backend/cyber_map_engine.py), [`ui/pages/cyber_map.py`](ui/pages/cyber_map.py)):**
  - **Fixed Unclickable Buildings & Services:** Resolved a hit-buffer bug where `_draw_skyscraper` and `_draw_pyramid_tower` appended geometry to `_dynamic_hit_nodes` instead of `_hit_nodes`, causing `paintEvent` to cache an empty list and wipe building/service/process/remote-host hit boxes every frame. Static buildings now persist reliably across cached frames, `_pick_node_at` sorts front-to-back by `z_cam`, click tolerance is bumped to `6px`, and floating HUD label pills are directly clickable.
  - **Fixed Exposed-Port Flagging:** Fixed `proc_exposed_ports` comparing `(port, proto)` tuples against an `int` set so exposed admin/database listeners (e.g., SMB `445`, RDP `3389`) now flag accurately on process skyscrapers and inside the `EXPOSED` traffic lens.
  - **Upgraded 3D Selection & Peer Highlight:** Fixed `_draw_target_reticle` to render luminous colored brackets with an outer glow and crisp white inner ticks (instead of plain white lines), brightened selected skyscraper glass fill and rim borders, added an animated pulsing ground `selected_ring` (and pulsing ring for orbital nodes), dashed green `peer_ring` markers on directly connected peers, and guaranteed emerald-bordered label pills for selected/hovered targets.
  - **New Live Offline Deep Forensics Dossier (`📋 Dossier` | `📂 PIDs & Files` | `🔌 Services`):** Added async background inspection (`inspect_process_deep`, `inspect_node_deep`, `inspect_edge_deep`) with zero external network queries. Selecting any IP, building, service pod, process, decoy, citadel, or conduit reveals connected PIDs, user account, parent ancestry chain, uptime, CPU/RAM/threads/handles/disk I/O, command line, working directory, binary trust/staging status, cached SHA-256, sensitivity-classified **Open Files** (double-click to reveal in Explorer, right-click to copy/kill/GhostGate audit), **Loaded DLLs / Modules**, live PID sockets, historical **EnterpriseAudit** file accesses, and a sortable **Services & Ports** jump table — plus `🔄 Live` rescan and `📋 Copy` full dossier export.
  - **Enriched Remote Host & Edge Metadata:** Snapshots now attach live `pids`, `live_programs`, `exe_paths`, and `service_ports` directly to remote host nodes, edge inspector shows friendly node labels alongside internal IDs, and hover tooltips preview active services, apps, and connected PIDs.
- 🏷️ **Release Alignment (`v4.3.2 Symbiosis`):** Bumped release metadata, native launcher (`CrazyAlchemy.exe`, `build/launcher_win.cs`, `build/launcher.manifest`), browser extension (`manifest.json`, `popup.html`), Inno Setup installer, uninstall cleanup markers (retaining `4.3.1` and earlier), `requirements.txt`, signature DB metadata, and docs to `4.3.2`.


### Version 4.3.1 Symbiosis

- 🩹 **Hotfix — Update Self-Quarantine & Startup Crash Prevention ([`backend/antivirus.py`](backend/antivirus.py), [`backend/updater.py`](backend/updater.py)):**
  - Replaced the two remaining literal `b"vssadmin.exe delete shadows"` checks in `backend/antivirus.py` with the import-time reversed marker `_VSS_EXE_SHADOW_PREFIX` so prior versions' Real-Time Shield cannot quarantine `backend/antivirus.py` from an unpacked update package on Desktop/Downloads.
  - Hardened `verify_deployed_code_modules()` in `backend/updater.py` to validate unconditional local module imports against `source_dir` (preventing missing/quarantined source files from silently leaving older incompatible modules behind) and verify SHA-256 byte-for-byte parity between `source_dir` and `target_dir` after deployment.
  - Bumped release metadata, native launcher (`CrazyAlchemy.exe`, `build/launcher_win.cs`, `build/launcher.manifest`), browser extension (`manifest.json`, `popup.html`), Inno Setup installer, uninstall cleanup markers (retaining `4.3.0` and earlier), and docs to `4.3.1`.

### Version 4.3.0 Symbiosis

- 🧬 **Antivirus Downloaded-Hash & Archive Correlation ([`backend/antivirus.py`](backend/antivirus.py), [`backend/antivirus_updater.py`](backend/antivirus_updater.py), [`backend/offline_scanner.py`](backend/offline_scanner.py), [`backend/realtime_shield.py`](backend/realtime_shield.py), [`backend/paths.py`](backend/paths.py), [`backend/fleet/sync_adapters.py`](backend/fleet/sync_adapters.py), [`main_win.py`](main_win.py)):**
  - **MD5 & SHA-1 Hash Correlation Fixes:** Fixed `lookup_hash()` excluding records with a populated 64-char `hash_sha256` during local MD5 lookups, prioritized curated feeds (`MalwareBazaar`, `ThreatFox`, `URLhaus`, `CORE`, `Fleet`) over generic mirror rows, and added end-to-end 40-char SHA-1 feed ingestion (`hash_sha1` column, `idx_sig_sha1` index, MalwareBazaar CSV/API `sha1_hash`, and `sources/*.sha1.txt` mirrors).
  - **ZIP Inner-Payload & Mark-of-the-Web (`Zone.Identifier`) Scanning:** Added bounded, in-memory `.zip` member hash & YARA inspection (`_scan_zip_archive_members`) for executable/script/macro-doc entries, plus NTFS `Zone.Identifier` (`ZoneId >= 3`) download-origin annotation and `malware_domains.db` correlation for unsigned internet downloads.
  - **Live Cache Invalidation & Sibling DB Adoption:** Added `invalidate_hash_db_cache()` and `signature_generation` tracking across `SignatureUpdater`, `OfflineScanManager`, Fleet `apply_hashes_bundle()`, `FleetServerHub.add_custom_hash_and_publish()`, `AntivirusPage`, and `AegisMindEngine._cached_av_scan`. Upgraded `ensure_seeded_data()` sibling DB adoption (with `PRAGMA quick_check` and WAL/SHM sidecar cleanup) and added read-only sibling fallback lookup across standard runtime stores.
  - **Downloads Resolution, Partial-Download Deferral & HerdPulse IOC Fix:** Shared Windows Shell `Downloads` folder resolution (`{374DE290-123F-4565-9164-39C4925E467B}`), skipped incomplete browser staging files (`.crdownload`, `.part`, `.opdownload`, `.partial`, `.download`) until rename completion, and fixed `_on_realtime_shield_threat` in `main_win.py` to read `ThreatDetection.hash_sha256` (with `hash_md5` fallback) so HerdPulse fleet IOC correlation fires properly.
- 🧠 **AegisMind™ AI Brain & Security-Expert Upgrades ([`backend/aegismind_brain.py`](backend/aegismind_brain.py), [`backend/aegismind.py`](backend/aegismind.py), [`backend/aegismind_advisor.py`](backend/aegismind_advisor.py), [`backend/aegismind_agent.py`](backend/aegismind_agent.py), [`ui/pages/aegismind.py`](ui/pages/aegismind.py)):**
  - Improved episodic recall persistence, Train Safe SQLite override deletion, Beta-smoothed priors, chain priors, multi-action bandit scoring, CLI Base64/caret deobfuscation, Python AST inspection, MITRE mapping, `/whatif` & `/triage` grounding, and GUI-thread ReAct tool execution.
- 🌆 **ALCHEMAP™ Gibson 3D Cyber-City Map Security & Stability Fixes ([`backend/cyber_map_engine.py`](backend/cyber_map_engine.py), [`ui/pages/cyber_map.py`](ui/pages/cyber_map.py)):**
  - Hardened CGNAT / IPv6 `_subnet_prefix`, DNS entropy & beacon parsing, blast-radius hub isolation, full telemetry fusion (Exfil, Fleet, HerdPulse, Symbiosis, DNS Tunnel, Plaintext, Watchlist, TelemetryShield), and fixed `_cached_hit_nodes` leaks with expanded security controls.
- 🔒 **Suite-Wide Security & Reliability Fixes:**
  - Hardened Fleet/Gateway HMAC (`NaN`/`inf` + ReplayCache poisoning prevention), atomic token handling and tamper-evident `LedgerLog`, `apply_exclusions_bundle` hashless guard, Symbiosis `NaN` clamping & `CO_PILOT` verdict binding, `ExploitShield` ASR GUID injection rejection, `BrowserShield` spoofed-domain blocking, `BeaconEntropyShaper` expiry, `Profiles` CSV/factory-reset ordering, `AdaptiveProfiles` lease validation, and `Antivirus` memory scan safety.
- 🏷️ **Release Alignment (`v4.3.0 Symbiosis`):** Bumped app metadata, launcher manifest/source (`build/launcher_win.cs`, `build/launcher.manifest`), Web Shield extension (`manifest.json`, `popup.html`), Inno Setup installer, uninstall markers (preserving `4.2.4` and earlier cleanup entries), `requirements.txt`, `backend/fleet/client.py`, signature DB metadata, and documentation to `4.3.0`.

### Version 4.2.4 Symbiosis

- 🛠️ **New `🛠️ Device Options` PC Maintenance & Hardening Suite ([`backend/device_options.py`](backend/device_options.py), [`ui/pages/device_options.py`](ui/pages/device_options.py), [`backend/network_safeguards.py`](backend/network_safeguards.py)):**
  - Added a dedicated 7-tab **Device Options** view in the left sidebar (with lazy loading and PyInstaller bundling in [`build/build_win.spec`](build/build_win.spec)): **Temp Cleaner** (10 junk/cache categories), **Optimize Win 11** (10 reversible performance/privacy tweaks, Power Plan selector & Hibernation toggle), **Registry Cleaner** (conservative stale-key scan with automatic `.reg` backup & restore), **Secure DNS (DoH/DoT)**, **Windows Logs** (`wevtutil` clear all / selected Event Logs), **DISM & Repair** (streaming DISM, SFC, CHKDSK, SMART health & SSD TRIM), and **PC Maintenance** (Startup Programs Manager, Network Stack Repair & Reset, Pending Reboot check, System Restore Point creator, Icon Cache rebuild, Battery Report & live System Health snapshot).
  - **13 Secure DNS Presets with Descriptions, DoH/DoT & Benchmarking:** Includes **Cloudflare** (`1.1.1.1`, `1.1.1.2`, `1.1.1.3`), **Quad9** (`9.9.9.9`, `9.9.9.10`), **Google** (`8.8.8.8`), **Control D** (`p0`, `p1`, `p2`, `family`), **OpenDNS** (`Home`, `FamilyShield`), and **Comodo Secure DNS** (`8.26.56.26` / `8.20.247.20`, IPv4 UDP/TCP 53 only), plus native Windows 11 DNS-over-HTTPS (`Add/Set-DnsClientDohServerAddress`) and DNS-over-TLS (`netsh dns add/set encryption` / `global dot=yes`) configuration and live latency testing. Updated `PUBLIC_DNS_RESOLVERS` in [`backend/network_safeguards.py`](backend/network_safeguards.py) so firewall safeguards recognize all new resolver IPs.
- 🛡️ **Malware Scan Stability & Crash Fixes ([`backend/antivirus.py`](backend/antivirus.py), [`backend/ghostgate.py`](backend/ghostgate.py), [`backend/lineage_guard.py`](backend/lineage_guard.py), [`backend/aegismind.py`](backend/aegismind.py), [`backend/email_shield.py`](backend/email_shield.py), [`ui/pages/antivirus.py`](ui/pages/antivirus.py), [`ui/taskbar_win.py`](ui/taskbar_win.py), [`ui/app_win.py`](ui/app_win.py)):**
  - Fixed Win32 catalog handle corruption/leaks in `_verify_windows_catalog`, double-close risk in `_open_read_shared`, missing `argtypes`/`restype` on DPAPI (`CryptProtectData`, `CryptUnprotectData`, `LocalFree`) and `CloseHandle`, `Wow64SuspendThread`/`Wow64GetThreadContext` prototypes, and `VirtualQueryEx` `c_void_p` parameter alignment across antivirus, GhostGate, LineageGuard, and AegisMind memory scanners.
  - Added YARA locking (`_yara_lock`), explicit scan timeouts, large-file concurrency throttling (`Semaphore(2)`), overlapping 8 MB chunk streaming for files over 50 MB, `MemoryError` resilience, per-scan thread-local SQLite connection pools, symlink/NTFS junction skipping, and Python self-process command-line detection in `is_antivirus_process`.
  - Replaced unbounded thread spawning in `EmailAttachmentHandler` with a bounded `ThreadPoolExecutor(max_workers=4)`, added scan re-entry guards (`_scan_in_progress`), coalesced quarantine table refreshes (150 ms), and deduplicated taskbar COM progress updates while preserving `TBPF_ERROR`.
- 🏷️ **Release Alignment (`v4.2.4 Symbiosis`):** Bumped app metadata, launcher manifest/binary (`CrazyAlchemy.exe`), Web Shield extension (`manifest.json` & `popup.html`), Inno Setup installer, uninstall markers (preserving prior `4.2.3`/`4.2.2` cleanup entries), `requirements.txt`, `backend/fleet/client.py`, signature DB metadata, and documentation to `4.2.4`.

### Version 4.2.3 Symbiosis

- ⚡ **Symbiosis Speed & SQLite Optimization ([`backend/symbiosis.py`](backend/symbiosis.py)):**
  - Replaced per-call SQLite open/close + 3 `PRAGMA` cycles with a persistent WAL connection + `PRAGMA data_version` cross-process sync, cutting `get_state_snapshot()` from 19 connects down to a single read transaction (`~0.03 ms`/snapshot) and making `is_trusted_agent_pid()` pure O(1) RAM.
  - Added `mark_agent_offline()` / `mark_agents_offline_for_pid()` and suppressed duplicate `agent_registered` event spam.
- 🔄 **Automatic Bundled First-Party Plugin Upgrades ([`backend/plugins.py`](backend/plugins.py), [`backend/updater.py`](backend/updater.py), [`main_win.py`](main_win.py)):**
  - Added `sync_bundled_first_party_plugins()` to upgrade already-installed `com.crazyalchemy.*` plugins when a newer `.caplugin` ships while preserving enabled state, config, and `_data/` secrets/PKI.
  - Added `"plugins"` to `CODE_COPY_ITEMS` so `update.bat` ships the latest bundled `.caplugin` packages.
- 🤖 **Direct AI Swarm ↔ Symbiosis Link (`v1.1.2`):**
  - `com.crazyalchemy.ai-swarm-launcher` v1.1.2 directly registers & heartbeats managed swarms (and cmdline-verified external swarms) with `SymbiosisHub`, marks them `OFFLINE` on stop/exit, skips invisible/unchanged UI redraws, and surfaces `LEGACY_V1` / `AUTH_ERROR`.
  - `com.crazyalchemy.ollama-agent-gateway` v1.1.2 caches Ollama `health()`/`list_models()`/`get_running_models()`, prefers already-loaded `<= 16B` VRAM models, enforces `think=False` + `num_ctx=8192` + `keep_alive="15m"` across every chat/court step, and exposes `version`/`symbiosis_api` in `/v1/health`.
- 💬 **AegisMind™ Advisor Recognition & Async UI ([`backend/aegismind_advisor.py`](backend/aegismind_advisor.py), [`backend/aegismind_agent.py`](backend/aegismind_agent.py), [`ui/pages/aegismind.py`](ui/pages/aegismind.py)):**
  - Added `/agents`, `/swarm`, `/plugins` and word-boundary natural-language handlers for running agents, swarm, Symbiosis, plugins, gateway, missions, verdicts, receipts, autonomy, firewall, antivirus/DarkWeb, Ollama/models, recent events, and concept explanations.
  - Fixed `"hi"`/`"ok"`/`"hey"`/`"ai"`/`"hunt "` substring misfires, enriched LLM context with live Symbiosis agents & plugin states, and moved Ollama Discover/Test off the Qt UI thread.

### Version 4.2.2 Symbiosis

- 🔐 **AI Swarm Launcher Token Validation & Live Symbiosis Probe (`plugins/crazyalchemy_ai_launcher/` v1.1.1 & `CA_AI` v1.2.1):**
  - Normalizes pasted Bearer tokens (strips whitespace, accidental quotes, trailing commas, and leading `Bearer `) and rejects `k_...` Key IDs or truncated values before saving.
  - Adds `probe_gateway_auth()` (single-shot on HTTP `404`/`429`, deduplicates identical read/admin tokens) and a terminal `probe` command; **Verify Integrity Now** now checks live gateway auth and immediately distinguishes `401 invalid_or_revoked_token` from `404 LEGACY_V1` (outdated gateway plugin) and `429` temp bans.
  - Updates the launcher status strip to surface `AUTH_ERROR`, `LEGACY_V1`, `RATE_LIMITED`, and `OFFLINE` with actionable hints.
- 🤖 **Swarm Registration & Ban-Prevention Hardening (`CrazyAlchemyAI/agents/swarm.py`, `ca_client.py`):**
  - Checks HTTP status on every `/v1/symbiosis/register` and `/v1/symbiosis/heartbeat` call, stops immediately on `401`/`403`/`404`/`429`/`0`, auto-re-registers on `404 agent_not_registered`, and skips shutdown heartbeats when Symbiosis is not connected so failed auth never trips the gateway's 8-failure temp ban.
  - Stops overwriting `AUTH_ERROR`/`RATE_LIMITED` with `OFFLINE`, adds explicit startup `AUTH_ERROR` guidance, and backs off polling on `401`/`403`.
- 🏷️ **Release Alignment (`v4.2.2 Symbiosis`):** Bumped app metadata, launcher manifest/binary (`CrazyAlchemy.exe`), Web Shield extension, Inno Setup installer, uninstall markers, signature DB metadata, and repackaged `.caplugin` archives to `4.2.2`.

### Version 4.2.1 Symbiosis

- 🛠️ **Symbiosis Reliability & Security Fixes ([`backend/symbiosis.py`](backend/symbiosis.py), [`backend/aegismind.py`](backend/aegismind.py), [`backend/aegismind_advisor.py`](backend/aegismind_advisor.py), [`ui/pages/aegismind.py`](ui/pages/aegismind.py)):**
  - Fixed `plugins/ollama_agent_gateway/server.py` (v1.1.1) dropping `think=False` on `/api/chat`, which caused thinking models (`qwen3.5:4b`, `gemma4`, `qwen3.8`) to burn token budgets and return empty replies.
  - Fixed `CO_PILOT` verdict-decision matching so `RELEASE_AND_TRAIN_SAFE`/`WATCH_AND_TRAP` verdicts can never authorize `contain_cluster`/`block_ip`.
  - Fixed rollback `_undo` handlers silently returning `True` on failure; fixed `AgentBridge.execute_tool` recording `APPLIED` on failed mutations; linked `verdict_id` back to `receipt_id` & `executed_action`; fixed `posture_score=0` handling.
  - Fixed `list_agents()` opening N SQLite connections per refresh, throttled `blackboard_list()` TTL pruning & `expire_stale_leases()`, enforced autonomy lease expiration, reset stale `create_time` on PID change in `heartbeat()`, added read-only `lookup_agent_by_pid()`, fixed `wait_events()` stale `since_seq` hang, wired `on_symbiosis_mission` callback in `main_win.py`, and hardened hard-critical trust revocation + Court UI error handling.
- 🧩 **New Plugin Tool — CrazyAlchemyAI Swarm Launcher ([`plugins/crazyalchemy_ai_launcher/`](plugins/crazyalchemy_ai_launcher/)):**
  - Manage `CrazyAlchemyAI` directly inside **Plugins** with a **folder picker** (store inside or next to the app), **auto-start on app launch**, **DPAPI-protected key/token/HMAC pasting**, **CA cert SHA-256 pinning**, **folder SHA-256 file integrity verification**, and live `swarm.log` telemetry.
- 🏷️ **Release Alignment (`v4.2.1 Symbiosis`):** Clean copy built with updated metadata, compiled `CrazyAlchemy.exe`, and repackaged `.caplugin` archives.

### Version 4.2.0 Symbiosis

- ⚡ **Alchemy Symbiosis™ Dual-Sovereign AI Control Plane ([`backend/symbiosis.py`](backend/symbiosis.py), [`ui/pages/aegismind.py`](ui/pages/aegismind.py))**:
  - **Bidirectional Autonomous Control:** Crazy Alchemy and local/external Ollama AI agent swarms operate as dual-sovereign partners under five selectable modes (`ADVISORY`, `CO_PILOT`, `DUAL_AUTONOMOUS`, `SWARM_LEAD`, and instant kill-switch `AEGIS_OVERRIDE`), backed by SQLite WAL (`symbiosis.db`).
  - **Reverse Mission Dispatch:** AegisMind™ autonomously posts deduplicated missions (`INVESTIGATE_CLUSTER`, `TRAP_ATTRIBUTION`, `POST_CONTAIN_AUDIT`, `HUNT_ANOMALY`) waking long-polling AI swarms in milliseconds.
  - **Symbiotic Immune-Identity (Zero Self-Attack):** Registered AI agents attest PID + `create_time` + heartbeats so pure cadence/burst signals never cause false-positive self-containment — while any hard-critical/deception signal immediately revokes trust and restores full hostile enforcement.
  - **Digital Twin Action Receipts & Rollback Stack:** Every autonomous mutation logs pre/post state, posture delta, and a deterministic undo spec for 1-click or automatic regression rollback.
  - **New `⚡ Symbiosis AI` Command Deck Tab:** Live view and controls for Autonomy Mode, Registered Agents, Missions, Adversarial Court Verdicts, Digital Twin Receipts, and one-click `AEGIS OVERRIDE`.
- ⚖️ **Adversarial Dual-Brain Security Court & Ollama 0.40+ Upgrade ([`plugins/ollama_agent_gateway/`](plugins/ollama_agent_gateway/), [`backend/aegismind_agent.py`](backend/aegismind_agent.py), [`backend/aegismind_advisor.py`](backend/aegismind_advisor.py))**:
  - **Prosecutor + Defender + Judge Debate:** Grounds autonomous containment/release decisions in real AegisMind counterfactual (`whatif_cluster`) signal ablation and sibling-agent identity checks.
  - **Thinking-Model Fix (`gemma4`, `qwen3.5`, `qwen3.8`):** Cleanly strips/extracts `message.thinking` & `<think>` tags and performs a `think=False` synthesis fallback so tool calls never return `(empty reply)`.
  - **36 Gateway Tools & Tiered Model Routing:** Expands the Encrypted Ollama Agent Gateway to **v1.1.0** with 36 tools (19 read + 17 admin), `/v1/models/tiers`, `/v1/events/wait`, full 12 KB tool outputs, and `/v1/symbiosis/*` endpoints.
  - **In-App Discovery & Slash Commands:** Upgraded **AI Brain** config dialog with live Ollama model discovery + `Deep/Fast/Court` tier dropdowns, plus `/symbiosis`, `/autonomy`, `/court`, `/missions`, `/receipts`, and `/rollback`.
- 🏷️ **Release Alignment (`v4.2.0 Symbiosis`):** Updated application metadata, native launcher manifest/source, Manifest V3 Web Shield extension, Inno Setup installer, uninstall markers, documentation, and baseline signature DB metadata to `4.2.0` (`Symbiosis`).

</details>

<details>
<summary>📋 Earlier Highlights from v4.1.0 BrainDamage</summary>


- 🌐 **`AlchemyMesh™` Zero-Broker LAN Fleet Control Plane ([`backend/fleet/`](backend/fleet/), [`ui/pages/fleet.py`](ui/pages/fleet.py))**:
  - **One Codebase, Three Roles (`Standalone` / `Server Hub` / `Client Agent`):** Deploy Crazy Alchemy locally as `standalone` (default, zero LAN listeners), as a **`server`** hub managing LAN endpoints (and running locally too), or as a **`client`** agent connected outbound to your Server Hub — switchable during install or later in **LAN Fleet** (`authorize_admin_change()` gated).
  - **Merkle-Lane Content-Addressed Store (`CA-CAS`, [`backend/fleet/merkle.py`](backend/fleet/merkle.py)):** Splits AV hash DBs (`malware_hashes.db`), malicious domains (`malware_domains.db`), YARA bundles (`*.yar`/`*.yara`), and `restored_exclusions` into immutable 64 KB SHA-256 chunks indexed by a signed binary Merkle tree — heartbeats transfer **0 bytes** when roots match, and Clients proxy Abuse.ch updates through the Server (preserving the **4×/day full-export quota** across the entire LAN, with configurable 48h offline fallback).
  - **`WhisperPair™` Discovery & SAS Pairing ([`backend/fleet/discovery.py`](backend/fleet/discovery.py), [`backend/fleet/crypto.py`](backend/fleet/crypto.py)):** TTL=1 UDP multicast LAN beacon (`239.255.77.84:49401`, public metadata only — never secrets), single-use/counted enrollment tokens, and matching Short Authentication String (`WORD-WORD-NN`) verification to prevent rogue-server spoofing.
  - **`LanRelay™` Peer-Assisted Signature Fan-Out ([`backend/fleet/relay.py`](backend/fleet/relay.py)):** Short-lived Server-signed swarm tickets let synced LAN Clients serve verified 64 KB signature chunks to sibling Clients; every chunk is SHA-256 verified against the Server-signed Merkle root before merging.
  - **`Deadman Rollback™` & `CanaryGate™` ([`backend/fleet/client.py`](backend/fleet/client.py), [`backend/fleet/policy.py`](backend/fleet/policy.py)):** Remote firewall/profile/policy edits execute inside atomic transactions that automatically roll back if the Client loses Server check-in ACK after applying the change; staged canary rollouts halt automatically if health regressions occur.
  - **`HerdPulse™` Collective Threat Inoculation ([`backend/fleet/herdpulse.py`](backend/fleet/herdpulse.py)):** Correlates client-reported hashes, domains, and public TrapNet intruder IPs (refusing LAN/loopback IPs) across the fleet for 1-click inoculation (or optional Auto-Inoculate).
  - **`LedgerLog™` Tamper-Evident Fleet Logs ([`backend/fleet/server_db.py`](backend/fleet/server_db.py), [`ui/pages/logs.py`](ui/pages/logs.py)):** Ships `security_events.jsonl` with monotonic `seq` + rolling SHA-256 chain hashes into unified `fleet_logs.db`; flags sequence gaps or forged digests immediately, adds a Server-only `Local PC | All Fleet Nodes | Client` selector in **Event Log**, and renders a lightweight **Fleet Constellation** overlay on the **Gibson 3D Map** ([`ui/pages/cyber_map.py`](ui/pages/cyber_map.py)).
  - **Dual Non-Downgrading Crypto Backends:** Automatic **X.509 mTLS + Ed25519** signing when `cryptography>=42.0.0` is installed (added to `requirements.txt` and installer prerequisites), with an honest loopback-restricted `hmac-sha256` + anti-replay fallback when `cryptography` is absent.
- 💿 **Installer Role Selection & Service Integration ([`build/setup_win.py`](build/setup_win.py), [`build/installer.iss`](build/installer.iss), [`service/vitorius_service.py`](service/vitorius_service.py))**:
  - **Interactive & Silent Role Setup:** Choose **Standalone**, **Server Hub**, or **Client Agent** in both the Python/EXE installer (`--role`, `--fleet-port`, `--server-host`, `--enroll-token`, `--enroll-token-file`, `--node-name`, `--managed-lock`, `--no-discovery`, `--no-lan-relay`) and Inno Setup wizard pages (token transferred via shredded temp file).
  - **LAN-Only Firewall & Upgrade Safety:** Auto-provisions `CrazyAlchemy_FleetServer_TCP`, `CrazyAlchemy_WhisperPair_UDP`, and `CrazyAlchemy_LanRelay_TCP` strictly on `profile=private,domain` + `remoteip=LocalSubnet`, preserves `data\fleet` across upgrades, cleans rules on uninstall, and guards fleet identity on factory reset unless explicitly requested.
  - **Background Service Hosting:** Hosts `FleetServerHub` or `FleetClientAgent` inside `CoreServiceDaemon` when the Windows service is active (with `FLEET_STATUS`, `FLEET_SYNC_NOW`, and `FLEET_PUBLISH_AV` Named Pipe actions), or seamlessly in-process otherwise.
- 🏷️ **Release Alignment (`v4.1.0 BrainDamage`):** Updated application metadata, `CrazyAlchemy.exe` native launcher resources, Manifest V3 Web Shield extension, Inno Setup installer, uninstall markers, documentation, and baseline signature DB metadata to `4.1.0` (`BrainDamage`).

</details>

<details>
<summary>📋 Earlier Highlights from v4.0.2 BrainDamage</summary>

- 🔄 **Resumable Abuse.ch Full Exports & `Truncated transfer` Fix ([`backend/antivirus_updater.py`](backend/antivirus_updater.py))**:
  - **Validator-Safe HTTP `Range` + `If-Range` Resume:** Enabled up to 32 progress-making resume hops on `MalwareBazaar` and `ThreatFox` full exports (`full.csv.zip`), requiring `Content-Encoding` in `("", "identity")` (fixing the bug where `Content-Encoding: identity` disabled resume), `Accept-Ranges: bytes`, strong `ETag` (falling back to `Last-Modified` for weak `W/` ETags), and validated `Content-Range: bytes <start>-<end>/<total>` headers so hourly archive rotations never splice corrupt bytes.
  - **Rotation, Corruption & Quota Safety:** Resets cleanly on HTTP `200` (`If-Range` rotation) or `Content-Range` total mismatch, rejects mismatched `Content-Range` start offsets, discards corrupt ZIPs immediately (stopping after 1 attempt on full exports to protect Abuse.ch's daily quota), and keeps transfers in-process via `urllib` so `Auth-Key` values are never exposed on external CLI command lines.
  - **Disk-Backed Partial Cache & Live MB Progress:** Persists interrupted full exports to `.part` + `.part.meta.json` (storing only a SHA-256 `url_hash`, validators, and byte offset — never the Auth-Key), flushes every 8 MB and on interruption/HTTP `429`, reuses completed cached ZIPs without re-fetching, cleans up partial files on completion, raises the full-export timeout floor to `90s`, and emits live MB download/resume progress callbacks.
- 🛡️ **`WinError 10013` Diagnostics & Threat-Feed Self-Block Protection ([`backend/antivirus_updater.py`](backend/antivirus_updater.py), [`main_win.py`](main_win.py), [`ui/pages/cyber_map.py`](ui/pages/cyber_map.py))**:
  - **Actionable Firewall/Socket Diagnostics:** Added `THREAT_FEED_HOSTNAMES`, `is_socket_permission_error()`, `match_threat_feed_host_for_ip()` (bounded 2s DNS lookup with TTL cache that does not poison on offline failures), and `format_network_error()` (wired with optional `fw_core=fw_core` from `main_win.py`) to report exact blocked host/IPs, `VitoriusFW_Block_IP_<ip>_OUT` rule hints, and active proxies — immediately halting useless retries and skipping redundant `mb-api.abuse.ch` fallback calls on `WinError 10013` / `WSAEACCES` / `errno=10013`.
  - **Gibson 3D Map Self-Block Guard:** Added a `QMessageBox.warning` confirmation (defaulting to `No`) in `_action_block_ip()` before blocking any IP/CIDR that resolves to Crazy Alchemy's own Abuse.ch / GitHub threat-feed endpoints.
- 🏷️ **Release Alignment (`v4.0.2 BrainDamage`):** Updated application metadata, `CrazyAlchemy.exe` native launcher resources, Manifest V3 Web Shield extension, Inno Setup installer, uninstall markers, documentation, and baseline signature DB metadata to `4.0.2` (`BrainDamage`).

</details>

<details>
<summary>📋 Earlier Highlights from v4.0.1 BrainDamage</summary>

- 🧠 **AegisMind™ Self-Detection & Packaging Fix ([`ui/pages/aegismind.py`](ui/pages/aegismind.py), [`backend/aegismind_agent.py`](backend/aegismind_agent.py), [`build/build_win.spec`](build/build_win.spec))**:
  - **Zero Built-In AV False Positives on AegisMind™ Files:** Encoded the reversed shadow-copy marker literals in `ui/pages/aegismind.py` (Time-Machine simulator preset) and `backend/aegismind_agent.py` (MITRE command matcher) using the suite's existing `_m()` convention so `Ransomware_ShadowCopy_Deletion` (YARA) and `Ransomware.ShadowCopyDelete` (fallback heuristics) no longer flag or quarantine AegisMind™ modules when scanned outside registered suite roots.
  - **PyInstaller Hidden Imports:** Added `backend.aegismind_advisor`, `backend.aegismind_agent`, and `ui.pages.aegismind` to `build/build_win.spec`.
- 🏷️ **Release Alignment (`v4.0.1 BrainDamage`):** Updated application metadata, `CrazyAlchemy.exe` native launcher resources, Manifest V3 Web Shield extension, Inno Setup installer, uninstall markers, documentation, and baseline signature DB metadata to `4.0.1` (`BrainDamage`).

</details>

<details>
<summary>📋 Earlier Highlights from v4.0.0 BrainDamage</summary>

- 🧠 **Dedicated AegisMind™ AI Command Deck ([`ui/pages/aegismind.py`](ui/pages/aegismind.py), [`backend/aegismind.py`](backend/aegismind.py), [`backend/aegismind_brain.py`](backend/aegismind_brain.py), [`ui/app_win.py`](ui/app_win.py), [`ui/pages/monitor.py`](ui/pages/monitor.py))**:
  - **Top-Level Left-Panel Hub:** Promoted AegisMind™ out of Network Monitor Tab 9 into its own dedicated `🧠 AegisMind AI` navigation entry with 6 specialized tabs (**Causal Observatory**, **AI Advisor**, **Time-Machine Lab**, **Brain & Memory**, **DNA & Baselines**, and **Traps & Sensors**) and 8 custom `QPainter` visualizations.
  - **Read-Only Observatory & Counterfactual Simulator:** Inspect live causal graphs, decision policy matrices, episode details, entity DNA baselines, sensor telemetry summaries, and non-destructive time-machine counterfactual simulations without mutating production state.
- 🪤 **Brain-Managed Trap Mesh & Multi-Channel Intrusion Warnings ([`backend/aegismind.py`](backend/aegismind.py), [`backend/profiles_win.py`](backend/profiles_win.py), [`ui/tray_win.py`](ui/tray_win.py))**:
  - **Autonomous Deception Profiles:** Deploy and reconcile brain-managed TrapNet / MirageNet decoys (`adaptive`, `stealth`, or `fortress` profiles) persisted in SQLite (`aegismind_managed_traps`). Confirmed external TrapNet/MirageNet hits trigger safe auto-blocking of public intruder IPs without affecting LAN, loopback, gaming, or user-defined traps.
  - **Real-Time Alerting:** Added Windows system tray toast notifications with configurable duration & click-to-open navigation, a live unread badge on the sidebar (`🧠 AegisMind AI (N)`), an in-app dismissible alert banner, a Warnings table, and a `Test Warning` control.
- 🤖 **Offline Tier-3 SOC AI Advisor & Command Agent ([`backend/aegismind_agent.py`](backend/aegismind_agent.py), [`backend/aegismind_advisor.py`](backend/aegismind_advisor.py))**:
  - **100% Offline Security Reasoning Core:** Converse with AegisMind™ using natural language with multi-turn working memory and coreference resolution, live `psutil` threat hunting (`/hunt`), MITRE ATT&CK tactic mapping with a live heat-strip visualization (`/mitre`), Incident Commander playbooks (`/playbook`), CISO posture briefings (`/brief`), and counterfactual traces (`/whatif`, `/trace`).
  - **Safe Command Registry & Roadmap Backlog:** Executes 27 allow-listed safe tools with admin-auth gating, logs persistent SQLite feature/improvement suggestions with `.md` roadmap export, and includes a strictly opt-in OpenAI-compatible Local LLM bridge (disabled by default).
- 🌆 **ALCHEMAP™ Gibson 3D Map Overhaul & High-IP Optimization ([`backend/cyber_map_engine.py`](backend/cyber_map_engine.py), [`backend/ip_history.py`](backend/ip_history.py), [`ui/pages/cyber_map.py`](ui/pages/cyber_map.py))**:
  - **Major Speedups Under Heavy IP Loads:** Cached IP/CIDR parsing (`@lru_cache`), added merged integer-interval `bisect` fallback rule matching, batched `IPConnectionHistoryStore` reads (`get_ip_history_batch()`), hoisted `packet_tap_provider()` outside the edge loop, introduced bounded `QColor`/`QPen` caches, added bbox-rejected edge picking, batched comet-trail packets, and capped/prioritized pulses. At 3,000 blocked IPs / 300 active sockets, warm `build_snapshot()` dropped from `148 ms` to `9.1 ms` (**16× faster**); dynamic frames dropped from `5.64 ms` to `2.10 ms`.
  - **Anti-Pileup Quarantine Vault & Visual Upgrades:** Eliminated dense blocked-IP tower pileups with dual-ring/golden-angle placement plus an aggregate `quarantine_vault` overflow tower (`QUARANTINE +N`) preserving exact blocked-IP totals. Upgraded visuals with a cached starfield/horizon glow backdrop, compass ticks and N/E/S/W bearings, ground and minimap radar sweep arcs, vertical glass skyscraper gradients, lit micro-window accents, roof inset bevels, atmospheric depth fog, conduit outer glow halos, comet-trail packets with deflection crosshairs, accent-pip labels, and a HUD render-time badge.
- 🏷️ **Release Alignment (`v4.0.0 BrainDamage`):** Updated application metadata, `CrazyAlchemy.exe` native launcher resources, Manifest V3 Web Shield extension, Inno Setup installer, uninstall markers, documentation, and baseline signature DB metadata to `4.0.0` (`BrainDamage`).

</details>

<details>
<summary>📋 Earlier Highlights from v3.6.6 LadyZi</summary>

- 🔄 **MalwareBazaar & Abuse.ch Signature Update Overhaul ([`backend/antivirus_updater.py`](backend/antivirus_updater.py), [`backend/antivirus.py`](backend/antivirus.py), [`ui/pages/antivirus.py`](ui/pages/antivirus.py))**:
  - **Quota-Safe Single-Attempt Full Exports & Cooldowns:** Respects Abuse.ch's **4×/day full-export quota** and mandatory Auth-Key requirement by limiting `full` exports to 1 attempt, disabling unsafe `Range` resumes on full archives, sending `Accept-Encoding: identity` for `.zip`, parsing numeric & HTTP-date `Retry-After` headers, and persisting `mb_full_retry_after` / `tf_full_retry_after` cooldowns (plus HTTP `401`/`403` cooldowns). Changing the API key with `wake=True` clears stored cooldowns automatically.
  - **Cross-Host Redirect Auth Protection & Archive Hardening:** Added `_SafeCrossHostRedirectHandler` to strip `Auth-Key`, `API-KEY`, and `Authorization` headers across redirect hosts; decompressed HTTP `Content-Encoding: gzip`/`deflate` (including raw deflate) **before** archive magic inspection; added HTTP `416` range reset, GitHub Tree API `truncated` checks, and `sync_meta` `updated_at` schema migration.
  - **Accurate Row Parsing & ThreatFox Lookup Fixes:** Guarded MalwareBazaar and ThreatFox CSV parsers against misclassifying data rows containing `sha256_hash` or `ioc_type` as headers, fixed ThreatFox `search_hash` parsing/hex validation/`urlencode`, and surfaced partial/`401`/`429`/quota status warnings in the Antivirus UI.
- 🛡️ **Antivirus, YARA & Browser Shield Hardening ([`backend/antivirus.py`](backend/antivirus.py), [`backend/browser_shield.py`](backend/browser_shield.py), [`data/signatures/rules/ransomware.yar`](data/signatures/rules/ransomware.yar), [`data/signatures/seed_hashes.py`](data/signatures/seed_hashes.py), [`data/browser_extension/manifest.json`](data/browser_extension/manifest.json))**:
  - **Quarantine, Catalog & YARA Fixes:** Fixed Windows catalog signature verification (`CryptCATCatalogInfoFromContext` + `WinVerifyTrust`), atomic `.vault.key` protection (refusing to overwrite an unreadable existing key), streaming `VFWQ2` decrypt and atomic `restore_file()`, `*.yara` loading with per-file fallback, PNG/JPEG structure scanning, `nicehash.com` domain reversal typo, `ascii wide` + tightened `$benign_oldest` YARA rules, and removed 2 fabricated BYOVD seed rows.
  - **Split MV3 Rulesets & Extension Reliability:** Separated `_TELEMETRY_ONLY_DOMAINS` from tracker domains, split Declarative Net Request rules into `malware_rules.json` / `miner_rules.json` / `rules.json`, added MAIN-world `miner_block.js` and CSP-safe `blocked.js`, hardened `background.js`/`popup.js` state hydration and HTTP 403 rollback, and fixed `sync_feeds()` line handling.
- 🧠 **Full-Suite Bug Fixes, Security Hardening & Packaging ([`main_win.py`](main_win.py), [`backend/aegismind_brain.py`](backend/aegismind_brain.py), [`backend/honeypot.py`](backend/honeypot.py), [`backend/core_win.py`](backend/core_win.py), [`backend/exploit_shield.py`](backend/exploit_shield.py), [`backend/defender_manager.py`](backend/defender_manager.py), [`backend/updater.py`](backend/updater.py), [`backend/uninstaller.py`](backend/uninstaller.py), [`service/vitorius_service.py`](service/vitorius_service.py), [`build/build_setup_exe.spec`](build/build_setup_exe.spec), [`build/installer.iss`](build/installer.iss))**:
  - **Startup, AegisMind & Deception Fixes:** Fixed missing `typing` imports in `main_win.py`, `etw`/`network` motif collision, `mpair:` feature emission, side-effect-free `observe_entity_dna(learn_update=False)`, DNA deep-copy `flush()`, `"Train Safe"` episode cleanup, `honeypot.py` canary `alert_callback(event)` dispatch (and HTTP/MySQL/SMTP handlers + CSV escaping), and missing `os`/`hashlib` imports in `ip_history.py`/`scanner_win.py`.
  - **Network, OS Shield & Service Safety:** Hardened supernet and IPv4-mapped CIDR guards (`0.0.0.0/0`, `::/0`, `126.0.0.0/7`, `224.0.0.0/3`), legacy `VFW_` prefix matching, binary-mode pfirewall tailing, WHOIS SSRF guards, strict UUID regex validation on ASR baseline GUIDs, removal of bare `os.getcwd()` from Defender/ASR exclusions, `TamperProtection` detection (`in (1, 5)`), non-recursive updater rollback staging, `PassiveMode` uninstall cleanup, named-pipe `ERROR_MORE_DATA`/`CancelIo` handling, and `build_setup_exe.spec` full payload bundling.
  - **Package & Version Alignment (`v3.6.6 LadyZi`):** Bumped app metadata, launcher resources, MV3 extension, Inno Setup installer, and baseline signature DB (`3.6.6`).

</details>

<details>
<summary>📋 Earlier Highlights from v3.6.5 LadyZi</summary>

- 🎮 **Crash-Free App & Game Compatibility ([`backend/exploit_shield.py`](backend/exploit_shield.py), [`backend/network_safeguards.py`](backend/network_safeguards.py), [`ui/pages/monitor.py`](ui/pages/monitor.py))**:
  - **Safe System Mitigations (No Auto System-Wide CFG):** Removed automatic system-wide **Control Flow Guard (`CFG`)** enforcement from `Recommended`, `Strict`, and `Audit` profiles in `apply_hardening_profile()` (keeping `CFG`, `MandatoryASLR`, `SEHOP`, and `StrictHandleCheck` opt-in) and added automatic startup revert of leftover system-wide `CFG` to eliminate indirect-call crashes in overlays, DRM packers, and legacy third-party DLLs.
  - **App-Safe Defender ASR Defaults:** Moved compatibility-sensitive Windows Defender Attack Surface Reduction rules (`c1db55ab-...` Controlled Folders ransomware rule, `56a86349-...` signed driver rule, `b2b3f03d-...` USB unsigned binary rule, and `01443614-...` prevalence/age rule) to `Audit` under default and automatic `Strict` profile switches unless explicitly opted in.
  - **Shared Gaming, Overlay & Runtime Module Exemptions:** Expanded `GAMING_PROCESS_SUFFIXES`, `TRUSTED_GAMING_AND_VOICE_PROCESSES`, and `GAMING_INSTALL_PATH_MARKERS`, and introduced shared `DYNAMIC_JIT_AND_OVERLAY_MODULE_MARKERS` + `has_dynamic_jit_or_game_module()` covering Unity IL2CPP (`GameAssembly.dll`), ReShade, SpecialK, RTSS hooks, Steam/EOS overlays, Lua runtimes, and hardware monitors while preserving staging-directory anti-spoofing guards.
- 🧠 **Zero False-Positive Thread Suspension & Self-Healing ([`backend/aegismind.py`](backend/aegismind.py), [`backend/aegismind_brain.py`](backend/aegismind_brain.py), [`backend/ghostgate.py`](backend/ghostgate.py), [`backend/lineage_guard.py`](backend/lineage_guard.py), [`backend/chronovault.py`](backend/chronovault.py))**:
  - **Targeted Call-Stack Auditing & WOW64 Fix:** Stopped background `_poll_elevated_cluster_stacks()` and `_deep_inspect_cluster()` thread suspensions (`SuspendThread` / `Wow64SuspendThread`) during `Gaming` mode, on gaming/browser/JIT binaries, on single soft-signal clusters, and on non-LOLBin signed hosts without corroboration; fixed 16-byte `WOW64_CONTEXT` buffer alignment and exempted native non-LOLBin signed binaries from false `IndirectSyscall` stack alerts.
  - **Corroborated Signed-App Containment & Open-Handle Guards:** Updated `AegisCognitiveBrain._select_graduated_action()` to require multi-phase, cross-engine, or deception corroboration before `NtSuspendProcess` on signed non-staging apps, skipped gaming processes in `_poll_sensitive_handles_and_canaries()` and `_quarantine_cluster_artifact()`, and shielded browsers, dynamic-module processes, and non-staging signed hosts from accidental `ChronoVaultEngine` freezes.
  - **Automatic v3 State & Firewall Healing:** Added one-time v3 self-healing in `_cleanup_stale_false_positive_fw_rules()` and `_migrate_poisoned_state_if_needed()` to unblock prior gaming/anti-cheat app firewall rules and clear stale auto-learned gaming/JIT episodes.
- 🛡️ **Non-Destructive High-Entropy Advisories & Quarantine Lock Safety ([`backend/antivirus.py`](backend/antivirus.py), [`backend/realtime_shield.py`](backend/realtime_shield.py))**:
  - **Tuned PE Entropy Heuristic:** Raised `AntivirusEngine._inspect_pe_high_entropy()` section thresholds (`> 7.80` RWX, `> 7.92` `>= 64 KB` RX, skipping `.pdata`/`.rdata`) and made `RealtimeShield` log `heuristic_entropy` hits as advisories without deleting files or triggering AegisMind containment.
  - **Safer Lock Cleanup:** Prevented `QuarantineManager._terminate_locking_process()` from killing browsers, gaming processes, or validly signed holders only referencing a quarantined file via open handles or command-line arguments, and skipped process termination for `heuristic_entropy` detections.
  - **Package & Version Alignment (`v3.6.5 LadyZi`):** Updated application metadata, `CrazyAlchemy.exe` native launcher resources, Manifest V3 Web Shield extension, Inno Setup installer, and baseline signature DB (`3.6.5`).

</details>

<details>
<summary>📋 Earlier Highlights from v3.6.4 LadyZi</summary>

- ⚡ **Faster App Startup & On-Demand Lazy UI Loading ([`ui/pages/__init__.py`](ui/pages/__init__.py), [`ui/app_win.py`](ui/app_win.py), [`ui/pages/common.py`](ui/pages/common.py), [`main_win.py`](main_win.py))**:
  - **On-Demand Lazy Page Registry:** Switched `ui.pages` exports to `__getattr__`-based lazy module resolution (`_LAZY_PAGE_MODULES`) and introduced `_LazyPageRegistry` inside `VitoriusFirewallMainWindow` so only the Dashboard is instantiated at launch while heavy secondary pages load seamlessly when first opened.
  - **Single-Pass Theme QSS & Shared UI Helpers:** Eliminated duplicate theme stylesheet applications during startup and added `repolish_widget()` and `bind_debounced_search()` shared helpers.
- 🖥️ **Responsive Tables, Debounced Search & Lighter Frame Rendering ([`ui/pages/rules.py`](ui/pages/rules.py), [`ui/pages/apps.py`](ui/pages/apps.py), [`ui/pages/monitor.py`](ui/pages/monitor.py), [`ui/pages/audit_enterprise.py`](ui/pages/audit_enterprise.py), [`ui/pages/cyber_map.py`](ui/pages/cyber_map.py), [`ui/pages/packet_inspector.py`](ui/pages/packet_inspector.py), [`ui/pages/antivirus.py`](ui/pages/antivirus.py), [`ui/pages/logs.py`](ui/pages/logs.py), [`ui/pages/profiles.py`](ui/pages/profiles.py), [`ui/pages/settings.py`](ui/pages/settings.py))**:
  - **Debounced Filtering & Change-Guarded Updates:** Added debounced search input timers across rule, app, and forensic tables, skipped redundant UI table rebuilds when underlying data hasn't changed, and deferred hidden `AuditEnterprisePage` sub-tabs until selected.
  - **Smoother ALCHEMAP™ 3D Interaction:** Reduced per-frame allocation overhead and sped up `_pick_node_at()` hit-testing in the 3D Cyber Map viewport.
- 🚀 **Lower-Latency Network, Firewall, Geo & Scanner Engines ([`backend/core_win.py`](backend/core_win.py), [`backend/monitor_win.py`](backend/monitor_win.py), [`backend/scanner_win.py`](backend/scanner_win.py), [`backend/ip_history.py`](backend/ip_history.py), [`backend/cyber_map_engine.py`](backend/cyber_map_engine.py), [`backend/geo_intel.py`](backend/geo_intel.py))**:
  - **Epoch-Cached Rule Sync & Incremental Log Tailing:** Cached `WindowsServiceAppScanner.sync_blocked_states()` against firewall cache epochs, added cached helpers (`_normalize_history_ip_cached`, `_lookup_servbyport_cached`) with batched `flush()` in `IPConnectionHistoryStore`, and incremental tailing in `_PfirewallLogTailer`.
  - **Batched GeoIP & Persistent Attack Cache:** Added `geolocate_ips_batch()` and disk-backed Geo-Attack lookup caching (`geo_intel.py`) alongside alive-PID and browser metadata caching in `CyberMapTelemetryEngine`.
- 🧠 **High-Throughput SQLite WAL & Security Engines ([`backend/enterprise_audit.py`](backend/enterprise_audit.py), [`backend/chainguard.py`](backend/chainguard.py), [`backend/appprint.py`](backend/appprint.py), [`backend/darkweb_monitor.py`](backend/darkweb_monitor.py), [`backend/aegismind.py`](backend/aegismind.py), [`backend/aegismind_brain.py`](backend/aegismind_brain.py), [`backend/antivirus.py`](backend/antivirus.py), [`backend/realtime_shield.py`](backend/realtime_shield.py), [`backend/telemetry_shield.py`](backend/telemetry_shield.py))**:
  - **SQLite WAL Concurrency & Cache Invalidation:** Enabled WAL journaling, generation/dirty-flag write batching (`record_connection_batch()`, `flush()`, `_invalidate_read_cache()`), and streaming `>2 MB` PNG overlay checks in `AntivirusEngine.scan_chronostasis_latent()`.
  - **Package & Version Alignment (`v3.6.4 LadyZi`):** Updated application metadata, `CrazyAlchemy.exe` native launcher resources, Manifest V3 Web Shield extension, Inno Setup installer, and baseline signature database metadata to `3.6.4`.

</details>

<details>
<summary>📋 Earlier Highlights from v3.6.3 LadyZi</summary>

- 🏙️ **ALCHEMAP™ Gibson 3D Map Real-Time Disconnect & App Exit Detection ([`backend/cyber_map_engine.py`](backend/cyber_map_engine.py), [`backend/monitor_win.py`](backend/monitor_win.py), [`ui/pages/cyber_map.py`](ui/pages/cyber_map.py), [`ui/app_win.py`](ui/app_win.py))**:
  - **Instant Removal of Disconnected Sockets & Exited Apps:** Filtered TCP teardown states (`TIME_WAIT`, `FIN_WAIT_1`, `FIN_WAIT_2`, `CLOSE_WAIT`, `CLOSING`, `LAST_ACK`, `CLOSED`, `DELETE_TCB`) and exited PIDs (`_is_pid_alive`) out of `build_snapshot()` so closed browsers and disconnected apps disappear immediately instead of lingering for minutes in `TIME_WAIT`.
  - **Dead-PID Cache Eviction & Zero Ghost Inbound Edges:** Evicted exited PIDs immediately from `_pid_meta_cache` and `_pid_name_cache` (instead of serving 15-second stale names), and stopped retaining normal closed `ALLOW` inbound sockets for 90 seconds in `recent_inbound` while keeping `DROP` and `PROBE` alerts visible.
  - **1-Second Live Map Polling:** Reduced `WindowsNetworkMonitor` refresh interval to `1.0s`, added `refresh_now(force=True)` (`max_conn_age_sec=0.05`) for fresh OS socket queries, and added a `1000ms` live-poll timer on `CyberMapPage` while visible (plus immediate `force_poll=True` on navigation).
- 🛡️ **WindowsApps Store Alias & Startup Reliability Fixes ([`backend/elevation_win.py`](backend/elevation_win.py), [`build/setup_win.py`](build/setup_win.py), [`CrazyAlchemy.bat`](CrazyAlchemy.bat), [`backend/defender_manager.py`](backend/defender_manager.py))**:
  - **Eliminated Accidental Microsoft Store Launches:** Reordered `find_system_python_exe()` / `find_system_python()` to check PEP 514 `PythonCore` Registry keys, standard install directories, and explicit non-`WindowsApps` `PATH` entries before falling back to `py.exe`, never invoking bare `python.exe` or `python3.exe` stubs. Updated `CrazyAlchemy.bat` and its generator to filter `\WindowsApps\` and fail cleanly instead of falling back to `python.exe`, and guarded `_resolve_launcher_command()` against empty launcher paths.
  - **Leaner Startup Coexistence Sync:** Tracked actual Group Policy registry changes in `WindowsDefenderManager` (`_write_policy_registry_tracked` / `_delete_policy_registry_values_tracked`) so `gpupdate.exe /force /wait:0` is only triggered when policy values actually change.

</details>

<details>
<summary>📋 Earlier Highlights from v3.6.2 LadyZi</summary>

- 🌐 **AegisMind™ Browser, Download & File-Upload Connectivity Fixes ([`backend/aegismind.py`](backend/aegismind.py), [`backend/aegismind_brain.py`](backend/aegismind_brain.py), [`backend/network_safeguards.py`](backend/network_safeguards.py), [`backend/ghostgate.py`](backend/ghostgate.py), [`backend/beacon_shaper.py`](backend/beacon_shaper.py))**:
  - **Zero Browser False-Positive Network Seals:** Expanded `TRUSTED_WEB_BROWSER_PROCESSES` and `is_trusted_web_browser_process()` across `AegisMindEngine`, `AegisCognitiveBrain`, `GhostGate™`, and `BeaconEntropyShaper™` (covering Chrome, Edge, WebView2, Brave, Firefox, Opera/Opera GX + Opera-scoped `launcher.exe`, Vivaldi, Thorium, Waterfox, Chromium, Arc, Zen, LibreWolf, Floorp, DuckDuckGo, and Comet while keeping untrusted staging spoofs untrusted). Verified browsers are isolated at `LineageThreatCluster` root boundaries from opened downloads, skipped during WAN socket divergence IP hoarding (`_poll_network_divergence`), and protected from automated `NtSuspendProcess`, `block_app`, and `block_ip` actions.
  - **Cured Synthetic DNA Baseline Drift & URL/Flag Misclassification:** Stopped `_passive_learn_clean_processes()` from writing synthetic zero-variance defaults (`spawn_rate=0`, `cmd_entropy=3.4`, `cmd_len=len(exe_path)`) into `entity_dna`, and added `_is_benign_url_or_flag_span()` / `_looks_like_path_or_url()` checks so Chromium renderer flags (`--field-trial-handle`, `--enable-features`) and long HTTPS download/upload URLs no longer trigger `high_entropy_blob` or `BehavioralDNADrift`.
  - **Clean Downloads, Installers, `curl`/`wget` Transfers & SSH `.pub` Uploads:** Added `allow_staging=True` Authenticode signature checks in `is_trusted_signed_binary_cached()` for signed installers running out of `Downloads`, excluded `curl.exe`/`wget.exe` transfers from `Agentic.PayloadMutationLoop` and non-corroborated FTP/SFTP `LateralPortProbe` alerts, exempted SSH public keys (`.ssh\id_*.pub`) and KeePass vaults via `_matches_credential_target()`, ignored non-critical stale `BrowserCompanion` extension token mismatches (`record_control_plane_probe`), and required multi-phase or cross-engine corroboration before autonomous `CONSTRAIN_NETWORK`.
- 🛠️ **Automatic v2 Database & Firewall Self-Healing ([`backend/aegismind_brain.py`](backend/aegismind_brain.py), [`backend/aegismind.py`](backend/aegismind.py))**:
  - Added one-time v2 self-healing migration (`_migrate_poisoned_state_if_needed`) to refresh recalibrated priors and purge synthetic zero-variance DNA profiles, stale browser DNA entries, and auto-learned soft-signal false-positive episodes while preserving analyst-confirmed threats.
  - Added automatic one-time firewall healing (`_cleanup_stale_false_positive_fw_rules`) to unblock trusted browser rules and stale `AegisMind Network Seal` / `AegisMind Containment` IPs triggered by earlier soft-signal false positives without touching manual or user-confirmed blocks.

</details>

<details>
<summary>📋 Earlier Highlights from v3.6.1 LadyZi</summary>

- 🧠 **AegisMind™ Super-Learning Cognitive AI Intelligence ([`backend/aegismind_brain.py`](backend/aegismind_brain.py), [`backend/aegismind.py`](backend/aegismind.py))**:
  - Added `AegisCognitiveBrain` — a zero-dependency, SQLite-backed online AI learning core with five tightly coupled cognitive engines:
    - **Online Bayesian Log-Odds Concept Learner**: continuously updates feature weights across command tokens, token bigrams, structural/script motifs, process-lineage transitions, and causal phases from detections and analyst feedback (`confirm_threat` / `train_safe`), with seeded threat/safe priors and boilerplate stopword filtering.
    - **Welford Behavioral DNA Profiler**: maintains online mean/variance and EWMA statistics per entity (spawn cadence, command entropy/length, network fanout, active hours, and typical ports) to detect out-of-distribution drift via Z-scores.
    - **Episodic Memory & Case-Based Recall**: persists distilled Threat and Safe episodes in SQLite for similarity recall and instant exact SHA-256 recidivist recognition.
    - **Causal Kill-Chain Sequence Predictor (`predict_next_phase`)**: learns Markov transition weights across all five defense phases (`P1_RECON_PROBE` → `P2_PAYLOAD_MUTATION` → `P3_CREDENTIAL_HARVEST` → `P4_EVASION_MEMORY` → `P5_EXFIL_LATERAL`) to anticipate escalation before subsequent stages execute.
    - **Contextual Reinforcement Action Policy & Self-Reflection**: selects graduated autonomous defenses (`OBSERVE`, `DEEP_INSPECT`, `PRE_ARM_CHRONOVAULT`, `DECEIVE_TARPIT`, `CONSTRAIN_NETWORK`, `SUSPEND_THREAT`, `QUARANTINE_ARTIFACT`), learns from action outcomes and user overrides, and consolidates concept/episode memory during self-reflection.
- 🛡️ **Deeper Script Inspection, Canary Replay & Cross-Engine Fusion ([`backend/aegismind.py`](backend/aegismind.py), [`backend/monitor_win.py`](backend/monitor_win.py), [`service/vitorius_service.py`](service/vitorius_service.py), [`main_win.py`](main_win.py), [`ui/pages/settings.py`](ui/pages/settings.py))**:
  - Added dynamic script content inspection (`_SCRIPT_THREAT_RULES`), canary token replay attribution, stricter anti-spoof baselining guards, on-demand `analyze_command_or_file()` inspection, and unified cross-engine signal ingestion (`ingest_external_signal()`) spanning LineageGuard™, BeaconShaper, ChronoVault, TrapNet, ChainGuard, AppPrint, ExploitShield, and Real-Time Antivirus.
- 🎛️ **Super-Learning Brain Hub, Live Controls & v3.6.1 Release Packaging ([`ui/pages/monitor.py`](ui/pages/monitor.py), [`ui/pages/settings.py`](ui/pages/settings.py), [`ui/pages/dashboard.py`](ui/pages/dashboard.py), [`data/default_config_win.json`](data/default_config_win.json))**:
  - Upgraded **🧠 AegisMind™ AI-Exploit Defense** in **Network Monitor** with three subtabs (**🎯 Live Threat Radar & Actions**, **🧠 Super-Learning Brain & Memory**, and **🧬 Behavioral DNA & Baselines**) featuring **⚠️ Confirm Threat & Learn**, **✅ Release & Train Safe**, **🧠 Run Self-Reflection**, **🧪 Analyze Command / Script...**, and **🧹 Reset AI Memory**.
  - Added dedicated **Settings** controls (**Continuous Super-Learning**, **Automatic Process-Tree Containment**, **Training Sandbox (Audit-Only Mode)** disabled by default in v3.6.1, **Indirect-Syscall Call-Stack Auditor**, and **Phantom Localhost MCP/Admin Decoy**) plus live learned-concept telemetry on the **Dashboard** AegisMind™ card, alongside `v3.6.1 LadyZi` launcher, extension, and signature DB metadata updates.

</details>

<details>
<summary>📋 Earlier Highlights from v3.6.0 LadyZi</summary>

- 🧠 **AegisMind™ Autonomous AI-Agent & Unknown-Exploit Behavioral Defense ([`backend/aegismind.py`](backend/aegismind.py), [`backend/adaptive_profiles.py`](backend/adaptive_profiles.py), [`ui/pages/monitor.py`](ui/pages/monitor.py), [`ui/pages/dashboard.py`](ui/pages/dashboard.py), [`ui/pages/cyber_map.py`](ui/pages/cyber_map.py), [`ui/pages/settings.py`](ui/pages/settings.py))**:
  - Added `AegisMindEngine` with cross-domain multi-phase causal convergence across five stages (`P1_RECON_PROBE` → `P2_PAYLOAD_MUTATION` → `P3_CREDENTIAL_HARVEST` → `P4_EVASION_MEMORY` → `P5_EXFIL_LATERAL`) scoped per process lineage subtree (`LineageThreatCluster`), isolating hostile agent or exploit chains without freezing shared terminals or IDEs.
  - Combines autonomous AI-agent cadence & Shannon tool-entropy burst scoring, iterative command-mutation drift tracking, inline exploit/tampering detection, suspended thread call-stack & indirect-syscall auditing (`audit_process_call_stack`), read-only credential/HoneyToken handle attribution, high-fanout/lateral socket divergence checks, and an ephemeral loopback MCP/Admin CanaryPoison decoy (`_PhantomDecoyHandler`) integrated with Browser Companion (`:49211`), Service IPC, and GUI IPC probes (`record_control_plane_probe`).
  - Deterministically freezes confirmed hostile process trees via `NtSuspendProcess` (respecting protected OS/suite and Gaming safeguards), elevates AegisChameleon EAPM pressure (`boost_aegismind_pressure`), feeds **Audit Enterprise** and **Gibson 3D Map** nodes, and adds the **🧠 AegisMind™** tab in **Network Monitor** plus **Dashboard** & **Settings** live controls.
- 🧩 **Versioned Plugin Architecture & Extension SDK ([`backend/plugins.py`](backend/plugins.py), [`ui/pages/plugins.py`](ui/pages/plugins.py), [`ui/app_win.py`](ui/app_win.py), [`backend/updater.py`](backend/updater.py))**:
  - Added `PluginManager` and the **🧩 Plugins** desktop view (`PluginsPage`) supporting `.caplugin` / `.zip` and folder-based extensions (`CrazyAlchemyPlugin`, `PluginContext`) stored in the persistent runtime `plugins/` directory across updates.
  - Enforces `manifest.json` app-version compatibility (`min_app_version`, `max_app_version`) and `PLUGIN_API_VERSION` gating, SHA-256 integrity tamper verification, ZIP-slip / ADS / symlink / zip-bomb protection, runtime hooks (`on_startup`, `on_shutdown`, `on_aegismind_event`, `on_profile_changed`, `on_threat_detected`, `on_config_changed`), and 1-click starter template export (`export_starter_template`).
- 🛠️ **Startup Resilience, Launcher & Verified Deployment ([`main_win.py`](main_win.py), [`build/setup_win.py`](build/setup_win.py), [`backend/updater.py`](backend/updater.py), [`CrazyAlchemy.bat`](CrazyAlchemy.bat))**:
  - Ensured [`main_win.py`](main_win.py) puts the project root first on `sys.path` prior to importing `backend.paths`, pre-validates required runtime engines (including `backend.aegismind`, `backend.browser_shield`, and `backend.plugins`) before acquiring `Local\CrazyAlchemyWinMutex` or starting background subsystems, and releases mutex/subsystems cleanly on startup failures.
  - Added early Windows Defender exclusion registration, stale `__pycache__` cleanup, and post-deployment module verification (`verify_deployed_runtime_files` / `verify_deployed_code_modules`) across [`build/setup_win.py`](build/setup_win.py) and [`backend/updater.py`](backend/updater.py), plus directory-scoped scheduled-task checks in [`CrazyAlchemy.bat`](CrazyAlchemy.bat).

</details>

<details>
<summary>📋 Earlier Highlights from v3.5.1 LadyZi</summary>

- 🛡️ **Windows Firewall COM/RPC Serialization & BSOD Prevention ([`backend/core_win.py`](backend/core_win.py), [`backend/monitor_win.py`](backend/monitor_win.py))**:
  - Added a dedicated single-thread COM dispatcher (`_FirewallComExecutor` / `vitorius-fw-com`) that initializes COM once (`RPC_E_CHANGED_MODE`-safe) and serializes all `HNetCfg.FwPolicy2` and mutating `netsh` calls—eliminating concurrent RPC enumeration/mutation races against `svchost.exe_mpssvc` (`RPCRT4.dll` access violations / `0x000000EF`) and avoiding Qt GUI STA COM thrashing.
  - Added single-flight condition coalescing in `list_all_rules()`, non-blocking `allow_stale=True` fast-path lookups (`is_ip_blocked`) for passive inbound raw-socket probes, exact duplicate-count deletion in `_apply_profile_rules_com`/`_apply_geo_rules_com`, and no-op skipping in `toggle_rule_enabled`/`block_icmp` to eliminate spurious Event `2099` (Error 2) and Event `2084` churn.
- 📡 **Chunked Telemetry Blocking & Legacy Rule Consolidation ([`backend/core_win.py`](backend/core_win.py), [`backend/telemetry_shield.py`](backend/telemetry_shield.py), [`main_win.py`](main_win.py))**:
  - Added `WindowsFirewallCore.block_ips_bulk()` / `block_telemetry_ips()` to pack Telemetry Shield IPs into compact `VitoriusFW_Block_Tel_*` multi-IP firewall rules (max 80 entries / 1,650 chars per rule pair) instead of thousands of individual rules, with automatic startup consolidation (`consolidate_bloated_telemetry_rules`) and single-IP unblock carving.
- 🔒 **Safe `ExploitShield` Profile Defaults & Automatic Revert ([`backend/exploit_shield.py`](backend/exploit_shield.py))**:
  - Gated system-wide `MandatoryASLR` (`ForceRelocateImages`), `SEHOP`, `StrictHandleCheck`, and `HKLM` Core Isolation mutations (`HVCI_MemoryIntegrity`, `LSA_Protection_PPL`, `Kernel_CET_ShadowStacks`, `CredentialGuard`) behind explicit opt-in flags on `apply_hardening_profile()`, keeping automatic `"Strict"`/`"Recommended"` profile transitions crash-safe while reverting leftover system-wide `ForceRelocateImages`, `SEHOP`, and `StrictHandle` flags.
- ⚡ **Non-Blocking Financial Bastion & Native Resource Teardown Fixes ([`backend/adaptive_profiles.py`](backend/adaptive_profiles.py), [`ui/pages/cyber_map.py`](ui/pages/cyber_map.py), [`ui/pages/profiles.py`](ui/pages/profiles.py), [`backend/packet_analyzer.py`](backend/packet_analyzer.py), [`backend/monitor_win.py`](backend/monitor_win.py))**:
  - Moved Financial Bastion toggles off the Qt GUI thread into background workers with queued signal refresh and skipped redundant `apply_profile()` runs when already on the target profile.
  - Guarded `PacketCaptureSession` Npcap `pcap_breakloop()` vs. `pcap_close()` with per-handle locks to prevent teardown use-after-free, and ensured `WindowsNetworkMonitor.stop()` disables `SIO_RCVALL` and closes all passive probe sockets cleanly.

</details>

<details>
<summary>📋 Earlier Highlights from v3.5.0 LadyZi</summary>

- ⚡ **"Lightspeed" Performance Architecture for Older & Lower-Spec Systems ([`backend/core_win.py`](backend/core_win.py), [`backend/exploit_shield.py`](backend/exploit_shield.py), [`backend/network_safeguards.py`](backend/network_safeguards.py), [`backend/enterprise_audit.py`](backend/enterprise_audit.py), [`backend/appprint.py`](backend/appprint.py), [`backend/honeypot.py`](backend/honeypot.py), [`ui/app_win.py`](ui/app_win.py), [`ui/pages/cyber_map.py`](ui/pages/cyber_map.py), [`ui/pages/rules.py`](ui/pages/rules.py), [`ui/pages/apps.py`](ui/pages/apps.py), [`ui/pages/antivirus.py`](ui/pages/antivirus.py))**:
  - **Unified Firewall COM & Parallel `netsh` Fallback:** Consolidated `is_running`, `panic_mode`, and `outbound_blocked` inspection into a single `HNetCfg.FwPolicy2` COM session (`_probe_com_fw_state`) with temporary access-denied backoff (`15 s`), clean `IUnknown` release prior to `CoUninitialize()`, cached rule-list panic verification, parallel `netsh` fallback checks, and aligned 6–20 s read TTLs—eliminating redundant UI-thread `netsh.exe` storms during startup and 4-second refresh ticks.
  - **Zero-Redundancy Background Daemons & Batched SQLite:** Added `ExploitShield` PID `create_time` memoization so `proc.cmdline()` (`PROCESS_VM_READ`) inspects only newly spawned processes, shared `get_shared_inet_connections()` snapshot coalescing across monitoring daemons, an expanded 2,048-entry Authenticode signature cache, batched single-transaction open-handle commits in `EnterpriseAuditEngine`, WAL-mode throttled `AppPrintEngine` fingerprint saves, invalidated `HoneypotManager` stats caching, and debounced blocked-IP history flushes.
  - **Gibson 3D Static-Scene Pixmap Cache & Drag LOD:** Split `GibsonCity3DWidget.paintEvent()` so the cyber-grid, perimeter shield ring, edge Bezier conduits, static skyscrapers/pyramids, labels, HUD corners, and minimap cache into `_scene_pixmap` while live animation ticks blit the cached scene and draw only animated packets, halos, orbitals, traceroute overlays, and hover cards—with fast solid-line LOD during active mouse drag, adaptive frame pacing, and non-blocking background pre-warming in `VitoriusFirewallMainWindow`.
  - **Responsive Tables & Startup Fix:** Replaced per-row `ResizeToContents` widget sizing in `RulesPage`/`AppsPage` with fixed-width action columns, removed duplicate ICMP/Quarantine/QSS repolish work, guarded `RealtimeShield._get_watch_directories()` against `OSError`, and fixed the `main_win.py` startup `fw` → `fw_core` `NameError`.
- 📡 **Audit Enterprise — Selectable Telemetry IP Blocker ([`ui/pages/audit_enterprise.py`](ui/pages/audit_enterprise.py), [`backend/enterprise_audit.py`](backend/enterprise_audit.py))**:
  - Added an interactive telemetry IP selector dialog under **Audit Enterprise → Block Known Telemetry IPs in Firewall** with individual checkboxes, search/status visibility, **Select All**, and **Apply** to block all chosen built-in, custom, and online-synced telemetry endpoints in Windows Firewall in one step.
- 👁️ **Gibson 3D Map — Hide Synced Telemetry IPs Filter ([`ui/pages/cyber_map.py`](ui/pages/cyber_map.py), [`backend/telemetry_shield.py`](backend/telemetry_shield.py), [`backend/cyber_map_engine.py`](backend/cyber_map_engine.py), [`data/default_config_win.json`](data/default_config_win.json))**:
  - Added **`📡 Hide Synced Telemetry IPs`** inside the top-right **`👁️ IP Filter`** dropdown menu (`gibson_hide_telemetry_ips`), filtering synced/custom/known telemetry IP monoliths, conduits, radar dots, and directory rows cleanly without hiding unrelated hosts or processes.

</details>

<details>
<summary>📋 Earlier Highlights from v3.4.8 LadyZi</summary>

- 🎮 **Gaming Profile Stability & Anti-Crash Safeguards ([`backend/network_safeguards.py`](backend/network_safeguards.py), [`backend/exploit_shield.py`](backend/exploit_shield.py), [`backend/chronovault.py`](backend/chronovault.py), [`backend/ghostgate.py`](backend/ghostgate.py), [`backend/lineage_guard.py`](backend/lineage_guard.py), [`backend/core_win.py`](backend/core_win.py), [`backend/profiles_win.py`](backend/profiles_win.py))**:
  - Added centralized gaming/anti-cheat process identification (`is_gaming_or_anticheat_process`) and protected loopback/LAN/CGNAT/Teredo/NAT64/public-DNS IP guards (`is_protected_gaming_ip`) with live synchronized profile tracking (`set_global_active_profile`).
  - Exempts active **Gaming** sessions and verified game/anti-cheat executables from invasive thread suspension, open-file/cmdline polling, ransomware write suspension (`ChronoVaultEngine`), quarantine lock termination (`QuarantineManager`), aggressive `ExploitShield` hardening overrides, `AegisChameleonEngine` profile auto-switching, and autonomous IP bans (`HoneypotManager`, `BeaconEntropyShaper`, `LineageGuardEngine`, `TelemetryShieldEngine`, C2 tarpit).
  - Automatically migrates legacy `Gaming` profiles to cover `All` Windows network profiles, expands deduplicated `GamingPlatforms` / `UPnP` / Teredo (`3544 UDP`) / console relay port rules, and cleanly restores protection boundaries outside Gaming mode.
- 🔄 **Zero-Data-Loss In-Place Updater ([`update.bat`](update.bat), [`backend/updater.py`](backend/updater.py), [`main_win.py`](main_win.py), [`build/setup_win.py`](build/setup_win.py), [`build/installer.iss`](build/installer.iss))**:
  - Added one-click [`update.bat`](update.bat) and `python main_win.py --update` in-place upgrade workflows to upgrade an existing installation from a downloaded release while preserving `config.json`, custom profiles, API keys, quarantine vaults and encryption keys, logs, firewall backups, HoneyTokens, telemetry shield state, custom YARA rules, and SQLite databases (merging bundled updates non-destructively and adopting legacy `VitoriusFirewallWin` data).
  - Hardened [`build/setup_win.py`](build/setup_win.py) and [`build/installer.iss`](build/installer.iss) so upgrades retain existing user configuration and databases seamlessly.
- 🕵️ **Expanded Multi-Vendor Telemetry Shield & Online Search/Update ([`backend/telemetry_shield.py`](backend/telemetry_shield.py), [`ui/pages/audit_enterprise.py`](ui/pages/audit_enterprise.py))**:
  - Expanded built-in `KNOWN_TELEMETRY_IPS` beyond 180+ multi-vendor endpoints—covering Microsoft (`WindowsSpyBlocker`), NVIDIA, Adobe, Mozilla, Apple, Dropbox, Datadog, and TikTok collectors—alongside `TELEMETRY_DOMAIN_CATALOG` and 5 curated online feeds (`TELEMETRY_ONLINE_FEEDS`).
  - Added local/online telemetry indicator search (`search_telemetry_indicators`, `search_and_update_online`) and the **`🌐 Search Online & Update Telemetry`** dialog inside **Audit Enterprise**, filtering out protected/gaming IPs, persisting synced indicators across restarts, and skipping firewall IP blocks while in `Gaming` mode.

</details>

<details>
<summary>📋 Earlier Highlights from v3.4.7 LadyZi</summary>

- 🛡️ **Audit Enterprise — Full IP, Process, Sensitive File & Exfil-DNA Correlation ([`backend/enterprise_audit.py`](backend/enterprise_audit.py), [`ui/pages/audit_enterprise.py`](ui/pages/audit_enterprise.py))**:
  - Added the left-panel **🛡️ Audit Enterprise** view backed by a persistent WAL-mode SQLite ledger tracking every remote IP (active + historical), bound local processes/PIDs/command lines, open sensitive files (`~/.ssh`, cloud/AWS/Azure/GCP/Kubernetes configs, `.env`, browser credential stores, wallets, custom watchlists), and severity-scored incidents.
  - Built **Exfil-DNA Toxic-Combo Correlation** (flagging processes holding sensitive file handles while communicating with external WAN/telemetry IPs), **Baseline Drift Diffing** (capturing clean posture snapshots and scoring newly introduced IPs, processes, sensitive files, and telemetry vendors), 1-click **Contain & Seal**, and SHA-256 signed JSON/CSV forensic dossier exports.
- 🕵️ **Telemetry Shield Upgrade & Recognizability ([`backend/telemetry_shield.py`](backend/telemetry_shield.py), [`backend/browser_shield.py`](backend/browser_shield.py), [`ui/pages/settings.py`](ui/pages/settings.py))**:
  - Upgraded `TelemetryShieldEngine` to recognize Windows OS diagnostics/telemetry, GPU/OEM hardware telemetry, dev/IDE beacons, browser tracker endpoints, and telemetry-heavy executables on both socket flows and DNS/SNI/Browser Companion signals, feeding unified events directly into Audit Enterprise, Gibson 3D inspector cards, and reversible Windows OS privacy registry hardening.
- 🏙️ **Gibson 3D Map Top-Right IP Filter Dropdown & Right-Click Copy IP ([`ui/pages/cyber_map.py`](ui/pages/cyber_map.py), [`backend/cyber_map_engine.py`](backend/cyber_map_engine.py), [`ui/pages/packet_inspector.py`](ui/pages/packet_inspector.py))**:
  - Added a top-right corner **`👁️ IP Filter`** dropdown menu inside the 3D Gibson viewport with toggles to **Hide Blocked IPs** and monotonically hide IPs from **Last 1 Hour**, **Last 6 Hours**, **Last 12 Hours**, **Last Week**, or **Beginning of Time** (plus **Reset IP Filter Defaults**), synchronized across 3D nodes, conduits, radar minimap, and the Entity Directory.
  - Added **`📋 Copy IP (<ip>)`** right-click context menu actions across 3D Gibson nodes/conduits, the Entity Directory, Live Security Feed, Origin World Map, WHOIS/Traceroute tables, Attack Checker, Audit Enterprise tables, and 167 Forensics packet rows.
- ↺ **Complete Factory Reset to First-Launch Defaults ([`backend/factory_reset.py`](backend/factory_reset.py), [`backend/profiles_win.py`](backend/profiles_win.py), [`ui/app_win.py`](ui/app_win.py), [`ui/pages/settings.py`](ui/pages/settings.py), [`ui/tray_win.py`](ui/tray_win.py))**:
  - Added **`↺ Reset Everything to Defaults`** in **Settings → Policy Management & Diagnostics** and the **System Tray** menu to cleanly restore factory profiles (`Home`), settings, visual theme (`system`), Gibson 3D overlays/filters, firewall customization (`VitoriusFW_*`), Audit Enterprise SQLite ledger, Telemetry Shield overrides/OS posture, IP history, behavioral engines, and event logs.
- 🔧 **Reliability, Subprocess & UI Fixes ([`backend/core_win.py`](backend/core_win.py), [`backend/browser_shield.py`](backend/browser_shield.py), [`backend/miragenet.py`](backend/miragenet.py), [`ui/app_win.py`](ui/app_win.py))**:
  - Standardized UTF-8 safe decoding on Windows subprocess outputs, closed SQLite handles cleanly on all paths, fixed navigation shortcut registration (`Ctrl+0`–`Ctrl+9`), prevented stuck right-drag pan states after context menus, and ensured unique UUID MirageNet canary tokens with proper URL encoding.

</details>

<details>
<summary>📋 Earlier Highlights from v3.4.6 LadyZi</summary>

- 🎮 **Multiplayer Gaming Stability & Anti-Crash Safeguards ([`backend/exploit_shield.py`](backend/exploit_shield.py), [`backend/core_win.py`](backend/core_win.py), [`backend/network_safeguards.py`](backend/network_safeguards.py), [`backend/profiles_win.py`](backend/profiles_win.py), [`ui/app_win.py`](ui/app_win.py))**:
  - Removed system-wide `StrictHandleCheck` and `SEHOP` enforcement from the default `Recommended` Exploit Protection profile (reserving them for `Strict` mode only) to prevent `STATUS_INVALID_HANDLE` crashes in multiplayer games, DirectX overlays, and anti-cheats, and updated `Audit`/`Gaming` mode to explicitly revert intrusive system mitigations instead of leaving them active.
  - Eliminated profile-switch disconnects by batching `VitoriusFW_Prof_*` rule updates inside a single `HNetCfg.FwPolicy2` COM session (adding/updating rules before removing obsolete ones), updating `DefaultInboundAction`/`DefaultOutboundAction` only on mismatched profiles, and running profile switch OS sync in a serialized background worker.
  - Enabled `SteamClient`, `GamingPlatforms`, and `DiscordVoice` on the default `Home` profile, added `mDNS` and `UPnP` with `All`-adapter coverage to `Gaming`, expanded `GamingPlatforms` P2P/dedicated server ports (Unreal `7777-7784`, Riot `5000-5500`, EA/PSN `3658-3659`, Rockstar `6672`/`61455-61458`, Minecraft Bedrock `19132-19133`, Ubisoft `14000-14016`, general P2P `9000-9010`), and expanded anti-cheat/launcher/custom-library exemptions (`EA AntiCheat`, `SGuard64`, `GameMon`, `\SteamLibrary\`, `\Games\`, etc.).
- 🛑 **Alert-Only Default for Autonomous IP Blocking ([`backend/beacon_shaper.py`](backend/beacon_shaper.py), [`backend/lineage_guard.py`](backend/lineage_guard.py), [`backend/honeypot.py`](backend/honeypot.py), [`backend/core_win.py`](backend/core_win.py), [`data/default_config_win.json`](data/default_config_win.json))**:
  - Changed `BeaconEntropyShaper`, `LineageGuardEngine`, and `HoneypotManager` (`honeypot_ban_mode: "alert_only"`) to monitor and alert by default rather than silently adding `VitoriusFW_Block_IP_*` rules unless explicitly opted in (`auto_block_beacons`, `auto_block_lineage`), and added `WindowsFirewallCore.clear_blocked_ips()`.
- 🌍 **Gibson 3D Map Global Threat Propagation & Manual Blocking Controls ([`backend/geo_intel.py`](backend/geo_intel.py), [`ui/pages/cyber_map.py`](ui/pages/cyber_map.py))**:
  - Updated `sync_geo_attack_feed_db()` to batch-geolocate feed IPs lacking country codes (such as Blocklist.de lists) and fused `get_known_geo_attack_ips()` into `build_ranked_geolocations()` and `build_attack_report_from_cache()` so synced/cached global threats propagate immediately to **Geo Blocker**, **World Map hotspots**, and **Attack Checker**.
  - Added an **`⚔️ Sync Global Feeds`** button and per-IP selector (`combo_atk_ip`) with **`🚫 Block Selected IP`** / **`🟢 Unblock IP`** buttons and confirmation prompts on bulk-block actions so all global threat blocking remains strictly manual.

</details>

<details>
<summary>📋 Earlier Highlights from v3.4.5 LadyZi</summary>

- 📜 **Persistent Blocked IP Connection & Service History ([`backend/ip_history.py`](backend/ip_history.py), [`backend/monitor_win.py`](backend/monitor_win.py), [`backend/cyber_map_engine.py`](backend/cyber_map_engine.py), [`ui/pages/cyber_map.py`](ui/pages/cyber_map.py))**:
  - Tracks active socket flows, local processes/PIDs, ports, protocols, inbound/outbound directions, decoy traps, and resolved service names (`HTTPS`, `QUIC/HTTP3`, `SSH`, `RDP`, `MySQL`, `Steam`, etc.) in `IPConnectionHistoryStore` (`blocked_ip_history.json`).
  - Clicking any blocked IP on the Gibson 3D Map now displays its **Connection & Service History**, local apps, and services even after sockets close or across application restarts, and prioritizes blocked IPs inside the 3D topology so they are not crowded out by routine traffic.
- 🔓 **Reliable Firewall IP Unblocking & UI Sync ([`backend/core_win.py`](backend/core_win.py), [`ui/pages/cyber_map.py`](ui/pages/cyber_map.py), [`ui/pages/packet_inspector.py`](ui/pages/packet_inspector.py))**:
  - Upgraded `WindowsFirewallCore.unblock_ip()` to remove or carve out matching targets across canonical `VitoriusFW_Block_IP_*` / `VFW_Block_IP_*` rules, comma-separated multi-IP lists, COM `start-end` ranges, and `VitoriusFW_Block_Geo_*` CIDR allocations (using `address_exclude()`), with COM deletion/update fallbacks, resilient UAC verification, TrapNet/monitor stale-drop cleanup, and 167 Forensics **`Block` / `Unblock`** toggle synchronization.
- 🛡️ **Strict Manual-Only Scans & Gibson 3D Map Fixes ([`ui/pages/cyber_map.py`](ui/pages/cyber_map.py))**:
  - Enforced manual-only scan behavior so opening, refreshing, clicking/double-clicking 3D nodes or trace hops, switching dropdown IPs, or double-clicking Geo/Attack table rows never triggers automatic WHOIS, RDAP, Traceroute, PTR, or GeoIP network lookups.
  - Fixed `Camera Presets` context menu lambdas, added `GibsonCity3DWidget.leaveEvent` hover-card cleanup, prevented World Map HUD overlap with the top-left Telemetry card, clamped skyscraper roof alpha, avoided redundant World Map redraws and Geo table scroll resets, and added IPv6 event navigation.

</details>

<details>
<summary>📋 Earlier Highlights from v3.4.4 LadyZi</summary>

- 🔬 **167 Forensics — Integrated Packet Capture & Wire Forensics Sonar ([`backend/packet_analyzer.py`](backend/packet_analyzer.py), [`ui/pages/packet_inspector.py`](ui/pages/packet_inspector.py), [`ui/pages/cyber_map.py`](ui/pages/cyber_map.py))**:
  - Added the **🔬 167 Forensics** 3-pane packet dissector, embedded tab, and detachable pop-out workspace directly accessible from any IP, process tower, edge conduit, or context menu on the Gibson 3D Map (plus host-wide `*` capture).
  - Engineered a tiered Windows capture pipeline (`PacketCaptureSession`) featuring automatic **Npcap** (`wpcap.dll`) detection for L2 Ethernet, kernel BPF filters, and loopback capture, seamless **Windows Raw Socket (`SIO_RCVALL`)** capture with zero required external drivers, unelevated socket metadata fallback, and offline/online Npcap installer fetching integrated into [`requirements.txt`](requirements.txt), [`download_prerequisites.bat`](download_prerequisites.bat), and [`build/setup_win.py`](build/setup_win.py).
  - Built pure-Python L3/L4/L7 dissectors (IPv4/IPv6, TCP/UDP, ICMP/ICMPv6, DNS, HTTP, TLS ClientHello/ServerHello SNI+ALPN, QUIC, SSH/FTP/SMTP/SMB), rich display filters (`tls || dns`, `entropy > 7.5`, `ja3`, `anomaly`, `contains`), Follow-Stream reassembly, standard `.pcap` import/export, **Wire Forensics Sonar** (TLS JA3 process-mismatch checks, cleartext secret-leak & binary transfer alerts, DNS Tunneling/DGA entropy detection, Exfil-Sonar TX/RX ratio analysis, and Micro-Beacon cadence jitter detection), and 1-click **`🚫 Block IP`** / **`💀 Kill PID`** countermeasures.
- 📡 **Complete Inbound Connection Visibility Engine ([`backend/monitor_win.py`](backend/monitor_win.py), [`backend/cyber_map_engine.py`](backend/cyber_map_engine.py))**:
  - Upgraded `classify_connection_direction()` to accurately separate `INBOUND`, `OUTBOUND`, `INTERNAL`, `LISTEN`, and `UNBOUND` socket flows across local services, ephemeral sockets, and loopback connections.
  - Added real-time Windows Firewall `pfirewall.log` incremental tailing (`_PfirewallLogTailer`), an elevated passive inbound SYN/UDP/ICMP socket observer (`get_recent_inbound()`), and TrapNet™/MirageNet™ decoy ingestion so short-lived probes and firewall-dropped inbound attempts appear live on the Gibson 3D Map and `INBOUND` lens.
- 🎨 **Gibson 3D Threat & Selection Color Logic + Flashing Geo-Attack Alarm ([`ui/pages/cyber_map.py`](ui/pages/cyber_map.py), [`backend/cyber_map_engine.py`](backend/cyber_map_engine.py), [`backend/geo_intel.py`](backend/geo_intel.py))**:
  - **Interactive Selection Highlighting:** Selecting any IP, process tower, service, or socket conduit highlights all connected 3D edges in bright **Green (`#22c55e`)** for immediate path tracing.
  - **Infected & Geo-Attack Highlighting:** Compromised processes, tripped HoneyTokens, Ransomware/Memory shield alerts, and C2 beacons render in bright **Red (`#ff3b3b`)**, while active/recent matches against `get_known_geo_attack_ips()` (SANS ISC DShield, Abuse.ch Feodo Tracker, Blocklist.de) elevate to **Darker Red (`#991b1b`)** with pulsing rings.
  - **Flashing Geo-Attack Alarm:** Added the flashing **`🚨 GEO-ATTACK`** alert button (`btn_geo_alarm`) directly beside **`⏭️ Auto-Scan`** in the Gibson 3D toolbar whenever a Geo-Attack Database IP connects or attempts an inbound probe, enabling 1-click camera focus and threat inspection.

</details>

<details>
<summary>📋 Earlier Highlights from v3.4.0 LadyZi</summary>

- ⚡ **O(log N) Geo-Block & Firewall Rule Indexing ([`backend/core_win.py`](backend/core_win.py), [`backend/cyber_map_engine.py`](backend/cyber_map_engine.py), [`backend/geo_intel.py`](backend/geo_intel.py))**:
  - Replaced linear per-call CIDR parsing in `WindowsFirewallCore.is_ip_blocked()` with an epoch-versioned sorted interval & exact-IP lookup index (`_get_rule_index`, `_merge_intervals`, `_range_covered_by_intervals`, `is_ip_in_rule_index`) shared across `MonitorPage`, `CyberMapTelemetryEngine`, and `check_attack_origins_to_known_networks()`, cutting IP/CIDR block checks from ~250 ms/call to ~0.003 ms/call even with 40,000+ Geo-Block CIDRs loaded.
  - Added fast IPv4 bit-math + netmask lookup and LRU caching in `_format_com_remote_addresses()`, cross-cached `rules_False` → `rules_True` rule lists (`list_all_rules` 15 s cache), released COM `IUnknown` references cleanly before `CoUninitialize()`, deduplicated IP block checks in Attack-Origin Checker, and cached transient `AccessDenied`/`NoSuchProcess` PID misses in [`backend/monitor_win.py`](backend/monitor_win.py).
- 🏙️ **Smooth Non-Blocking Gibson 3D Map & Geo Blocker UI ([`ui/pages/cyber_map.py`](ui/pages/cyber_map.py), [`ui/pages/rules.py`](ui/pages/rules.py))**:
  - Removed synchronous Geo Blocker firewall enumeration from `CyberMapPage.__init__`, moved `build_ranked_geolocations()` onto the background telemetry worker, consolidated hotspot and Geo Blocker ranking updates (`_sync_geo_and_world_views`), and deferred 196-row table rebuilds unless the Geo Blocker sub-tab is active.
  - Added static `QPixmap` caching in `GibsonCity3DWidget` (backdrop) and `_WorldMapCanvas` (coastlines, graticule, markers, hotspots), precomputed edge Bezier geometry with cached `drawPolyline` rendering, single-pass 3D cube corner projection, batched grid/floor lines, minimized/hidden frame pause, and truncated multi-CIDR cell labels in `RulesPage`.
- 🚀 **Fast In-Process Native Launcher & Elevation Verification ([`build/launcher_win.cs`](build/launcher_win.cs), [`CrazyAlchemy.exe`](CrazyAlchemy.exe), [`backend/elevation_win.py`](backend/elevation_win.py), [`main_win.py`](main_win.py))**:
  - Replaced dual `schtasks.exe` subprocess spawns in `TryRunScheduledTask` with in-process Task Scheduler 2.0 COM (`Schedule.Service`) check & launch, added Windows Registry `PythonCore` fast interpreter lookup (`FindPythonFromRegistry`), suppressed duplicate missing-task queries via `CRAZY_ALCHEMY_TASK_MISS`, and verified `expected_dir` inside `dispatch_elevated_bypass_task()`.

</details>

<details>
<summary>📋 Earlier Highlights from v3.3.9 LadyZi</summary>

- 🌍 **ALCHEMAP™ Gibson 3D Map — Top-Right Origin World Map HUD & Manual IP Selection ([`ui/pages/cyber_map.py`](ui/pages/cyber_map.py), [`backend/geo_intel.py`](backend/geo_intel.py), [`data/default_config_win.json`](data/default_config_win.json))**:
  - Embedded a live vector **Origin World Map** overlay (`GibsonWorldMapOverlay`, `_WorldMapCanvas`) in the top-right corner of the 3D Gibson canvas (toggleable via **`🌍 World Map`** or `G`), rendering vectorized world coastlines, threat/attack hotspots, animated target radar rings, and curved geodesic arcs to the originating IP's geolocation.
  - Added explicit manual control when an IP or process tower is selected: an editable IP selector (`combo_ip`) listing all connected remote IPs for the selected node, a **`Manual` / `Auto`** mode toggle (`gibson_world_map_manual_only: true` by default), a **`📍 Check`** button, and a **`🏳️`** manual country assignment/override menu.
  - Added **`🌍 Check in World Map`** actions across the right panel (**Inspector** actions for remote hosts, process towers, and socket conduits, plus the **WHOIS & Trace** tab and 3D canvas context menus), backed by multi-provider fallback geolocation (`GeoJS` → `ipwho.is` → RIR WHOIS/RDAP + offline telemetry fallback).
- 🚫 **Geolocation IP Blocker — Ranked Most Dangerous → Least Dangerous ([`backend/geo_intel.py`](backend/geo_intel.py), [`backend/core_win.py`](backend/core_win.py), [`service/vitorius_service.py`](service/vitorius_service.py), [`backend/cyber_map_engine.py`](backend/cyber_map_engine.py))**:
  - Added the **`🌍 Geo & Attacks`** tab (`🚫 Geo Blocker`) to the Gibson 3D right drawer, ranking 196 countries/territories strictly from **Most Dangerous → Least Dangerous** using multi-factor cyber-risk scores (scanner/botnet density, abuse/bulletproof hosting, malware C2 prevalence, brute-force volume) dynamically fused with live TrapNet, MirageNet, C2 Beacon, firewall, and Attack-Origin Checker telemetry.
  - Supports instant blocking of observed threat IPs or full RIR country IPv4 CIDR allocations (`fetch_country_cidrs` + `collapse_country_cidrs` via RIPEstat) packed into chunked Windows Firewall rules (`VitoriusFW_Block_Geo_<CC>_*` via `HNetCfg.FwPolicy2` COM, `netsh`, and `BLOCK_GEO` / `UNBLOCK_GEO` Service IPC) with automatic RFC1918, loopback, and public/active DNS resolver exclusion guards.
- 🔥 **Multi-Source Known-Network Attack-Origin Checker ([`backend/geo_intel.py`](backend/geo_intel.py), [`ui/pages/cyber_map.py`](ui/pages/cyber_map.py), [`build/build_win.spec`](build/build_win.spec))**:
  - Added the **`🔥 Attack Checker`** view inside Gibson 3D Map's **`🌍 Geo & Attacks`** drawer to analyze which geolocations originate the most attacks against known networks (All Known Networks, This Host & Local Subnets, SSH/Remote Access `:22/:23/:3389`, Botnet C2, Web Brute-Force, or custom CIDR/IP filters).
  - Aggregates local host shields (TrapNet, MirageNet CanaryPoison & TuringHoneypot shells, Beacons, Firewall logs/blocks, NIC subnets) concurrently with global threat feeds (SANS ISC DShield, Abuse.ch Feodo Tracker, Blocklist.de `ssh`/`bruteforcelogin`/`bots`), performing batch GeoJS resolution plus RDAP/WHOIS fallback for unresolved IPs and projecting attack hotspots directly onto the top-right World Map.

</details>

<details>
<summary>📋 Earlier Highlights from v3.3.8 LadyZi</summary>

- 🎯 **ALCHEMAP™ Gibson 3D Map — Manual-Only Target IP Scanning & Reduced Network Overhead ([`ui/pages/cyber_map.py`](ui/pages/cyber_map.py), [`backend/net_intel.py`](backend/net_intel.py), [`data/default_config_win.json`](data/default_config_win.json))**:
  - Disabled automatic target IP scans by default (`gibson_manual_ip_scan_only: true`), stopping background multi-IP WAN WHOIS sweeps on refresh ticks as well as automatic WHOIS lookups when double-clicking `remote_host` towers, traceroute hops, or pressing Enter in the target IP box.
  - Added explicit manual scan controls in the Gibson 3D top bar (**`⏭️ Auto-Scan: OFF`** + **`🎯 Scan Target IP`** menu), canvas context menus, Inspector actions, and **WHOIS & Trace** tab (**`🎯 Scan Target`**, **`🔍 WHOIS`**, **`🛰️ Traceroute`**), plus opt-in **Resolve PTR DNS** (`gibson_trace_resolve_ptr: false`, `gibson_whois_include_ptr: false`) so `tracert -d` and manual WHOIS skip intermediate router and reverse-DNS probes unless enabled.
- 🔑 **Portable Mode, Abuse.ch Auth-Key Persistence & Full Feed Sync Reliability ([`backend/paths.py`](backend/paths.py), [`backend/profiles_win.py`](backend/profiles_win.py), [`backend/antivirus_updater.py`](backend/antivirus_updater.py), [`backend/antivirus.py`](backend/antivirus.py), [`main_win.py`](main_win.py), [`ui/pages/antivirus.py`](ui/pages/antivirus.py), [`ui/pages/settings.py`](ui/pages/settings.py))**:
  - Added self-contained portable runtime path handling when running via `CrazyAlchemy.exe`, unified Abuse.ch / MalwareBazaar Auth-Key resolution across installed/portable configs and Registry storage, triggered initial full database synchronization automatically when an Auth-Key is configured, and hardened multi-entry `full.csv.zip` streaming and retry handling.
- 🛠️ **Installer Hardening & Complete Windows Trace / Taskbar Removal ([`setup.bat`](setup.bat), [`build_setup_exe.bat`](build_setup_exe.bat), [`download_prerequisites.bat`](download_prerequisites.bat), [`build/setup_win.py`](build/setup_win.py), [`backend/elevation_win.py`](backend/elevation_win.py), [`backend/uninstaller.py`](backend/uninstaller.py), [`uninstall.bat`](uninstall.bat), [`build/installer.iss`](build/installer.iss))**:
  - Hardened installer and `setup.exe` Python interpreter detection (bypassing WindowsApps aliases), shortcut `AppUserModelID` stamping, and silent UAC-free scheduling.
  - Upgraded the standalone uninstaller and `uninstall.bat` to unpin Windows 11/10 Taskbar and Start Menu pins across user profiles (`Taskband` cleanup & Shell COM unpinning), remove services, firewall rules, registry/notification traces, caches, and logs, and safely self-delete installation folders.

</details>

<details>
<summary>📋 Earlier Highlights from v3.3.7 LadyZi</summary>

- 🕒 **System Local Time Synchronization Across Backend, Databases & UI ([`backend/time_utils.py`](backend/time_utils.py), [`backend/`](backend/), [`ui/pages/`](ui/pages/))**:
  - Replaced hardcoded UTC timestamps and raw string slicing with timezone-aware local system ISO-8601 timestamps across Firewall Logs, CSV exports, Quarantine Vault, Signature Updater, DarkWeb Monitor, Offline Scanner, Browser Shield, and UI Status Views (with DST-preserving parsing and automatic UTC-to-local migration for legacy records).
- 🛡️ **Precision Antivirus False-Positive & Self-Detection Hardening ([`backend/antivirus.py`](backend/antivirus.py), [`backend/antivirus_updater.py`](backend/antivirus_updater.py), [`backend/chronovault.py`](backend/chronovault.py), [`backend/ghostgate.py`](backend/ghostgate.py), [`data/signatures/rules/`](data/signatures/rules/), [`backend/paths.py`](backend/paths.py))**:
  - Eliminated self-detection and external AV false flags on [`backend/antivirus.py`](backend/antivirus.py) (previously triggered as an infostealer due to plaintext/base64 heuristic indicators) via runtime `_sig()` decoding, and normalized relative/symlink paths in `is_signature_or_rule_file()`, `is_antivirus_program_file()`, and `is_excluded()`.
  - Eliminated false positives across Engines 1–3 and YARA rules (`infostealers.yar`, `miners.yar`, `ransomware.yar`): gated PE classification with real `PE\x00\x00` checks, scanned `.hta` as executable scripts, required multi-signal extortion/payment corroboration for `Ransomware.GenericNote`, exempted `vssadmin delete shadows ... /oldest` rotation scripts and standalone `bcdedit` provisioning flags, tightened cryptominer JSON-RPC checks, rejected trivial empty/whitespace hashes in [`SignatureUpdater`](backend/antivirus_updater.py) and `_lookup_hash_record()`, prevented MD5 matches from overriding differing SHA-256 entries, and shielded signed binaries & static assets from bulk mirror noise.
  - Added OpenDocument (`.odt`, `.ods`, `.odp`), `.sqlite`, `.kdbx`, `.bmp`, and `.psd` magic headers to [`ChronoVaultEngine`](backend/chronovault.py), expanded [`GhostGateEngine`](backend/ghostgate.py) dynamic JIT/WebEngine module exemptions, switched ChronoStasis PNG EOF inspection to `rfind()`, and kept runtime `.yar` rules synchronized via SHA-256 verification in `ensure_seeded_data()` and [`OfflineScanManager`](backend/offline_scanner.py).
- 🎨 **Unified `crazy_alchemy.jpg` Branding & Native Taskbar Pinning ([`CrazyAlchemy.exe`](CrazyAlchemy.exe), [`build/launcher_win.cs`](build/launcher_win.cs), [`data/icons/`](data/icons/), [`ui/taskbar_win.py`](ui/taskbar_win.py), [`build/setup_win.py`](build/setup_win.py))**:
  - Regenerated multi-resolution desktop, window, taskbar, tray (`crazyalchemy.ico`, `crazyalchemy-panic.ico`), and browser extension icons directly from `crazy_alchemy.jpg` and removed legacy shield SVGs/ICOs.
  - Added the native `CrazyAlchemy.exe` launcher and stamped `System.AppUserModel.ID` + `Relaunch*` properties onto shortcuts and the Qt HWND so Desktop/Start Menu shortcuts can be dragged directly to the Windows 11 Taskbar and pinned via right-click with zero duplicate taskbar icons.

</details>

<details>
<summary>📋 Earlier Highlights from v3.3.6 LadyZi</summary>

- 🏙️ **ALCHEMAP™ Gibson 3D Map — Reset View, Tactical HUD, Radar Minimap & Full Node Interactivity ([`ui/pages/cyber_map.py`](ui/pages/cyber_map.py), [`backend/cyber_map_engine.py`](backend/cyber_map_engine.py), [`backend/net_intel.py`](backend/net_intel.py))**:
  - Added a one-click **`↺ Reset Map`** control (toolbar, right-click menu, and `R` hotkey) plus **`GibsonCity3DWidget.reset_view_state()`** to cleanly restore default **Gibson Flyover** camera orbit/pan/zoom/tilt, clear search/zone/traffic filters, reset Blast Radius and traceroute overlays, return selection to `core:citadel`, and unwrap accumulated camera yaw via shortest-path angular interpolation with strict pan bounds and near-plane 3D clipping.
  - Refactored the top command bar into a compact 3-row responsive layout (`minimumSizeHint` width `<= 760 px`), added **Zone Filtering** (`ALL`, `INSIDE`, `PERIMETER`, `OUTSIDE`), opt-in **`🌐 Enrich`** cache-backed WHOIS/PTR annotation, **`📸 Export`** PNG/JSON telemetry capture, and full Inspector action coverage across `citadel`, `remote_host`, `service_pod`, `orbital_intel`, and `port_gate` nodes plus clickable **Security Event Feed** navigation.
  - Upgraded the 3D viewport with an interactive click-to-pan 2D **Tactical Radar Minimap**, top-left **RX/TX & EAPM Telemetry Sparkline HUD**, hover inspection cards, right-click context menus (`contextMenuEvent`), keyboard navigation (`Space`, `B`, `M`, `L`, `1–5`, `R`, `Esc`), **MirageNet** shell conduits & **Financial Bastion** Citadels rings, and non-blocking `get_cached_ptr()`/`get_cached_whois()` enrichment.
- 🛡️ **Verified IP Blocking, Rule Sync & Process Termination Across the Suite ([`backend/core_win.py`](backend/core_win.py), [`service/vitorius_service.py`](service/vitorius_service.py), [`ui/pages/cyber_map.py`](ui/pages/cyber_map.py), [`ui/pages/monitor.py`](ui/pages/monitor.py), [`ui/pages/rules.py`](ui/pages/rules.py))**:
  - Hardened IPv4/IPv6/CIDR normalization (`_normalize_ip_or_cidr`, IPv4-mapped `::ffff:x.x.x.x` unwrapping, loopback/broadcast guards), added `WindowsFirewallCore.is_ip_blocked()` and `remote_ip` rule parsing in COM/`netsh` `list_all_rules()`, and verified post-action firewall state with clean fallback escalation (direct COM/`netsh` → `VitoriusFirewallService` IPC → UAC elevation) across `block_ip`, `unblock_ip`, and `toggle_rule_enabled`.
  - Introduced shared `terminate_process_pid()` (enabling `SeDebugPrivilege`, `psutil` terminate/kill verification, `taskkill /F /PID`, `KILL_PID` Service IPC, and UAC escalation) wired into **Gibson 3D Map** (`_action_kill_pid`) and **Network Monitor** (`_kill_pid` in Live Sockets & ChainGuard), plus dead-PID pruning in `CyberMapTelemetryEngine` and `MonitorPage` so terminated processes never linger as ghost skyscrapers.
- **Desktop UI, Diagnostics & Security Hardening**: Respected `auto_refresh`, instant profile refresh, bidirectional ICMP block toggle, ChronoVault path snapshot fix, bundled browser icon lookup, verified IP blocking, process termination, and Gibson 3D Map Reset View & Radar Minimap.

</details>

<details>
<summary>📋 Earlier Highlights from v3.3.5 LadyZi</summary>

- 🌐 **Gibson 3D Map IP WHOIS Lookup & Live 3D Traceroute ([`backend/net_intel.py`](backend/net_intel.py), [`ui/pages/cyber_map.py`](ui/pages/cyber_map.py))**:
  - Added a pure-stdlib network intelligence engine supporting strict IPv4/IPv6 normalization, offline RFC/LAN/CGNAT detection, TCP port 43 WHOIS referral traversal (IANA -> RIR), HTTPS RDAP fallback & field enrichment, bounded reverse-DNS PTR resolution, and cancellable streaming `tracert` / `traceroute` execution.
  - Integrated a dedicated **`🌐 WHOIS & Trace`** tab into the Gibson 3D right command drawer alongside direct **WHOIS Lookup** and **Traceroute** shortcuts on `remote_host` nodes, conduit edges, process peer IPs, and intermediate router hops.
  - Projects live and completed traceroute hops across the 3D Gibson void from `core:citadel` over the Firewall Perimeter Wall to the destination horizon beacon with animated probe particles and raw WHOIS inspection.
- 🏙️ **Gibson 3D Map Telemetry & Viewport Fixes ([`backend/cyber_map_engine.py`](backend/cyber_map_engine.py), [`ui/pages/cyber_map.py`](ui/pages/cyber_map.py))**:
  - Repaired `BeaconEntropyShaper` `"proc|ip:port"` parsing, IPv4-mapped IPv6 normalization (`::ffff:x.x.x.x`), IPv6 CIDR rule reconstruction, per-process `LISTEN` directional classification, active TrapNet decoy socket routing, `LineageGuard`/`ExploitShield` node inclusion, top-120 remote monolith prioritization, and snapshot locking.
  - Moved snapshot polling onto an asynchronous worker thread to keep the 33 ms 3D viewport smooth, fixed Remote Host Inspector connection listings and Blast Radius edge dimming (including isolated nodes and selected edges), deflected blocked flows precisely at the perimeter shield ring, and added Flyover/Reset camera controls plus stale-selection recovery.
- 🛠️ **Desktop UI, Diagnostics & Build Fixes ([`ui/app_win.py`](ui/app_win.py), [`ui/pages/rules.py`](ui/pages/rules.py), [`ui/pages/settings.py`](ui/pages/settings.py), [`backend/chronovault.py`](backend/chronovault.py), [`build/build_win.spec`](build/build_win.spec))**:
  - Respected the `auto_refresh` setting during main window initialization, refreshed the active page immediately after switching profiles, converted Firewall **Block Ping (ICMP)** into a bidirectional block/allow toggle synced with profile configuration, corrected `ChronoVault` active path-snapshot reporting, and fixed bundled browser icon path lookup and PyInstaller bundling (`data/icons/browsers/*.png`, `backend.net_intel`).

</details>

<details>
<summary>📋 Earlier Highlights from v3.3.4 LadyZi</summary>

- 🛡️ **Antivirus False-Positive Reduction & Detection Accuracy ([`backend/antivirus.py`](backend/antivirus.py), [`backend/rules/`](backend/rules/))**:
  - Added Authenticode and Windows SHA-256 catalog trust verification resilient to offline revocation checks, and updated PE heuristic entropy inspection to analyze executable PE sections rather than raw 1 MB blobs or signed resource/installer sections.
  - Tightened YARA rule patterns across `rules/*.yar` and suppressed `Trojan.Generic` false positives for verified signed binaries and community-mirror entries without corroborated malicious signals.
  - Fixed cross-process `QuarantineManager` exclusion synchronization between GUI and background service processes, resolved `scan_directory()` scanning behavior on non-suite `rules/` paths, and repaired `ChronoStasis` false positives on Motion Photos, timestomping heuristics, process ghosting checks, and hotspot `PermissionError` handling.
- 🧠 **Memory, Ransomware, Email & Exploit Shield Precision ([`backend/network_safeguards.py`](backend/network_safeguards.py), [`backend/ghostgate.py`](backend/ghostgate.py), [`backend/email_shield.py`](backend/email_shield.py), [`backend/chronovault.py`](backend/chronovault.py), [`backend/exploit_shield.py`](backend/exploit_shield.py))**:
  - Unified JIT and dynamic-code runtime exemptions (`JIT_AND_DYNAMIC_CODE_PROCESSES`) including CLR and WebView2 processes across `GhostGate` and memory scans.
  - Added benign cache exemptions and accurate return-status checks in `EmailClientShield` (Outlook, Olk, Mailbird, eM Client) and protected `ChronoVault` against temporary save files and intact-magic document saves.
  - Improved `ExploitShield` CLI argument tokenization and `Audit` mitigation preservation, plus tightened `LineageGuard`, `ChainGuard`, `AppPrint`, and `BrowserShield` detection logic.
- ⚙️ **Defender Compatibility, Telemetry, Deception & Clean Packaging ([`backend/defender_manager.py`](backend/defender_manager.py), [`backend/adaptive_profiles.py`](backend/adaptive_profiles.py), [`backend/honeypot.py`](backend/honeypot.py), [`backend/darkweb_monitor.py`](backend/darkweb_monitor.py), [`backend/uninstaller.py`](backend/uninstaller.py), [`build/`](build/))**:
  - Fixed `WindowsDefenderManager` registry value handling (`REG_SZ "0"` and `passive_secondary` default compatibility), refined `AegisChameleon` EAPM and `DevLease` firewall rule uniqueness, and improved `TrapNet` honeypot and `DarkWebMonitor` resilience.
  - Scoped uninstallation cleanly in [`backend/uninstaller.py`](backend/uninstaller.py), [`build/setup_win.py`](build/setup_win.py), [`build/installer.iss`](build/installer.iss), and [`uninstall.bat`](uninstall.bat) so pre-existing OS firewall rules and mitigations are preserved, and disabled UPX packing (`upx=False`) in PyInstaller specs to avoid AV false flags.

</details>

<details>
<summary>📋 Earlier Highlights from v3.3.3 LadyZi</summary>

- 🏙️ **ALCHEMAP™ Gibson 3D Cyber-City Telemetry Map ([`backend/cyber_map_engine.py`](backend/cyber_map_engine.py), [`ui/pages/cyber_map.py`](ui/pages/cyber_map.py), [`ui/pages/dashboard.py`](ui/pages/dashboard.py), [`ui/pages/monitor.py`](ui/pages/monitor.py))**:
  - OpenGL-free 3D city projection built on PyQt6 `QPainter` that fuses live host processes, companion servers, Windows Firewall zones, internal loopback/IPC links, outbound/inbound sockets, TrapNet decoys, BeaconShaper detections, and ChainGuard alerts into one spatial telemetry graph.
  - Supports directional traffic lenses (`ALL`, `OUTBOUND`, `INBOUND`, `INTERNAL`, `THREATS`), **Blast Radius** causal tracing, camera presets, search/focus navigation, and direct IP/process containment actions from the 3D view.
- 🎮 **Online Gaming & Anti-Cheat Stability Hardening ([`backend/network_safeguards.py`](backend/network_safeguards.py), [`backend/beacon_shaper.py`](backend/beacon_shaper.py), [`backend/core_win.py`](backend/core_win.py), [`backend/monitor_win.py`](backend/monitor_win.py), [`backend/exploit_shield.py`](backend/exploit_shield.py), [`backend/ghostgate.py`](backend/ghostgate.py), [`backend/antivirus.py`](backend/antivirus.py))**:
  - Expanded the `Gaming` profile firewall scope from `Private` to `Private,Public` (with automatic migration of legacy `config.json` profiles in [`backend/profiles_win.py`](backend/profiles_win.py)) and added `3478-3481/UDP` STUN/NAT rules so Gaming ports stay active even on `Public`-categorized Windows adapters.
  - Added COM rule diffing (`DISPATCH_PROPERTYGET` on `HNetCfg.FwPolicy2`) in `WindowsFirewallCore.apply_profile_rules()` and `get_panic_mode()` to eliminate startup `netsh` rule churn and periodic CLI polling stalls.
  - Restricted `BeaconEntropyShaper` to TCP sessions (`cv < 0.28 and peak_power >= 0.78` over `>= 10` intervals), stayed alert-only in `Gaming` mode, and exempted gaming/anti-cheat/Authenticode-signed binaries, UDP sockets, RFC1918/CGNAT subnets, and active Windows DNS servers from automatic IP banning across `BeaconShaper`, `LineageGuard`, and `TrapNet`.
  - Preserved `"Audit"` exploit protection across restarts when `Gaming` is active ([`main_win.py`](main_win.py)) and protected game/anti-cheat/overlay runtimes from false-positive BYOVD kills, `OpenProcess(PROCESS_VM_READ)` memory probing, and `SuspendThread` inspection.
- 📦 **Expandable Quarantine Vault UI ([`ui/pages/antivirus.py`](ui/pages/antivirus.py)) & Theme Fix ([`ui/styles.py`](ui/styles.py))**:
  - Removed the `240px` vertical cap on **Quarantine Vault (Isolated Files)** (`360px` default, persistent height, `↕ +200px`, `↕ Fit All`, and a bottom vertical drag handle) and repaired Dark Theme QSS brace formatting.

</details>

<details>
<summary>📋 Earlier Highlights from v3.2.2 LadyZi</summary>

- 🚨 **Panic Mode Unpausing & Lockdown Recovery ([`backend/core_win.py`](backend/core_win.py), [`backend/admin_auth.py`](backend/admin_auth.py), [`service/vitorius_service.py`](service/vitorius_service.py), [`ui/app_win.py`](ui/app_win.py))**:
  - Fixed race conditions, GPO/COM profile masks (`CurrentProfileTypes`), stale `panic_mode` caches via monotonic `_cache_epoch`, and duplicate/legacy rule cleanup so unpausing / lifting **Panic Lockdown** reliably removes all panic rules and restores outbound traffic across GUI, Dashboard, Tray, UAC elevation, and Background Service IPC.
  - Added retry-capable named pipe IPC (`send_service_ipc_request()`), serialized panic state locks (`_panic_op_lock`), and re-entrancy click-drain protection in the desktop window.
- 📡 **Full 8-Tab Network Monitor Hardening & Verification ([`ui/pages/monitor.py`](ui/pages/monitor.py), `backend/`)**:
  - **Live Sockets & Bandwidth (`monitor_win.py`)**: Stabilized `WindowsBandwidthTracker` over a minimum `0.5s` sampling window so GUI polls never snap rates to `0.0 KB/s`; added IPv6 `::` wildcard filtering, immediate `refresh_now()` polling, `PID` wait+kill escalation, and scroll-preserving diffed table updates across all tabs.
  - **TrapNet™ & MirageNet™ (`honeypot.py`, `miragenet.py`)**: Verified actual socket binds in `add_trap_port()` / `apply_preset()` before reporting decoys active, synchronized `HoneyTokenManager` canary operations and `MirageNetEngine.generate_quantum_tarpit_response()`, secured intrusion banning, and added live Enable/Pause controls plus `CanaryPoison` polymorphic token generation (`generate_canary_poison_tokens()`) in the MirageNet™ Hub.
  - **ChainGuard™ & AppPrint™ (`chainguard.py`, `appprint.py`)**: Added live stats/status headers, deterministic ChainGuard deduplication with a **Historical Lineage Events** sub-tab, and a dedicated AppPrint™ **Behavioral Drift Alerts** table showing anomaly telemetry.
  - **DarkWeb Exposure & Anti-Exploit Shield (`darkweb_monitor.py`, `exploit_shield.py`)**: Preserved DarkWeb account filters and live-sync banners across 4-second refreshes, added serialized sync locking and remote API failure diagnostics, added Registry-backed Defender ASR status sync, prevented unapplied Exploit Shield profiles from mutating caches on failure, and added per-feature System Mitigation / Core Isolation toggles.
  - **LineageGuard™ & C2 Beacon FFT Shaper (`lineage_guard.py`, `beacon_shaper.py`)**: Fixed IPv6 target slicing on firewall callbacks, added parent-PID cycle guards and 60s violation deduplication, verified real tarpit/block return status (`_tarpit_c2_endpoint()`), bounded historical buffers, and added Enable/Pause & Reset controls in Tabs 7 & 8.

</details>

<details>
<summary>📋 Earlier Highlights from v3.2.1 LadyZi</summary>

- 🛡️ **Reliable Quarantine Removal & Re-Scan Isolation (`backend/antivirus.py`, `backend/realtime_shield.py`, `ui/pages/antivirus.py`)**:
  - Upgraded `QuarantineManager` to strip Windows Read-Only, Hidden, and System attributes (`SetFileAttributesW`), terminate locking processes across executables, loaded DLL memory maps, open handles, script command lines, and Windows Restart Manager (`rstrtmgr.dll`), repair restrictive NTFS ACLs, atomically relocate stubborn files into hidden vault tombs (`MoveFileExW`), and safely truncate locked payloads or verify Win32 reboot-deletion scheduling before marking items isolated (`isolated` vs. `pending_reboot` with automatic post-reboot reconciliation).
  - Replaced plain blocking file reads with delete-sharing binary opens (`FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`) so scanner threads never cause `WinError 32` delete failures, added 64 KB chunked authenticated vault encryption (`VFWQ2`), excluded quarantine vault directories from recursive scans, and updated UI/event logging to report real quarantine failures instead of claiming unisolated files were quarantined.
- 🔄 **Full Streaming Malware Signature Synchronization (`backend/antivirus_updater.py`, `ui/pages/antivirus.py`)**:
  - Removed fixed `2 MB` and `10 MB` byte-range caps (`Range: bytes=0-...`) that previously fetched only small overlapping hash chunks on repeated updates.
  - Added dynamic GitHub Tree API shard discovery (with sequential probing fallback across `full-hash-sha256-*`, `full-hash-md5-*`, and `sources/*`), full gzip/deflate line streaming directly into SQLite WAL-mode transactions, ETag and Git blob-SHA deduplication in `feed_state` so interrupted feeds retry cleanly while unchanged shards are skipped, O(1) `total_changes` accounting, rich MalwareBazaar/ThreatFox/Seed metadata enrichment, and live UI progress telemetry protected from timer overwrites.

</details>

<details>
<summary>📋 Earlier Highlights from v3.1.7 LadyZi</summary>

- 🧱 **Application Allow / Block Reliability & Live Scanner Synchronization**:
  - Fixed the bug where allowing a previously blocked application could leave Windows Firewall Block rules active while displaying **Allowed** in the UI: [`AppsPage._toggle_app_permission`](ui/pages/apps.py) verifies `unblock_app()` / `remove_port_rule()` success before updating status, enables explicit Allow rules automatically under Block-Outbound postures, and syncs cached scanner states directly with live Windows Firewall rules.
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

</details>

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
┌───────────────────┐   ┌───────────────────┐           ┌───────────────────┐   ┌───────────────────┐
│ Windows Firewall  │   │    Tri-Engine     │           │     TrapNet       │   │  Browser Shield   │
│  Orchestration    │   │ Antivirus & YARA  │           │ Active Deception  │   │  & Ad-Block Hub   │
├───────────────────┤   ├───────────────────┤           ├───────────────────┤   ├───────────────────┤
│ • netsh & COM     │   │ • WAL Hash DB     │           │ • 9 Decoy Sockets │   │ • Chrome/Edge/Brv │
│ • Panic Lockdown  │   │ • Full Feed Sync  │           │ • Canary Baits    │   │ • Firefox / Opera │
│ • Socket Monitor  │   │ • Locked-File Fix │           │ • Auto-Banning    │   │ • Telemetry Strip │
│ • 5 Profiles      │   │ • Offline Cleaner │           │ • Payload Sniffer │   │ • DNS-Level Drop  │
└───────────────────┘   └───────────────────┘           └───────────────────┘   └───────────────────┘
         │                        │                               │                        │
         └────────────────────────┼───────────────────────────────┼────────────────────────┘
                                  │
         ┌────────────────────────┴───────────────────────────────┐
         ▼                                                        ▼
┌───────────────────────────────────────┐        ┌───────────────────────────────────────┐
│     Novel Breakthrough Defenses       │        │   Adaptive & Spatial Cyber Map        │
├───────────────────────────────────────┤        ├───────────────────────────────────────┤
│ • ChronoVault™ CoW Ransomware Rollback│        │ • ALCHEMAP™ Gibson 3D Cyber-City Map  │
│ • GhostGate™ Unbacked Stack Telemetry │        │ • AegisChameleon™ & Financial Bastion │
│ • LineageGuard™ LOLBin Ancestry Shield│        │ • MirageNet™ Virtual Decoy Shell/Maze │
│ • BeaconEntropyShaper™ C2 Tarpit      │        │ • Gaming & Anti-Cheat Net Safeguards  │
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
- **Local Hash Signature SQLite Database + Full Streaming Sync:** WAL-mode SQLite database seeded with curated baseline threat hashes (SHA-256 and MD5) and updated via complete streaming synchronization (scheduled every 2, 5, 12, or 24 hours, on-demand incremental updates, or Full Database Update) across dynamically discovered community hash shards (`romainmarcoux/malicious-hash` SHA-256/MD5 feeds) and Abuse.ch MalwareBazaar, ThreatFox, and URLhaus repositories, using ETag and Git-SHA verification so unchanged feeds skip cleanly while modified shards stream in full.
- **YARA Dynamic Heuristic Scanner:** Embedded YARA v4.3+ ruleset tuned for malicious payloads, process injection tools, ransomware ransom notes, infostealers, Discord token extractors, and cryptocurrency miners, reading files with `FILE_SHARE_DELETE` compatibility.
- **Shannon Entropy & PE Masquerading Analysis:** Deep Portable Executable (PE) inspection calculating executable-section entropy (> 7.45) with Authenticode trust awareness and flagging masqueraded Windows system binaries executing outside `System32`/`SysWOW64`.
- **Real-Time File System Shield:** Monitors critical entry points (Downloads, Temp, Startup, Desktop) using Windows `ReadDirectoryChangesW` filesystem events (plus polling fallback) to intercept and isolate threats immediately.
- **Encrypted Quarantine Vault & Locked-File Removal:** Malicious binaries are encrypted in 64 KB chunks using per-sample nonces, HMAC-SHA256 integrity tags, and Windows DPAPI-protected vault keys (`VFWQ2`), while clearing Read-Only/Hidden/System attributes, terminating locking processes (including Restart Manager `rstrtmgr.dll` handle holders and mapped DLL hosts), moving stubborn files into vault tombs, or tracking verified `pending_reboot` removals with automatic post-reboot state reconciliation.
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
- **Calibrated Static Security Profiles (`profiles_win.py`):** One-click posture switching across **Home (Private)**, **Public (Untrusted Hotspot)**, **Corporate (SOC 2 / ISO 27001 / NIST)**, **Gaming (`Private,Public` Low-Latency Ultra with Auto-Audit Exploit Posture)**, and **Maximum Security (Paranoid / HIPAA)**, applied via COM rule diffing to avoid startup WFP rule churn.
- **Multi-User Guest Lock & Admin Auth (`admin_auth.py`):** Enforces Windows Administrator credential verification whenever a Guest or non-Admin account attempts to modify settings, firewall rules, profiles, quarantine, deception decoys, or exit protection.
- **Windows Defender Coexistence (`defender_manager.py`):** Cleanly manages Windows Defender operating modes (Disabled, Passive/Limited Periodic Scanning, or Co-Active Parallel Operation with mutual exclusions).
- **Persistent Background Service (`vitorius_service.py`):** Runs under `LocalSystem` to maintain persistent firewall enforcement and real-time file system protection even before any user logs in.

### 8. ALCHEMAP™ Gibson 3D Cyber-City Telemetry Map & 167 Forensics
- **Unified Host-to-Edge 3D Graph (`cyber_map_engine.py`, `cyber_map.py`):** Renders an interactive software 3D cityscape connecting local processes, core Windows subsystems, companion daemons, and firewall policy boundaries to live inbound, outbound, internal, `pfirewall.log`, and passive probe connections.
- **State-Driven Visual Highlighting & Flashing Geo-Attack Alarm (`cyber_map.py`, `geo_intel.py`):** Pressing any IP, service, or conduit turns connected flow lines bright **Green (`#22c55e`)**; infected assets render in **Red (`#ff3b3b`)**; and matches in the Geo-Attack database render in **Darker Red (`#991b1b`)** alongside a flashing **`🚨 GEO-ATTACK`** alarm near **`⏭️ Auto-Scan`**.
- **167 Forensics Live Packet & Wire Sonar Engine (`packet_analyzer.py`, `packet_inspector.py`):** Launch from any selected IP/conduit (`🔬 167 Forensics`) or monitor all traffic (`*`) with Npcap (L2/BPF/loopback) or zero-driver Windows Raw Sockets (`SIO_RCVALL`), deep L3–L7 dissection, Follow-Stream, `.pcap` import/export, **Wire Forensics Sonar** (JA3 process-mismatch, secret-leak, DNS tunneling, Exfil-Sonar TX/RX, and Micro-Beacon jitter alerts), and 1-click **`🚫 Block IP`** / **`💀 Kill PID`** countermeasures.
- **Traffic Lenses, Zone Filters, HUD & Radar Minimap:** Filter live flows by `ALL`, `OUTBOUND`, `INBOUND`, `INTERNAL`, or `THREATS` and spatial zone (`INSIDE`, `PERIMETER`, `OUTSIDE`), navigate via the click-to-pan 2D radar minimap and keyboard/context-menu controls (`↺ Reset Map` / `R`, camera presets, **Blast Radius** tracing), inspect real-time RX/TX sparkline & EAPM gauges, trigger verified IP/process containment, and export PNG/JSON scene snapshots.
- **Top-Right Origin World Map HUD & Right-Panel Geo Checks (`geo_intel.py`, `cyber_map.py`):** Displays a live vector World Map in the top-right corner of the 3D map (`G` hotkey) with a manual IP selector for selected nodes/processes, `Manual` vs `Auto` lookup toggle, manual country pin overrides, and **`🌍 Check in World Map`** actions directly inside the right-panel Inspector and **WHOIS & Trace** tab.
- **Dangerous-to-Safe Geolocation IP Blocker & Attack-Origin Checker (`geo_intel.py`, `core_win.py`):** Ranks 196 geolocations from most dangerous to least dangerous, blocks observed threat IPs or full collapsed RIR country CIDRs (excluding DNS/RFC1918 addresses), and queries local host shields + SANS ISC DShield, Abuse.ch Feodo Tracker, and Blocklist.de with RDAP/WHOIS fallback to pinpoint which geolocations originate the most attacks to known networks.
- **Manual IP WHOIS Lookup & Live 3D Traceroute (`net_intel.py`):** Automatic target IP scanning is skipped by default (`⏭️ Auto-Scan: OFF`); on explicit manual request (**`🎯 Scan Target IP`**, **`🔍 Manual WHOIS`**, **`🛰️ Manual Traceroute`**), query structured WHOIS/RDAP ownership, ASN, CIDR, and abuse contacts or stream real-time `tracert` hops projected across the 3D Gibson viewport with optional reverse-DNS PTR resolution.

---

## 💻 Technical Specifications

| Component | Technical Implementation |
| :--- | :--- |
| **GUI Framework** | PyQt6 with custom dynamic QSS stylesheet engine (14 desktop views including Audit Enterprise, Plugins, LAN Fleet & Device Options) |
| **Device Options Suite** | Temp Cleaner, Win 11 Optimizer, Registry Cleaner (`.reg` backup/restore), Secure DNS (DoH/DoT & latency benchmark), Event Log Cleaner, DISM/SFC/CHKDSK/TRIM Repair & PC Maintenance (`device_options.py`) |
| **AegisMind™ AI Guard** | Online Bayesian/DNA/episodic super-learning core (`AegisCognitiveBrain`), Markov causal phase predictor, graduated actions, `NtSuspendProcess` containment, indirect-syscall stack walk & localhost MCP decoy (`aegismind.py`, `aegismind_brain.py`) |
| **Plugin SDK** | Versioned `.caplugin`/folder runtime, SHA-256 verification, ZIP-slip guard & lifecycle hooks (`plugins.py`, `ui/pages/plugins.py`) |
| **3D Telemetry Map** | OpenGL-free software 3D `QPainter` canvas, IP Visibility Filter HUD & World Map (`cyber_map.py`, `cyber_map_engine.py`) |
| **Audit & Telemetry** | SQLite3 WAL Audit Enterprise ledger, Exfil-DNA correlation, Drift Diff & Telemetry Shield (`enterprise_audit.py`, `telemetry_shield.py`) |
| **167 Forensics Engine** | Tiered Npcap (`wpcap.dll`) / Raw Socket (`SIO_RCVALL`) capture, L3–L7 dissector, JA3 & Wire Sonar (`packet_analyzer.py`, `packet_inspector.py`) |
| **IP, Geo & Route Intel** | Pure-stdlib TCP:43 WHOIS, HTTPS RDAP, PTR, streaming `tracert`, GeoJS/ipwho.is, RIPEstat CIDR & SANS/Feodo/Blocklist.de checkers (`net_intel.py`, `geo_intel.py`) |
| **Target OS** | Windows 11 (21H2, 22H2, 23H2, 24H2) / Windows 10 (64-bit) |
| **Signature Engine** | SQLite3 (WAL mode) indexed SHA-256 & MD5 DB with full streamed Abuse.ch & community mirror sync |
| **Heuristics & Rules** | YARA v4.3+ engine with custom rule compiler and `FILE_SHARE_DELETE` reads |
| **Quarantine Engine** | DPAPI + HMAC-SHA256 (`VFWQ2`) chunked vault with Restart Manager (`rstrtmgr.dll`) unlock & expandable vault UI |
| **Filesystem Watcher** | Multi-threaded Windows `ReadDirectoryChangesW` via `watchdog` |
| **Network Control** | Windows Filtering Platform (WFP), `HNetCfg.FwPolicy2` COM diffing & `netsh advfirewall` |
| **Gaming Safeguards** | Shared process, anti-cheat, UDP, DNS, and CGNAT exclusion guards (`network_safeguards.py`) |
| **Deception Layer** | Python `socket` with `SO_EXCLUSIVEADDRUSE` & WFP rule injector |
| **Browser Bridge** | Localhost HTTP / WebSocket companion daemon with Manifest V3 |
| **Runtime Dependencies** | `PyQt6`, `psutil`, `watchdog`, `yara-python`, `pywin32`, `scapy`, `cryptography>=42.0.0` (plus optional `Npcap >= 1.90`) |
| **Build Dependency** | `pyinstaller>=6.0.0` (packaging only, separated from runtime) |

---

## 📁 Project Structure

```text
CrazyAlchemy27_1_0_2/
├── CrazyAlchemy.exe             # Native taskbar-pinnable launcher (embedded crazyalchemy.ico)
├── main_win.py                  # GUI launcher, elevation bypass & CLI flags
├── CrazyAlchemy.bat             # Silent elevated batch launcher fallback
├── setup.bat / uninstall.bat    # Windows installer & uninstaller wrappers
├── update.bat                   # Zero-data-loss in-place updater for existing installs
├── download_prerequisites.bat   # Offline wheel, Python 3.12 & Npcap downloader
├── build_setup_exe.bat          # Native standalone setup.exe builder
├── requirements.txt             # Runtime Python dependencies (+ Npcap guide)
├── requirements-build.txt       # PyInstaller build dependency
├── backend/                     # AV engine, AlchemyMesh™ Fleet, AegisMind™ Super-Learning, Plugins, Audit Enterprise, Telemetry Shield, Device Options, Factory Reset, cyber map & shields
├── data/                        # Default config, browser extension, icons, YARA rules & clean seed DBs
├── service/                     # LocalSystem Windows service & named pipe IPC daemon
├── ui/                          # PyQt6 main window, tray, LAN Fleet, Plugins, Audit Enterprise, Device Options, Gibson 3D Map & 167 Forensics UI
└── build/                       # PyInstaller specs, Inno Setup script & installer engine
```

---

## 📥 Installation & Quick Start

### Quick 1-Click Setup (Recommended)
1. Extract or place the suite folder on your local drive (for example, `D:\Vitorius\CrazyAlchemy27_1_0_2`).
2. *(Optional — For Offline/Air-gapped Setups)* Run `download_prerequisites.bat` to download the Python 3.12 installer, all binary wheels, and optional Npcap installer into `prerequisites\`.
3. Double-click `setup.bat` to install dependencies, shortcuts, and context menus, or launch directly with `CrazyAlchemy.exe` / `CrazyAlchemy.bat`.
4. To upgrade an older installation in-place without losing settings, profiles, quarantine vaults, or signature databases, double-click `update.bat` or run `python main_win.py --update`.

### Manual Setup via Command Prompt
```powershell
# 1. Enter the application folder
cd D:\Vitorius\CrazyAlchemy27_1_0_2

# 2. Install runtime dependencies
pip install -r requirements.txt

# 3. Seed baseline malware signatures (if not pre-populated)
python data\signatures\seed_hashes.py

# 4. Launch Crazy Alchemy 27 v1.0.2 (Brain Damage GEOS)
python main_win.py
```

### Command-Line Options (`main_win.py`)
- `--scan "<path>"` — Launch GUI and scan a specific file or directory immediately.
- `--minimized` / `-m` / `--tray` — Start minimized in the Windows Notification Area (System Tray).
- `--offline-scan` (`--init-only` to seed runtime data without scanning) — Run the isolated pre-boot offline scanner.
- `--panic` / `--unpanic` — Toggle Windows Panic Lockdown traffic isolation directly from the CLI.
- `--service install|start|stop|remove` — Manage the `VitoriusFirewallService` background service.
- `--fleet-init --role standalone|server|client ...` — Configure `AlchemyMesh™` deployment role, LAN-scoped firewall rules, PKI, or pending client bootstrap (supports `--enroll-token-file`).
- `--update` — Launch the zero-data-loss in-place updater to upgrade an existing installation.
- `--uninstall` / `-u` — Run the standalone Windows uninstaller engine.

### Packaging & Uninstallation
- Run `build\build.bat` or `build_setup_exe.bat` to package standalone executables with PyInstaller (`pyinstaller>=6.0.0` in `requirements-build.txt`).
- Run `uninstall.bat` as Administrator or launch uninstallation via Windows Settings → Installed Apps.

---

## 🔒 Security & Privacy Guarantee

- **Zero Cloud Data Telemetry:** Crazy Alchemy collects zero personal files, browsing histories, or user identifiers. All hash lookups, entropy analyses, and firewall decisions execute 100% locally on your machine.
- **Open-Source Transparency:** Every component—from DPAPI/HMAC-authenticated quarantine vault routines to deception decoy listeners—is fully auditable in pure Python and Win32 APIs.

---

## 📄 License & Credits

- **Author & Architect:** Vitorius
- **Edition:** Crazy Alchemy 27 v1.0.2 (Brain Damage GEOS)
- **Codename:** Brain Damage GEOS (persistent across future releases)
- **License:** Released under the [Apache License, Version 2.0](LICENSE) (January 2004, http://www.apache.org/licenses/).
