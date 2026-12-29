# CrazyAlchemyAI Swarm Launcher Plugin (v1.1.1)

Plugin ID: `com.crazyalchemy.ai-swarm-launcher`

Manage, verify, auto-launch, and interact with **CrazyAlchemyAI** directly inside Crazy Alchemy's **Plugins** page — including an embedded CMD-style live terminal.

## Features
- **Terminal (CMD) Tab**: Live `#0c0c0c` monospace console streaming unbuffered stdout/stderr in real time, interactive hotkey buttons (`[P] Pause Logs`, `[L] Verbosity`, `[S] Status`, `[E] ECO/AUTO`, `[Q] Quit`), command prompt (`help`, `probe`, `status`, `health`, `models`, `logs --tail 30`, `cls`, `start`/`stop`/`restart`, or `!<subcmd>` while running), `Pause Display`, `Copy All`, `Auto-scroll`, and an **Open CMD** button to pop out a native Windows `cmd.exe` window.
- **Folder Picker**: Store `CrazyAlchemyAI` in any directory inside or beside Crazy Alchemy (e.g., `E:\Vitorius\CrazyAlchemyAI` or `<app_dir>\CrazyAlchemyAI`).
- **Auto-Start with Crazy Alchemy**: Toggle **"Run CrazyAlchemyAI automatically every time Crazy Alchemy starts"** (`on_startup` / `on_shutdown` lifecycle hooks).
- **Security, Keys & Hashes Tab**:
  - Paste **Admin Bearer Token**, **Read Bearer Token**, **HMAC Key ID**, and **HMAC Secret (hex)**.
  - Stored with **Windows DPAPI** + user-only ACL hardening in `<plugin_data_dir>/secrets/` — never saved to `plugins_state.json`, never passed on the command line, and injected exclusively via `CA_*` process environment variables.
  - **CA Cert SHA-256 Pin** (accepts DER fingerprint from the gateway or raw PEM SHA-256).
  - **Optional Bearer Token SHA-256 Verification** (`admin_token` / `read_token`).
  - **Folder File SHA-256 Integrity Baseline**: pin all `.py`/`.bat`/`.json`/`.md` files in your selected folder, paste JSON or `sha256  path` lists, and block launch automatically if any file is modified or an unpinned `.py` script appears.
- **Logs & Telemetry Tab**: Live tail of `workspace/swarm.log` and `swarm_status.json` with a Pause Log View toggle.

## Quick Setup
1. Open Crazy Alchemy → **Plugins** → install `com.crazyalchemy.ai-swarm-launcher.caplugin` and enable it.
2. Click **Inspect / Open Panel**.
3. Pick your `CrazyAlchemyAI` folder (e.g. `E:\Vitorius\CrazyAlchemyAI`) and enable **Auto-start** if desired.
4. Open **Security, Keys & Hashes**, paste your gateway tokens / `ca.crt` path / SHA-256 pins, click **Compute & Pin Current Folder**, then **Save Security, Keys & Hashes**.
5. Click **Verify Integrity Now**, then **Start Swarm**.
