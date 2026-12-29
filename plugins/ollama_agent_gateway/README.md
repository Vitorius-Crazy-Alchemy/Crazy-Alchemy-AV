# Ollama Encrypted AI Agent Gateway v1.1.0 (Alchemy Symbiosis™)

Plugin ID: `com.crazyalchemy.ollama-agent-gateway`

Hosts a **TLS 1.2+/1.3 encrypted HTTPS gateway port** inside Crazy Alchemy (`https://127.0.0.1:49410` by default) connecting **Ollama** and external autonomous AI agent swarms to all **36 AegisMind™ + Symbiosis tools** and the **Alchemy Symbiosis™ Dual-Sovereign Control Plane**.

## What's New in v1.1.0
- **Ollama 0.40+ Thinking-Model Support (`gemma4`, `qwen3.5`, `qwen3.8`)**: cleanly extracts `message.thinking` / `<think>` blocks and performs a `think=False` final synthesis pass whenever tool execution finishes without a reply — eliminating `(empty reply)`.
- **Tiered Model Routing (`GET /v1/models/tiers`)**: auto-selects `fast`, `deep`, and `court` models from installed Ollama tags and surfaces currently loaded VRAM models (`/api/ps`).
- **36 Tools (19 read + 17 admin)**: adds `whatif_cluster`, `get_causal_graph`, `get_policy_matrix`, `get_dna_profiles`, `get_sensor_summary`, `get_symbiosis_state`, `confirm_threat`, `train_cluster_safe`, and `rollback_receipt`.
- **Full Tool Outputs**: returns up to 12 KB of real tool output per step inside `/v1/agent/chat` alongside `result_preview` and `receipt_id`.
- **Alchemy Symbiosis™ Endpoints**:
  - `GET  /v1/events/wait?since_seq=N&timeout_s=12` — lossless JSON long-poll push stream
  - `GET  /v1/symbiosis/state` — full dual-sovereign snapshot
  - `POST /v1/symbiosis/register` & `POST /v1/symbiosis/heartbeat` — cryptographic PID-attested Symbiotic Immune-Identity
  - `GET  /v1/symbiosis/missions`, `POST /v1/symbiosis/missions/{create,claim,complete}` — reverse mission dispatch from Crazy Alchemy to AI swarms
  - `POST /v1/symbiosis/court` — run Adversarial Dual-Brain Security Court (`Prosecutor` → `Defender` + `whatif` → `Judge`)
  - `GET/POST /v1/symbiosis/verdicts` & `GET/POST /v1/symbiosis/blackboard` — shared epistemic memory
  - `GET  /v1/symbiosis/receipts` & `POST /v1/symbiosis/rollback` — Digital Twin Undo Stack
  - `POST /v1/symbiosis/mode` — autonomy switch & `AEGIS_OVERRIDE` kill-switch (admin scope)
  - `POST /v1/symbiosis/evolve` — outcome-driven self-tuning log (admin scope)
- **Headers**: send `X-CA-Agent-Id` and `X-CA-Verdict-Id` so mutations are attributed, gated by autonomy policy, and logged with reversible receipts.
