# Architecture & API Reference

`agy-mobile-hub` is a three-tier, zero-external-dependency cross-device orchestration layer designed around local workstation autonomy:

1. **Workstation Sidecar Tier (`node_agent.py`)** — Runs on each desktop/laptop (`:18765`), reading local Antigravity & Claude Code state and executing local CLI/RPC actions behind IP + token guards.
2. **Mobile/Web Hub Tier (`hub_server.py` + `static/`)** — Aggregates multiple sidecars behind a single password-authenticated PWA (`:8890`) with automatic endpoint failover (e.g., Tailscale IP → LAN IP).
3. **Agent MCP Tier (`agy_hub_mcp.py`)** — Exposes a 15-tool JSON-RPC 2.0 stdio server so AI coding assistants can inspect devices, check quotas, hand off conversation context, transfer staged files, and request approval-gated remote execution.

---

## 1. Local Filesystem & State Layout

Each workstation running `node_agent.py` interacts only with user-local directories:

| Path | Owner | Purpose |
| :--- | :--- | :--- |
| `~/.gemini/antigravity/conversation_summaries.db` | Antigravity App | Read-only SQLite summary index for fast conversation listing |
| `~/.gemini/antigravity/brain/<cid>/` | Antigravity App | Transcript JSONL logs (`.system_generated/logs/`) and generated Markdown/image artifacts |
| `~/.gemini/antigravity/annotations/<cid>.pbtxt` | Antigravity App | Conversation pin/star/archive/custom-title metadata |
| `~/.claude/projects/<proj>/<session_id>.jsonl` | Claude Code | Local Claude Code conversation transcripts & working directories |
| `~/.agent-inbox/pending/` → `processing/` → `done/` / `failed/` | `node_agent.py` | Asynchronous file-based task envelope queue watched by `inbox_loop` |
| `~/.agent-inbox/uploads/` | `node_agent.py` | Uploaded mobile screenshots/images referenced in prompts |
| `~/.agent-inbox/transfer/` | `node_agent.py` | Confined cross-device file staging sandbox (max 10 MB per file) |
| `~/.agent-inbox/audit.jsonl` | `node_agent.py` | Append-only structured security & operational audit log (auto-rotated at > 5 MB) |
| `~/.agent-inbox/exec_policy.json` | Optional User Config | Custom read-only allowlist extensions for `/api/exec` |

---

## 2. Node Agent HTTP API (`node_agent.py`)

- **Default Bind:** `0.0.0.0:18765` (override port via `AGY_NODE_PORT`).
- **Authentication:** Client IP must belong to `ALLOWED_NETS` (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `::1/128`) AND supply matching `X-Hub-Token` header (`AGY_NODE_TOKEN` env var or `node_token.txt`; if `AGY_REQUIRE_TOKEN=1` and no token is configured, returns `503`).
- **Limits & Headers:** Max request body `20 MB` (`413` on overflow); responses include `X-Content-Type-Options: nosniff` and `X-Frame-Options: DENY`.

### 2.1 Node Agent Endpoints

| Method | Path | Query / Request Body | Response & Behavior |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/info` | — | `200` Live health snapshot: `online`, `hostname`, `os`, `running_count`, `total_conversations`, `workspaces`, `latest_title`, `latest_time`, `has_claude`, and cached `quota`. |
| `GET` | `/api/quota` | `?refresh=1` (optional force refresh) | `200 {"quota": {...}}` Runs/reads `agy` usage snapshot: 5h & weekly remaining %, reset timestamps, `threshold_pct` (`AGY_LOW_QUOTA_PCT`, default `20`), `low_quota_warning: bool`, and `low_quota_reasons: list[str]`. |
| `GET` | `/api/conversations` | `?limit=120&include_archived=0` | `200 {"conversations": [...], "archived_conversations": [...], "archived_count": int}` Active & archived Antigravity conversations. |
| `POST` | `/api/conversations` | `{"prompt": str, "images"?: [...], "model"?: str, "effort"?: str, "title"?: str}` | `200 {"ok": true, "conversation_id": str, "model": str, "uploaded": [...]}` Starts a new Antigravity conversation via `agentapi new-conversation`. |
| `PATCH` | `/api/conversations/{cid}` | `{"archived"?: bool, "pinned"?: bool, "starred"?: bool, "title"?: str}` | `200 {"ok": true, "id": cid, "annotations": {...}}` Updates conversation metadata via local Language Server RPC (with annotation file fallback). |
| `DELETE` | `/api/conversations/{cid}` | — | `200 {"ok": true, "id": cid}` Deletes conversation via Language Server RPC or marks archived/deleted locally. |
| `GET` | `/api/conversations/{cid}/messages` | `?limit=150` | `200 {"conversation": meta, "messages": [...], "context": {...}}` Returns parsed chat turns, run status, model, and estimated context window usage. |
| `POST` | `/api/conversations/{cid}/messages` | `{"prompt": str, "images"?: [...]}` | `200 {"ok": true, "conversation_id": cid, "uploaded": [...]}` Appends message via `agentapi send-message` with `[AGY_HUB_ECHO]` desktop quote wrapper. |
| `GET` | `/api/conversations/{cid}/artifacts` | — | `200 {"artifacts": [{"name", "kind", "size", "mtime"}, ...]}` Lists Markdown and image artifacts in the conversation brain folder. |
| `GET` | `/api/conversations/{cid}/artifacts/{name}` | `?raw=1` (optional raw bytes for `.md`) | `200` JSON `{"name", "kind": "markdown", "content"}` by default for Markdown, or raw binary stream for images / `?raw=1`. |
| `GET` | `/api/uploads/{name}` | — | `200` Raw image bytes from `~/.agent-inbox/uploads/` (`SAFE_FILENAME_RE` validated). |
| `GET` | `/api/claude/conversations` | `?limit=60` | `200 {"available": bool, "conversations": [...]}` Lists local Claude Code sessions across `~/.claude/projects/`. |
| `GET` | `/api/claude/conversations/{proj}/{sid}/messages` | `?limit=120` | `200 {"conversation": meta, "messages": [...], "context": {...}}` Reads turns and active background status for a Claude Code session. |
| `POST` | `/api/claude/conversations` | `{"prompt": str, "session_id"?: str, "cwd"?: str, "model"?: str, "effort"?: str, "images"?: [...]}` | `200 {"ok": true, "started": true, "session_id": str, "uploaded": [...]}` Spawns or resumes headless `claude -p` in a background thread. |
| `POST` | `/api/exec` | `{"command": [str, ...], "cwd"?: str, "timeout"?: int, "reason"?: str}` | Always `shell=False`, timeout clamped to `[1, 60]s`, stdout/stderr truncated to `64 KB`.<br>• Allowlisted read-only command → `200 {"ok": true, "status": "executed", "returncode", "stdout", "stderr", "duration_ms"}`<br>• Non-allowlisted command → `202 {"ok": true, "status": "pending_approval", "approval_id", "expires_at"}` (TTL `300s`)<br>• Hard-denylisted command/target → `403 {"ok": false, "status": "blocked", "error"}` |
| `GET` | `/api/approvals` | — | `200 {"approvals": [...]}` Lists pending/recent command approvals (auto-expiring stale entries past 300s TTL). |
| `POST` | `/api/approvals/{aid}/approve` | — | Executes pending command once and logs audit → `200 {"ok": true, "status": "executed", ...}` (`404` unknown, `410` expired, `409` already resolved). |
| `POST` | `/api/approvals/{aid}/reject` | — | Marks approval `rejected` and logs audit → `200 {"ok": true, "status": "rejected", "approval_id": aid}`. |
| `GET` | `/api/transfer` | — | `200 {"files": [{"name", "size", "sha256", "mtime"}, ...]}` Lists staged files in `~/.agent-inbox/transfer/`. |
| `POST` | `/api/transfer` | `{"name": str, "content_b64": str}` | Validates filename & max `10 MB` decoded size → `200 {"ok": true, "name", "size", "sha256", "path"}`. |
| `GET` | `/api/transfer/{name}` | `?format=json` (optional) | If `?format=json`: `200 {"name", "size", "sha256", "content_b64"}`; otherwise streams raw file bytes with guessed MIME type. |
| `DELETE` | `/api/transfer/{name}` | — | Deletes staged file inside `~/.agent-inbox/transfer/` → `200 {"ok": true, "name"}`. |
| `GET` | `/api/audit` | `?limit=50` | `200 {"entries": [...]}` Returns recent structured audit records from `~/.agent-inbox/audit.jsonl`. |

---

## 3. Central Hub Server API (`hub_server.py`)

- **Default Bind:** `127.0.0.1:8890` (configurable via `HUB_HOST` and `HUB_PORT`).
- **Config Resolution Order:**
  1. `HUB_CONFIG_PATH` environment variable
  2. `~/.config/agy-mobile-hub/hub_config.json`
  3. `./hub_config.json` (cached in memory by `(path, mtime_ns)` for zero-disk-overhead reads)
- **Per-Device Token & Endpoint Failover:** Uses `dev.get("token") or cfg.get("node_token", "")` for `X-Hub-Token` and iterates through `dev["endpoints"]` in order (e.g., Tailscale CGNAT IP first, LAN IP fallback), attaching `_latency_ms` and `_via` metadata.

### 3.1 Hub Endpoints

| Method | Hub Path | Upstream Node Route / Action | Auth Required |
| :--- | :--- | :--- | :--- |
| `GET` | `/`, `/index.html`, `/manifest.json`, `/sw.js`, `/icon.svg` | Serves static PWA assets from `static/` | Public (UI shell) |
| `GET` | `/api/auth/me` | Returns `{"authenticated": bool}` | Cookie check |
| `POST` | `/api/auth/login` | Verifies `{"password": str}` via PBKDF2-HMAC-SHA256 (rate-limited per IP; sets `agy_hub_session` cookie) | Public (Origin-checked) |
| `POST` | `/api/auth/logout` | Clears `agy_hub_session` cookie | Public (Origin-checked) |
| `GET` | `/api/devices` | Parallel `GET /api/info` probe across all configured devices | Session Cookie |
| `GET` | `/api/devices/{id}/quota` | Proxies `GET /api/quota{q}` (25s timeout) | Session Cookie |
| `GET` | `/api/devices/{id}/conversations` | Proxies `GET /api/conversations{q}` | Session Cookie |
| `POST` | `/api/devices/{id}/conversations` | Proxies `POST /api/conversations` | Session Cookie + Origin |
| `PATCH` | `/api/devices/{id}/conversations/{cid}` | Proxies `PATCH /api/conversations/{cid}` | Session Cookie + Origin |
| `DELETE` | `/api/devices/{id}/conversations/{cid}` | Proxies `DELETE /api/conversations/{cid}` | Session Cookie + Origin |
| `GET` | `/api/devices/{id}/conversations/{cid}/messages` | Proxies `GET /api/conversations/{cid}/messages{q}` | Session Cookie |
| `POST` | `/api/devices/{id}/conversations/{cid}/messages` | Proxies `POST /api/conversations/{cid}/messages` | Session Cookie + Origin |
| `GET` | `/api/devices/{id}/conversations/{cid}/artifacts` | Proxies `GET /api/conversations/{cid}/artifacts{q}` | Session Cookie |
| `GET` | `/api/devices/{id}/conversations/{cid}/artifacts/{name}` | Raw/JSON stream proxy to `GET /api/conversations/{cid}/artifacts/{name}{q}` | Session Cookie |
| `GET` | `/api/devices/{id}/uploads/{name}` | Raw image stream proxy to `GET /api/uploads/{name}` | Session Cookie |
| `GET` | `/api/devices/{id}/claude/conversations` | Proxies `GET /api/claude/conversations{q}` | Session Cookie |
| `GET` | `/api/devices/{id}/claude/conversations/{proj}/{sid}/messages` | Proxies `GET /api/claude/conversations/{proj}/{sid}/messages{q}` | Session Cookie |
| `POST` | `/api/devices/{id}/claude/conversations` | Proxies `POST /api/claude/conversations` | Session Cookie + Origin |
| `POST` | `/api/devices/{id}/exec` | Proxies `POST /api/exec` | Session Cookie + Origin |
| `GET` | `/api/devices/{id}/approvals` | Proxies `GET /api/approvals` | Session Cookie |
| `POST` | `/api/devices/{id}/approvals/{aid}/approve` | Proxies `POST /api/approvals/{aid}/approve` | Session Cookie + Origin |
| `POST` | `/api/devices/{id}/approvals/{aid}/reject` | Proxies `POST /api/approvals/{aid}/reject` | Session Cookie + Origin |
| `GET` | `/api/devices/{id}/transfer` | Proxies `GET /api/transfer` | Session Cookie |
| `POST` | `/api/devices/{id}/transfer` | Proxies `POST /api/transfer` | Session Cookie + Origin |
| `GET` | `/api/devices/{id}/transfer/{name}` | JSON proxy if `format=json`, else raw stream proxy to `/api/transfer/{name}{q}` | Session Cookie |
| `DELETE` | `/api/devices/{id}/transfer/{name}` | Proxies `DELETE /api/transfer/{name}` | Session Cookie + Origin |
| `GET` | `/api/devices/{id}/audit` | Proxies `GET /api/audit{q}` | Session Cookie |

---

## 4. MCP Server Reference (`agy_hub_mcp.py`)

`agy_hub_mcp.py` implements MCP over newline-delimited JSON-RPC 2.0 (`stdio`).

- **Config Resolution Order:** `AGY_MCP_CONFIG` env var → `~/.agent-bus/mcp_config.json` → `./mcp_config_mac.json`.
- **Authentication:** Uses `dev.get("token") or cfg["node_token"]` per target device.

### 4.1 Exposed MCP Tools (15 Tools)

| Tool Name | Required Args | Optional Args | Description & Upstream Mapping |
| :--- | :--- | :--- | :--- |
| `list_agy_devices` | — | — | Parallel `GET /api/info` across all configured devices; surfaces online state, latency, active tasks, workspaces, `has_claude`, and `quota` summary. |
| `list_agy_conversations` | `device` | `limit`, `workspace` | `GET /api/conversations?limit=...` with optional case-insensitive `workspace`/title substring filtering. |
| `read_agy_messages` | `device`, `conversation_id` | `limit` | `GET /api/conversations/{cid}/messages?limit=...` returning conversation metadata and recent turns. |
| `send_to_agy` | `device`, `prompt` | `conversation_id`, `model`, `effort`, `title` | Starts a new conversation (`POST /api/conversations`) or appends to an existing one (`POST /api/conversations/{cid}/messages`). |
| `check_agy_quotas` | — | `device`, `refresh`, `threshold_pct` | Queries `GET /api/quota` across one or all devices, evaluates `low_quota_warning` against `threshold_pct` (default `20`), and recommends the healthiest online device. |
| `list_claude_conversations` | `device` | `limit` | `GET /api/claude/conversations?limit=...` on the target node. |
| `read_claude_messages` | `device`, `project_dir`, `session_id` | `limit` | `GET /api/claude/conversations/{project_dir}/{session_id}/messages?limit=...`. |
| `send_to_claude` | `device`, `prompt` | `session_id`, `cwd`, `model`, `effort` | `POST /api/claude/conversations` to start or resume a Claude Code session. |
| `list_agy_artifacts` | `device`, `conversation_id` | — | `GET /api/conversations/{cid}/artifacts`. |
| `read_agy_artifact` | `device`, `conversation_id`, `filename` | — | `GET /api/conversations/{cid}/artifacts/{filename}` returning Markdown text or binary size/SHA-256 summary. |
| `handoff_context` | `from_device`, `from_conversation_id`, `to_device`, `instruction` | `summary`, `recent_turns`, `to_conversation_id`, `model`, `effort` | Reads source metadata, last `recent_turns` (default `6`), and artifact list from `from_device` (degrading gracefully if offline when `summary` is supplied), composes a structured handoff brief, and dispatches it to `to_device`. |
| `exec_on_device` | `device`, `command` | `cwd`, `timeout`, `reason` | `POST /api/exec` (`command` as `list[str]`). Returns immediate output (`200 executed`) for read-only allowlisted commands, or `202 pending_approval` with `approval_id` for human confirmation. |
| `manage_device_approval` | `device`, `action` | `approval_id` | Lists pending approvals (`action="list"`), or approves/rejects a pending `approval_id` (`action="approve" \| "reject"`). |
| `transfer_file_between_devices` | `action` | `device`, `from_device`, `to_device`, `filename`, `local_path` | Supports `list`, `upload_local`, `copy_between`, `download_local`, and `delete` via `/api/transfer` with end-to-end SHA-256 integrity checks (max 10 MB). |
| `read_device_audit` | `device` | `limit` | `GET /api/audit?limit=...` (default `50`) to review recent node security/audit events. |

---

## 5. Multi-Device Deployment & Release Pipeline

- **`deploy.py`**: Validates all Python sources (`ast.parse`) and `static/manifest.json` (`json.loads`) prior to touching any target. Supports `--check` (SHA-256 drift & `/api/info` / `/api/auth/me` health probes), `--dry-run`, and `--deploy` across `mac`, `win`, `phone`, and `air` using SSH alias fallback chains. Secret config files (`hub_config.json`, `mcp_config.json`, `node_token.txt`) are never overwritten unless `--sync-config` is explicitly provided.
- **`scripts/sanitize_check.py` & `scripts/export_oss.py`**: Build a clean distribution under `dist/agy-mobile-hub-oss/` from an explicit allowlist of open-source files and fail the build if any forbidden filename, private IP, personal username/hostname/domain, or concrete secret key is detected.
