# Security Model & Hardening Guide

`agy-mobile-hub` bridges mobile/browser access and cross-device MCP tools to developer workstations. Because developer machines hold source code and active CLI sessions, security is enforced through **defense in depth**, **least privilege**, and **explicit human approval gates**.

---

## 1. Security Red Lines & Scope Boundaries

1. **No Authentication Bypass or Credential Scraping:** Neither `node_agent.py`, `hub_server.py`, nor `agy_hub_mcp.py` reads, exports, proxies, or tampers with Antigravity or Claude OAuth tokens, browser cookies, or keychain items.
2. **No Automated Account Rotation:** Quota monitoring (`/api/quota` and `check_agy_quotas`) exists strictly for **human observability** and **user-directed workload routing across machines you own**. Automated account switching or multi-account pooling is explicitly out of scope.
3. **No Arbitrary Shell Evaluation:** Remote command execution (`/api/exec`) strictly enforces `subprocess.run(..., shell=False)` with list-form arguments, a hard denylist, and a two-step human approval gate for any command outside the read-only diagnostic allowlist.

---

## 2. Threat Model

| Threat Vector | Mitigation Layer |
| :--- | :--- |
| **Internet / Untrusted LAN Scanning against Sidecar (`:18765`)** | Source IP allowlist (`ALLOWED_NETS`: loopback, RFC 1918 LAN, Tailscale `100.64.0.0/10`) + constant-time `X-Hub-Token` verification (`AGY_REQUIRE_TOKEN=1` fail-closed option). |
| **Password Brute-Forcing on Mobile Hub (`:8890`)** | PBKDF2-HMAC-SHA256 (`100,000` iterations) + constant-time `hmac.compare_digest` + thread-safe per-IP sliding-window rate limiter (`429 Too Many Requests` with `retry_after` after repeated failures). |
| **Cross-Site Request Forgery (CSRF) from Malicious Tabs** | `SameSite=Lax` + `HttpOnly` session cookies AND strict `Sec-Fetch-Site` / `Origin` / `Referer` verification against `Host` and `allowed_origins` (`HUB_ALLOWED_ORIGINS`) on every `POST`, `PATCH`, and `DELETE` request. |
| **Prompt Injection Attempting Destructive Commands via MCP** | Hard denylist (`403`) blocks destructive binaries, shell-wrapper escapes (`sh -c`, `powershell -EncodedCommand`, etc.), and secret files; all non-allowlisted commands pause in `202 pending_approval` (300s TTL) until explicitly approved. |
| **Arbitrary File Read / Write via File Transfer** | Strict confinement to `~/.agent-inbox/transfer/`: `SAFE_FILENAME_RE` (`[A-Za-z0-9_.-]+`), no `..` or path separators, `Path.resolve()` containment verification, and `10 MB` decoded size cap. |
| **Memory Exhaustion / Oversized Payloads** | `Content-Length` caps (`64 KB` on auth/control endpoints, `20 MB` max on image/transfer uploads) returning `413 Payload Too Large` before allocation. |
| **Accidental Git Commit of Live Tokens or Host Topology** | `.gitignore` exclusions + `deploy.py` config-overwrite protection + `scripts/sanitize_check.py --strict` enforced automatically by `scripts/export_oss.py`. |

---

## 3. Authentication & Transport Layers

### 3.1 Hub Web Authentication (`hub_server.py`)
- **Password Storage:** Passwords are never stored in plaintext. `hub_config.json` stores a random hex `salt` and `password_hash = PBKDF2-HMAC-SHA256(password, salt, 100_000)`.
- **Stateless Session Cookie (`agy_hub_session`):**
  - Token format: `v1:{unix_expiration}:{hmac_sha256_hex}` signed with `auth.session_secret`.
  - Verified using `hmac.compare_digest` after checking expiration (`30-day` default TTL).
  - Cookie attributes: `Path=/; HttpOnly; SameSite=Lax`, plus `; Secure` automatically appended when `X-Forwarded-Proto: https` is present (or behind TLS termination).
- **Origin & CSRF Validation:**
  - All state-changing methods (`POST`, `PATCH`, `DELETE`) inspect `Sec-Fetch-Site`, `Origin`, and fallback `Referer`.
  - Requests with `Sec-Fetch-Site: cross-site` or an `Origin` not matching the request `Host` or configured `allowed_origins` (`hub_config.json` `"allowed_origins"` or `HUB_ALLOWED_ORIGINS` env var) are rejected immediately with `403 {"error": "forbidden origin"}`.
- **Security Headers:** Every Hub and Node response sets:
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Referrer-Policy: same-origin` (Hub)

### 3.2 Hub/MCP ↔ Node Authentication (`X-Hub-Token`)
- **Token Resolution on Node:** `node_agent.py` resolves its expected token from `AGY_NODE_TOKEN` environment variable first, falling back to `node_token.txt`. Setting `AGY_REQUIRE_TOKEN=1` forces fail-closed behavior (`503` if no token is configured).
- **Per-Device Token Isolation:** Both `hub_server.py` and `agy_hub_mcp.py` resolve `dev.get("token") or cfg.get("node_token")`, enabling unique secrets per workstation (`desktop-win`, `laptop-mac`, `laptop-air`) so rotating or revoking one node never affects the others.
- **Recommended Network Transport:** Prefer **Tailscale** (`100.64.0.0/10`, WireGuard-encrypted peer-to-peer mesh) for all cross-device node endpoints (`:18765`), and expose `hub_server.py` (`:8890`) externally only behind an HTTPS reverse proxy (Caddy / Nginx / Cloudflare Tunnel) with `HUB_HOST=127.0.0.1`.

---

## 4. Two-Step Command Execution Gate (`/api/exec`)

Remote execution on `node_agent.py` classifies every `command: list[str]` through three ordered tiers:

```mermaid
flowchart TD
    Req["POST /api/exec<br/>command: list[str]"] --> Validate["Validate non-empty list[str]<br/>Clamp timeout 1..60s"]
    Validate --> Deny{"Matches Hard Denylist?<br/>(rm -rf /, mkfs, dd, shutdown,<br/>sh -c / powershell -enc,<br/>secret files)"}
    Deny -- Yes --> Block["403 Forbidden<br/>status: blocked + Audit Log"]
    Deny -- No --> Allow{"Matches Read-Only Allowlist?<br/>(pwd, whoami, uname, uptime,<br/>df, ls, git status/diff/log, ...<br/>+ exec_policy.json)"}
    Allow -- Yes --> Run["Execute immediately (shell=False)<br/>200 status: executed + Audit Log"]
    Allow -- No --> Queue["Queue Approval (TTL 300s)<br/>202 status: pending_approval<br/>+ approval_id"]
    Queue --> Human{"Explicit Human Action"}
    Human -- "POST /api/approvals/{id}/approve" --> RunOnce["Execute once (shell=False)<br/>200 status: executed + Audit Log"]
    Human -- "POST /api/approvals/{id}/reject" --> Reject["Mark rejected<br/>200 status: rejected + Audit Log"]
```

- **No Shell Expansion:** `shell=False` guarantees `;`, `&&`, `|`, `` ` ``, and `$()` are treated as literal arguments rather than shell metacharacters.
- **Shell Wrapper Blocking:** Invoking `sh -c`, `bash -c`, `zsh -c`, `cmd /c`, or `powershell -c` / `-EncodedCommand` to smuggle compound commands is blocked by the hard denylist.
- **Single-Use & Short-Lived Approvals:** Each `approval_id` expires automatically after **300 seconds** (`410 Gone` after expiry) and transitions atomically out of `pending` upon approval or rejection (`409 Conflict` on replay).

---

## 5. Audit Logging (`audit.jsonl`)

`node_agent.py` writes structured JSON Lines records to `~/.agent-inbox/audit.jsonl` protected by a thread lock:

- **Recorded Fields:** UTC `timestamp`, `client_ip`, HTTP `method`, `path`, `action` (e.g., `exec.executed`, `exec.pending`, `exec.blocked`, `approval.approve`, `approval.reject`, `transfer.upload`, `transfer.delete`), `status` code, and concise `summary`.
- **Redaction Rule:** Authentication headers (`X-Hub-Token`), session secrets, base64 file payloads, and sensitive full prompt bodies are **never** written to `audit.jsonl`.
- **Rotation:** Automatically rotates to `audit.jsonl.1` once the log exceeds `5 MB`.

---

## 6. Secret Hygiene Checklist

Before starting services in production or publishing code to GitHub:

- [ ] Restrict permissions on all live secret files:
  ```bash
  chmod 600 hub_config.json node_token.txt ~/.agent-bus/mcp_config.json
  ```
- [ ] Set `AGY_REQUIRE_TOKEN=1` on every `node_agent.py` instance so nodes never run unauthenticated if `node_token.txt` is missing.
- [ ] Bind `hub_server.py` to `127.0.0.1` when fronting with an HTTPS reverse proxy, and list your public HTTPS origin in `"allowed_origins"`.
- [ ] Use distinct per-device `"token"` values in `hub_config.json` and `mcp_config.json` for multi-workstation setups.
- [ ] Never commit `hub_config*.json`, `mcp_config*.json`, `deploy_targets.json`, `node_token.txt`, or `HANDOFF.md` (enforced by `.gitignore`).
- [ ] Always run the zero-dependency leak scanner and clean exporter before pushing or sharing archives:
  ```bash
  python3 scripts/sanitize_check.py --strict
  python3 scripts/export_oss.py
  ```
