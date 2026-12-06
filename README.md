# Antigravity Mobile Hub (`agy-mobile-hub`)

**Cross-Device Observability, Mobile PWA Console, and Approval-Gated MCP Execution Hub for Antigravity & Claude Code**  
**面向 Antigravity 与 Claude Code 的跨设备观测、移动端 PWA 总控台与安全审批式 MCP 协同中枢**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B%20(Zero%20Deps)-brightgreen.svg)](#quick-start--快速开始)

---

## Overview | 项目简介

**English**  
`agy-mobile-hub` connects multiple desktop machines running the Antigravity IDE / CLI and Claude Code (e.g., Windows Workstation, MacBook Pro, MacBook Air) into a single authenticated **Mobile/Web Progressive Web App (PWA)** and a **15-tool zero-dependency MCP Server**. Every core daemon (`node_agent.py`, `hub_server.py`, `agy_hub_mcp.py`, `deploy.py`) is built purely on the Python 3.10+ standard library—requiring zero `pip install` steps across macOS, Windows, Linux, or Android/Termux.

**中文说明**  
`agy-mobile-hub` 将多台运行 Antigravity 桌面端与 Claude Code 的开发机（如 Windows 台式机、MacBook Pro、MacBook Air）聚合到统一的**手机/Web PWA 控制台**与**零外部依赖 MCP Server** 中。所有核心组件均仅使用 Python 标准库实现，无需安装第三方依赖即可在 macOS、Windows、Linux 与 Android Termux 上开箱运行，实现手机随身查看进度、跨端对话回显、低额度预警、结构化上下文交接、受控文件互传与二次审批远程命令执行。

---

## Topology | 系统拓扑

```mermaid
flowchart LR
    subgraph Mobile_Web["Phone / Browser Client"]
        PWA["Mobile PWA UI<br/>(static/index.html)"]
        Hub["Hub Server (:8890)<br/>hub_server.py"]
        PWA <-->|"PBKDF2 + HMAC Cookie<br/>Origin/CSRF Guard"| Hub
    end

    subgraph AI_Clients["AI Orchestrators (stdio)"]
        MCPClient["Antigravity / Claude Desktop / Claude Code"]
        MCPServer["MCP Server (15 Tools)<br/>agy_hub_mcp.py"]
        MCPClient <-->|"JSON-RPC 2.0 (stdio)"| MCPServer
    end

    subgraph Nodes["Desktop Sidecar Nodes (Tailscale / LAN :18765)"]
        Win["desktop-win<br/>node_agent.py<br/>(Antigravity + Claude CLI)"]
        Mac["laptop-mac<br/>node_agent.py<br/>(Antigravity + Claude CLI)"]
        Air["laptop-air<br/>node_agent.py<br/>(Antigravity + Claude CLI)"]
    end

    Hub <-->|"X-Hub-Token + IP Allowlist"| Win
    Hub <-->|"X-Hub-Token + IP Allowlist"| Mac
    Hub <-->|"X-Hub-Token + IP Allowlist"| Air

    MCPServer <-->|"X-Hub-Token + Failover"| Win
    MCPServer <-->|"X-Hub-Token + Failover"| Mac
    MCPServer <-->|"X-Hub-Token + Failover"| Air
```

---

## Key Features | 核心特性

- **Unified Multi-Device Chat & Native Echo | 跨设备对话与桌面端原生回显**  
  Browse, search, start, continue, pin, archive, or delete Antigravity conversations across all machines from one mobile screen. Mobile-originated prompts embed an `[AGY_HUB_ECHO]` instruction so the desktop UI echoes a clean `> 📱 ...` quote while the mobile PWA strips the marker automatically.
- **Artifact & Image Support | 工件预览与多模态发图**  
  Inspect generated Markdown artifacts and screenshots directly on your phone, and attach mobile photos/screenshots to either Antigravity or Claude Code conversations.
- **Quota Monitoring & Low-Quota Alerts | 实时配额观测与低额度预警**  
  Tracks 5-hour and weekly quota buckets via local `agy` CLI snapshots, flagging `low_quota_warning` when remaining capacity drops below `AGY_LOW_QUOTA_PCT` (default `20%`) and recommending the healthiest online workstation for manual task routing.
- **Claude Code Side-by-Side Integration | 原生集成 Claude Code 会话**  
  Reads `~/.claude/projects` JSONL transcripts and spawns/resumes headless `claude` CLI runs with selectable model, effort, and working directory (`cwd`).
- **Allowlist + Two-Step Approval Remote Exec | 白名单 + 二次审批远程执行**  
  `POST /api/exec` always runs with `shell=False`. Read-only diagnostics (`git status`, `df`, `uptime`, etc.) run immediately, destructive/bypass patterns are hard-blocked (`403`), and all other commands enter a 300-second `pending_approval` queue (`202`) requiring explicit human approval.
- **Confined Cross-Device File Staging | 沙箱化跨端文件互传**  
  Upload, list, download, copy between nodes, and delete files up to 10 MB strictly confined inside `~/.agent-inbox/transfer/` with end-to-end SHA-256 verification.
- **15-Tool MCP Server & Structured Context Handoff | 15 工具 MCP 服务与跨机交接**  
  Exposes device discovery, conversation I/O, quota checks, artifact inspection, `handoff_context` (packaging workspace + recent turns + artifact manifest from Device A to Device B), gated command execution, file transfer, and audit log inspection over stdio.
- **Idempotent Multi-Node Deploy & Leak Scanner | 一键多端同步与开源脱敏门禁**  
  `deploy.py` performs pre-flight syntax checks, SHA-256 drift detection, `.bak` backups, and SSH fallback deployment without overwriting live secrets. `scripts/sanitize_check.py` and `scripts/export_oss.py` enforce zero secret/PII leaks before publishing.

---

## Project Scope & Security Red Lines | 项目边界与安全红线

> [!IMPORTANT]
> **What this project IS — and what it is NOT:**
> - **In Scope (本项目聚焦):** Cross-device status & quota observability, unified mobile/desktop conversation continuity, human-initiated context handoff between machines you own, confined file staging, and allowlist + approval-gated operational collaboration.
> - **Out of Scope / Strictly Prohibited (严守安全红线):** This project **NEVER** bypasses account authentication, **NEVER** extracts, proxies, or replays OAuth/session credentials from Antigravity or Claude, and **NEVER** performs automated account switching, credential pooling, or unattended quota evasion. Each node interacts solely with the locally authenticated official CLI/sidecar (`agentapi`, `agy`, `claude`) under the local user's explicit authorization.

---

## Repository Layout | 目录结构

| Path | Role |
| :--- | :--- |
| [`node_agent.py`](node_agent.py) | Desktop sidecar daemon (`:18765`): inbox watcher, conversation/artifact/Claude API, quota monitor, approval-gated exec, transfer sandbox, JSONL audit log |
| [`hub_server.py`](hub_server.py) | Central Web/PWA server (`:8890`): PBKDF2 login, HMAC session cookie, Origin/CSRF guard, rate limiter, multi-endpoint node proxy |
| [`static/`](static/) | Zero-build Mobile/Desktop PWA frontend (`index.html`, `manifest.json`, `sw.js`, `icon.svg`) |
| [`agy_hub_mcp.py`](agy_hub_mcp.py) | Zero-dependency MCP server (JSON-RPC 2.0 over stdio, 15 cross-device tools) |
| [`deploy.py`](deploy.py) | Multi-device drift checker & idempotent SSH/local deployer (`--check`, `--dry-run`, `--deploy`) |
| [`ask_claude.py`](ask_claude.py) | Standalone helper CLI to invoke Claude Code locally or over SSH |
| [`agent-bus/`](agent-bus/) | Optional SSH file-envelope dispatchers (`send.py`, `send-to-mac.ps1`) for `~/.agent-inbox/pending/` |
| [`examples/`](examples/) | Sanitized configuration templates (`hub_config.example.json`, `mcp_config.example.json`, `sidecar.example.json`) |
| [`scripts/`](scripts/) | Secret/PII scanner ([`sanitize_check.py`](scripts/sanitize_check.py)) & clean OSS bundle builder ([`export_oss.py`](scripts/export_oss.py)) |
| [`docs/`](docs/) | Detailed API reference ([`ARCHITECTURE.md`](docs/ARCHITECTURE.md)) & security model ([`SECURITY.md`](docs/SECURITY.md)) |
| [`tests/`](tests/) | Offline `unittest` suites for MCP server and deployment tooling |

---

## Quick Start | 快速开始

### 1. Generate Shared Secrets & Config | 生成密钥与配置文件

Generate a random shared node token and PBKDF2 password hash using Python's standard library:

```bash
python3 - <<'PY'
import getpass, hashlib, secrets

pw = getpass.getpass("Set Hub Web Password: ")
salt = secrets.token_hex(16)
pw_hash = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt.encode("utf-8"), 100_000).hex()

print("node_token     :", secrets.token_hex(32))
print("salt           :", salt)
print("password_hash  :", pw_hash)
print("session_secret :", secrets.token_hex(32))
PY
```

Copy [`examples/hub_config.example.json`](examples/hub_config.example.json) to `hub_config.json` (and `chmod 600 hub_config.json`), filling in the generated values and your devices' Tailscale (`100.x.y.z:18765`) or LAN endpoints.

### 2. Run the Sidecar Node Agent on Each Workstation | 在各电脑端启动节点服务

Save the matching `node_token` to `node_token.txt` (`chmod 600 node_token.txt`) or export `AGY_NODE_TOKEN`:

```bash
# Option A: Standalone terminal
export AGY_NODE_TOKEN="<YOUR_SHARED_OR_DEVICE_NODE_TOKEN>"
export AGY_REQUIRE_TOKEN=1
python3 node_agent.py

# Option B: Managed Antigravity Sidecar
# Copy node_agent.py -> ~/.gemini/config/sidecars/cross-device-inbox/watcher.py
# Copy examples/sidecar.example.json -> ~/.gemini/config/sidecars/cross-device-inbox/sidecar.json
```

### 3. Start the Central Mobile Hub | 启动中心 PWA 控制台

Run `hub_server.py` on an always-on host (e.g., home server, Mac, or Android Termux over Tailscale):

```bash
HUB_HOST=127.0.0.1 HUB_PORT=8890 python3 hub_server.py
```

Open `http://127.0.0.1:8890` (or your HTTPS reverse proxy URL listed in `allowed_origins`) on your phone and use **Add to Home Screen** to install the standalone PWA.

---

## MCP Client Setup | 配置 MCP 客户端

1. Copy [`examples/mcp_config.example.json`](examples/mcp_config.example.json) to `~/.agent-bus/mcp_config.json` (`chmod 600 ~/.agent-bus/mcp_config.json`).
2. Register `agy_hub_mcp.py` in your MCP client configuration (e.g., Antigravity `mcp_config.json`, Claude Desktop `claude_desktop_config.json`, or Claude Code):

```json
{
  "mcpServers": {
    "agy-hub": {
      "command": "python3",
      "args": [
        "/path/to/agy-mobile-hub/agy_hub_mcp.py"
      ],
      "env": {
        "AGY_MCP_CONFIG": "/path/to/.agent-bus/mcp_config.json"
      }
    }
  }
}
```

Once connected, your agent can call `list_agy_devices`, `check_agy_quotas`, `handoff_context`, `exec_on_device`, `manage_device_approval`, `transfer_file_between_devices`, and more—see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for all 15 tools.

---

## Multi-Node Sync & Sanitization Checks | 多端发布与脱敏校验

```bash
# Check SHA-256 drift & node health across configured targets (read-only)
python3 deploy.py --target all --check

# Preview deployment plan without modifying any files
python3 deploy.py --target mac --dry-run

# Run unit tests
python3 -m unittest discover -s tests -v

# Run strict secret & PII sanitization check
python3 scripts/sanitize_check.py --strict examples/ docs/ README.md scripts/

# Export a clean GitHub-ready release bundle to dist/agy-mobile-hub-oss/
python3 scripts/export_oss.py
```

---

## Documentation | 进阶文档

- **Architecture & Full API Reference:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- **Threat Model, Auth Layers & Security Checklist:** [`docs/SECURITY.md`](docs/SECURITY.md)
- **License:** [MIT](LICENSE)
