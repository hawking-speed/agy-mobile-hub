<p align="center">
  <img src="docs/assets/hero-banner.svg" alt="Antigravity Mobile Hub 二次元主视觉 Banner" width="100%" />
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-38bdf8?style=for-the-badge" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Python-3.10%2B%20零依赖-34d399?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.10+ Zero Deps" />
  <img src="https://img.shields.io/badge/MCP-15%20Tools-c084fc?style=for-the-badge" alt="15 MCP Tools" />
  <img src="https://img.shields.io/badge/UI-Mobile%20PWA-f472b6?style=for-the-badge" alt="Mobile PWA" />
  <a href="https://github.com/hawking-speed/ai-gateway-hub"><img src="https://img.shields.io/badge/姊妹项目-ai--gateway--hub-818cf8?style=for-the-badge" alt="Sister Repo" /></a>
</p>

<p align="center">
  <a href="#-核心亮点">核心亮点</a> ·
  <a href="#-系统拓扑">系统拓扑</a> ·
  <a href="#-项目边界与安全红线">安全红线</a> ·
  <a href="#-15-个-mcp-跨端工具">MCP 工具集</a> ·
  <a href="#-快速开始">快速开始</a> ·
  <a href="#-多端发布与脱敏校验">多端同步</a>
</p>

---

## ✨ 项目简介

**Antigravity Mobile Hub (`agy-mobile-hub`)** 是一套轻量级、**纯 Python 标准库（零第三方依赖）** 的多设备 AI 协同总控系统。它将你手头的 Windows 台式机、MacBook Pro、MacBook Air 等多台开发机上的 **Antigravity** 与 **Claude Code** 聚合到一个统一的**手机/Web PWA 控制台**和 **15 工具 MCP Server** 中：

- 无需 `pip install`，在 macOS、Windows、Linux 与 Android Termux 上开箱即用；
- 手机端随时查看各设备在线状态、实时进度、5 小时/周剩余配额与生成的 Markdown/截图 Artifact；
- 通过标准 MCP（JSON-RPC 2.0 over stdio）让 AI 助手安全执行跨机上下文交接、沙箱文件互传与审批式远程命令。

---

## 🌸 核心亮点

<table>
  <tr>
    <td width="50%" valign="top">
      <table width="100%">
        <tr>
          <td width="112" align="center" valign="middle">
            <img src="docs/assets/icon-pwa.svg" alt="手机 PWA 总控图标" width="96" />
          </td>
          <td valign="middle">
            <strong>📱 手机 PWA 随身总控 &amp; 原生回显</strong><br/>
            一屏聚合多台电脑的 Antigravity 与 Claude Code 会话，支持发图、查看 Artifact、置顶/归档/重命名；手机消息自动携带 <code>[AGY_HUB_ECHO]</code> 标记，电脑端以单行引用块回显，手机端自动剥离不重复。
          </td>
        </tr>
      </table>
    </td>
    <td width="50%" valign="top">
      <table width="100%">
        <tr>
          <td width="112" align="center" valign="middle">
            <img src="docs/assets/icon-mcp.svg" alt="15 工具 MCP 协同图标" width="96" />
          </td>
          <td valign="middle">
            <strong>🤖 15 工具 AI 原生 MCP &amp; 跨机交接</strong><br/>
            覆盖设备探测、实时配额与低额度预警、Claude Code 会话读写、Artifact 读取、<code>handoff_context</code> 结构化跨机交接、受控文件互传（SHA-256 校验）与审计日志查询。
          </td>
        </tr>
      </table>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <table width="100%">
        <tr>
          <td width="112" align="center" valign="middle">
            <img src="docs/assets/icon-security.svg" alt="零信任安全与审批门禁图标" width="96" />
          </td>
          <td valign="middle">
            <strong>🛡️ 零信任边界 &amp; 白名单二次审批</strong><br/>
            Web 层内置 PBKDF2 + HMAC <code>HttpOnly</code> Cookie、Origin/CSRF 防护、登录失败限流与安全响应头；节点层支持独立 Token、LAN/Tailscale IP 白名单、<code>shell=False</code> 只读白名单及 300s 人工二次审批门禁。
          </td>
        </tr>
      </table>
    </td>
    <td width="50%" valign="top">
      <table width="100%">
        <tr>
          <td width="112" align="center" valign="middle">
            <img src="docs/assets/icon-deploy.svg" alt="一键多端同步与脱敏图标" width="96" />
          </td>
          <td valign="middle">
            <strong>🚀 一键多端热同步 &amp; 开源脱敏门禁</strong><br/>
            <code>deploy.py</code> 支持语法预检、SHA-256 漂移检测、<code>.bak</code> 备份、休眠设备优雅跳过且永不误覆盖密钥；<code>scripts/export_oss.py</code> 内置严格敏感信息扫描器，确保开源发布 0 泄漏。
          </td>
        </tr>
      </table>
    </td>
  </tr>
</table>

---

## 🗺️ 系统拓扑

```mermaid
flowchart LR
    subgraph Mobile_Web["📱 手机 / 浏览器端"]
        PWA["移动端 PWA 界面<br/>(static/index.html)"]
        Hub["中心控制中枢 (:8890)<br/>hub_server.py"]
        PWA <-->|"PBKDF2 + HMAC Cookie<br/>Origin / CSRF 校验"| Hub
    end

    subgraph AI_Clients["🤖 AI 编排端 (stdio)"]
        MCPClient["Antigravity / Claude Desktop / Claude Code"]
        MCPServer["MCP Server (15 Tools)<br/>agy_hub_mcp.py"]
        MCPClient <-->|"JSON-RPC 2.0 (stdio)"| MCPServer
    end

    subgraph Nodes["💻 桌面 Sidecar 节点 (Tailscale / LAN :18765)"]
        Win["Windows 台式机<br/>node_agent.py"]
        Mac["MacBook Pro<br/>node_agent.py"]
        Air["MacBook Air<br/>node_agent.py"]
    end

    Hub <-->|"X-Hub-Token + IP 白名单"| Win
    Hub <-->|"X-Hub-Token + IP 白名单"| Mac
    Hub <-->|"X-Hub-Token + IP 白名单"| Air

    MCPServer <-->|"按设备 Token + 自动故障转移"| Win
    MCPServer <-->|"按设备 Token + 自动故障转移"| Mac
    MCPServer <-->|"按设备 Token + 自动故障转移"| Air
```

---

## 🚨 项目边界与安全红线

> [!IMPORTANT]
> **本项目只做什么，以及绝对不做什么：**
> - **聚焦范围**：自有设备间的状态与配额观测、手机/桌面端会话无缝协同、人工发起的跨设备上下文交接、沙箱化文件互传，以及“白名单 + 人工二次审批”的受控远程运维。
> - **严守红线**：本项目**绝不**绕过任何账号鉴权，**绝不**提取、代理或重放 Antigravity / Claude 的 OAuth 或 Session 凭证，也**绝不**提供自动切号、凭证池或无人值守的配额规避能力。每个节点均在本地用户明确授权下，仅与本机官方 CLI / Sidecar（`agentapi`、`agy`、`claude`）交互。

---

## 🧰 15 个 MCP 跨端工具

| 分类 | MCP 工具名称 | 说明 |
| :--- | :--- | :--- |
| **设备与配额** | `list_agy_devices`、`check_agy_quotas` | 实时探测各端在线延迟、活跃任务、5h/周剩余配额与低额度预警（默认 `<= 20%`），并推荐最健康在线设备 |
| **Antigravity 会话** | `list_agy_conversations`、`read_agy_messages`、`send_to_agy` | 跨机浏览会话、读取对话记录、发起或续聊任务（支持指定 `model` / `effort` / `title`） |
| **Claude Code 协同** | `list_claude_conversations`、`read_claude_messages`、`send_to_claude` | 读取 `~/.claude/projects` 会话记录并在指定 `cwd` 下远程唤起/续聊 Claude Code |
| **工件与交接** | `list_agy_artifacts`、`read_agy_artifact`、`handoff_context` | 读取跨端 Markdown/图片工件，并将源设备工作区 + 最近对话 + 工件清单打包交接至目标设备 |
| **审批式远程执行** | `exec_on_device`、`manage_device_approval` | 强制 `shell=False`；只读白名单命令直接执行，其余命令进入 300s `pending_approval` 队列等待 `approve` / `reject` |
| **文件互传与审计** | `transfer_file_between_devices`、`read_device_audit` | 限制在 `~/.agent-inbox/transfer/`（<= 10 MB，SHA-256 校验）内跨端互传文件，并查看 JSONL 审计日志 |

---

## 📂 目录结构

| 路径 | 职责说明 |
| :--- | :--- |
| [`node_agent.py`](node_agent.py) | 桌面端 Sidecar 节点服务（`:18765`）：收件箱监听、对话/工件/Claude API、配额预警、审批式执行、文件中转沙箱与审计日志 |
| [`hub_server.py`](hub_server.py) | 中心 PWA 控制中枢（`:8890`）：PBKDF2 登录、HMAC Cookie、Origin/CSRF 防护、爆破限流与多节点代理 |
| [`static/`](static/) | 零构建移动端/桌面端 PWA 前端（`index.html`、`manifest.json`、`sw.js`、`icon.svg`） |
| [`agy_hub_mcp.py`](agy_hub_mcp.py) | 零依赖 MCP Server（JSON-RPC 2.0 over stdio，内置 15 个跨端工具） |
| [`deploy.py`](deploy.py) | 多端漂移检测与幂等发布工具（`--check` / `--dry-run` / `--deploy`） |
| [`ask_claude.py`](ask_claude.py) | 跨设备调用 Claude Code CLI 的独立辅助脚本 |
| [`agent-bus/`](agent-bus/) | 可选 SSH 任务信封投递脚本（`send.py`、`send-to-mac.ps1`） |
| [`examples/`](examples/) | 脱敏配置模板（`hub_config.example.json`、`mcp_config.example.json`、`sidecar.example.json`） |
| [`scripts/`](scripts/) | 敏感信息扫描器（[`sanitize_check.py`](scripts/sanitize_check.py)）与一键开源导出器（[`export_oss.py`](scripts/export_oss.py)） |
| [`docs/`](docs/) | 架构与接口文档（[`ARCHITECTURE.md`](docs/ARCHITECTURE.md)）、安全模型（[`SECURITY.md`](docs/SECURITY.md)）与视觉素材（`docs/assets/`） |
| [`tests/`](tests/) | 离线单元测试与端到端联调套件（31 项测试，覆盖核心安全、MCP 与发布流程） |

---

## 🚀 快速开始

### 1. 生成密钥与配置文件

使用 Python 标准库一键生成共享 `node_token`、Web 登录密码哈希与 `session_secret`：

```bash
python3 - <<'PY'
import getpass, hashlib, secrets

pw = getpass.getpass("设置 Hub 登录密码: ")
salt = secrets.token_hex(16)
pw_hash = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt.encode("utf-8"), 100_000).hex()

print("node_token     :", secrets.token_hex(32))
print("salt           :", salt)
print("password_hash  :", pw_hash)
print("session_secret :", secrets.token_hex(32))
PY
```

复制 [`examples/hub_config.example.json`](examples/hub_config.example.json) 为 `hub_config.json`（建议权限 `chmod 600 hub_config.json`），填入生成的密钥与各设备的 Tailscale（`100.x.y.z:18765`）或局域网地址。

### 2. 在各桌面端启动 Sidecar 节点

将对应的 `node_token` 写入 `node_token.txt`（`chmod 600`）或通过环境变量 `AGY_NODE_TOKEN` 注入：

```bash
# 方式 A：命令行直接启动
export AGY_NODE_TOKEN="<你的节点密钥>"
export AGY_REQUIRE_TOKEN=1
python3 node_agent.py

# 方式 B：作为 Antigravity 托管 Sidecar 运行
# 将 node_agent.py 复制为 ~/.gemini/config/sidecars/cross-device-inbox/watcher.py
# 将 examples/sidecar.example.json 复制为 ~/.gemini/config/sidecars/cross-device-inbox/sidecar.json
```

### 3. 启动中心 PWA 控制台

在 24/7 在线设备（如家用服务器、Mac 或 Android Termux）上运行：

```bash
HUB_HOST=127.0.0.1 HUB_PORT=8890 python3 hub_server.py
```

在手机浏览器中打开 `http://127.0.0.1:8890`（或已加入 `allowed_origins` 的 HTTPS 反代域名），点击「添加到主屏幕」即可作为独立 PWA 应用使用。

---

## 🔌 MCP 客户端接入

1. 复制 [`examples/mcp_config.example.json`](examples/mcp_config.example.json) 至 `~/.agent-bus/mcp_config.json`（`chmod 600`）。
2. 在 Antigravity、Claude Desktop 或 Claude Code 的 MCP 配置中注册 `agy_hub_mcp.py`：

```json
{
  "mcpServers": {
    "agy-hub": {
      "command": "python3",
      "args": ["/path/to/agy-mobile-hub/agy_hub_mcp.py"],
      "env": {
        "AGY_MCP_CONFIG": "/path/to/.agent-bus/mcp_config.json"
      }
    }
  }
}
```

接入后即可直接调用全部 15 个跨端工具，完整参数说明见 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)。

---

## 🔄 多端发布与脱敏校验

```bash
# 1. 只读检测各节点 SHA-256 漂移与在线健康状态
python3 deploy.py --target all --check

# 2. 预演发布计划（不修改任何远程/本地文件）
python3 deploy.py --target mac,win,phone --dry-run

# 3. 执行全量单元测试与端到端联调（31 项测试）
python3 -m unittest discover -s tests -v

# 4. 严格敏感信息扫描 & 导出干净的开源发布包至 dist/agy-mobile-hub-oss/
python3 scripts/export_oss.py
```

---

## 🔗 姊妹项目与进阶文档

- **姊妹项目（模型路由大脑层）**：[`ai-gateway-hub`](https://github.com/hawking-speed/ai-gateway-hub) — 纯 Go 零 CGO 多通道 AI 聚合网关、LAN/WAN 智能路由与 Passkey 运维面板（与本项目「跨端手脚执行层」解耦互补）。
- **架构与完整接口参考**：[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- **威胁模型、鉴权分层与安全核查清单**：[`docs/SECURITY.md`](docs/SECURITY.md)
- **开源协议**：[MIT License](LICENSE)
