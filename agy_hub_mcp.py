#!/usr/bin/env python3
"""
Zero-dependency AI-Native Cross-Device MCP Server (JSON-RPC 2.0 over stdio)
exposing the multi-device Antigravity Hub to Claude Desktop, Claude Code, and
other MCP clients.

Tools (15):
  Core Antigravity (backward compatible):
    - list_agy_devices
    - list_agy_conversations
    - read_agy_messages
    - send_to_agy

  Quota & Scheduling:
    - check_agy_quotas

  Claude Code Cross-Device:
    - list_claude_conversations
    - read_claude_messages
    - send_to_claude

  Artifacts & Handoff:
    - list_agy_artifacts
    - read_agy_artifact
    - handoff_context

  Safe Remote Execution, Transfer & Audit:
    - exec_on_device
    - manage_device_approval
    - transfer_file_between_devices
    - read_device_audit
"""
from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import json
import os
import pathlib
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

CONFIG_PATH = pathlib.Path.home() / ".agent-bus" / "mcp_config.json"
FALLBACK_CONFIG_PATH = pathlib.Path(__file__).resolve().parent / "mcp_config_mac.json"
MAX_TRANSFER_BYTES = 10 * 1024 * 1024  # 10 MB


def resolve_config_path() -> pathlib.Path:
    env_path = os.environ.get("AGY_MCP_CONFIG", "").strip()
    if env_path:
        return pathlib.Path(env_path).expanduser()
    if CONFIG_PATH.exists():
        return CONFIG_PATH
    if FALLBACK_CONFIG_PATH.exists():
        return FALLBACK_CONFIG_PATH
    return CONFIG_PATH


def load_cfg() -> dict:
    path = resolve_config_path()
    return json.loads(path.read_text(encoding="utf-8"))


def get_device_token(cfg: dict, dev: dict) -> str:
    return str(dev.get("token") or cfg.get("node_token") or "")


def call_node_raw(
    dev: dict,
    token: str,
    method: str,
    path: str,
    body: dict | None = None,
    timeout: float = 4.0,
) -> tuple[int, bytes, str, int]:
    effective_token = str(dev.get("token") or token or "")
    data_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
    headers = {"X-Hub-Token": effective_token, "Accept": "application/json, */*"}
    if data_bytes is not None:
        headers["Content-Type"] = "application/json; charset=utf-8"
    last_err = "unreachable"
    for base in dev.get("endpoints", []):
        url = base.rstrip("/") + path
        req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
        try:
            t0 = time.monotonic()
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
                latency_ms = int((time.monotonic() - t0) * 1000)
                ctype = resp.headers.get("Content-Type", "")
                return resp.status, raw, ctype, latency_ms
        except urllib.error.HTTPError as e:
            raw = e.read()
            ctype = e.headers.get("Content-Type", "") if e.headers else ""
            return e.code, raw, ctype, 0
        except Exception as e:
            last_err = str(e)
            continue
    err_bytes = json.dumps({"error": f"Device offline or unreachable ({last_err})"}).encode("utf-8")
    return 503, err_bytes, "application/json", 0


def call_node(
    dev: dict,
    token: str,
    method: str,
    path: str,
    body: dict | None = None,
    timeout: float = 4.0,
) -> tuple[int, dict]:
    status, raw, _ctype, latency_ms = call_node_raw(
        dev, token, method, path, body=body, timeout=timeout
    )
    if not raw:
        parsed: dict = {}
    else:
        try:
            parsed = json.loads(raw.decode("utf-8", errors="replace"))
            if not isinstance(parsed, dict):
                parsed = {"data": parsed}
        except Exception:
            parsed = {"error": f"HTTP {status}", "raw_preview": raw[:200].decode("utf-8", errors="replace")}
    if 200 <= status < 300:
        parsed["_latency_ms"] = latency_ms
    return status, parsed


def find_device(cfg: dict, dev_id: str) -> dict:
    for d in cfg.get("devices", []):
        if d["id"] == dev_id:
            return d
    raise ValueError(f"Unknown device '{dev_id}'. Expected one of: {[d['id'] for d in cfg.get('devices', [])]}")


def _summarize_quota(quota: dict | None, threshold_pct: int = 20) -> dict | None:
    if not isinstance(quota, dict) or not quota:
        return None
    fh = quota.get("five_hour")
    wk = quota.get("weekly")
    groups = quota.get("groups") or []

    reasons: list[str] = []
    seen_reasons: set[str] = set()

    def _add_reason(msg: str) -> None:
        if msg not in seen_reasons:
            seen_reasons.add(msg)
            reasons.append(msg)

    pct_values: list[float] = []

    if isinstance(fh, dict) and isinstance(fh.get("remaining_pct"), (int, float)):
        pct = float(fh["remaining_pct"])
        pct_values.append(pct)
        if pct <= threshold_pct:
            _add_reason(f"5h quota low: {pct:g}% remaining (<= {threshold_pct}%)")

    if isinstance(wk, dict) and isinstance(wk.get("remaining_pct"), (int, float)):
        pct = float(wk["remaining_pct"])
        pct_values.append(pct)
        if pct <= threshold_pct:
            _add_reason(f"weekly quota low: {pct:g}% remaining (<= {threshold_pct}%)")

    for grp in groups:
        if not isinstance(grp, dict):
            continue
        gname = grp.get("name") or grp.get("label") or "group"
        g_fh = grp.get("five_hour")
        g_wk = grp.get("weekly")
        if isinstance(g_fh, dict) and isinstance(g_fh.get("remaining_pct"), (int, float)):
            pct = float(g_fh["remaining_pct"])
            pct_values.append(pct)
            if pct <= threshold_pct:
                _add_reason(f"{gname} 5h quota low: {pct:g}% remaining (<= {threshold_pct}%)")
        if isinstance(g_wk, dict) and isinstance(g_wk.get("remaining_pct"), (int, float)):
            pct = float(g_wk["remaining_pct"])
            pct_values.append(pct)
            if pct <= threshold_pct:
                _add_reason(f"{gname} weekly quota low: {pct:g}% remaining (<= {threshold_pct}%)")

    if pct_values:
        low_warning = bool(reasons)
    else:
        low_warning = bool(quota.get("low_quota_warning", False))
        for r in quota.get("low_quota_reasons") or []:
            _add_reason(str(r))

    out: dict = {
        "available": bool(quota.get("available", False)),
        "low_quota_warning": low_warning,
        "low_quota_reasons": reasons,
    }
    if quota.get("updated_at"):
        out["updated_at"] = quota["updated_at"]
    if isinstance(fh, dict):
        out["five_hour"] = fh
    if isinstance(wk, dict):
        out["weekly"] = wk
    if groups:
        out["groups"] = groups
    if quota.get("error"):
        out["error"] = quota["error"]
    return out


def _device_health_sort_key(entry: dict) -> tuple:
    """Higher tuple = healthier recommended device."""
    if not entry.get("online"):
        return (0, 0, 0, -1.0, -1.0, 0)
    avail = 1 if entry.get("available") else 0
    not_low = 0 if entry.get("low_quota_warning") else 1
    fh_pct = None
    wk_pct = None
    if isinstance(entry.get("five_hour"), dict) and isinstance(entry["five_hour"].get("remaining_pct"), (int, float)):
        fh_pct = float(entry["five_hour"]["remaining_pct"])
    if isinstance(entry.get("weekly"), dict) and isinstance(entry["weekly"].get("remaining_pct"), (int, float)):
        wk_pct = float(entry["weekly"]["remaining_pct"])
    pcts = [p for p in (fh_pct, wk_pct) if p is not None]
    min_pct = min(pcts) if pcts else -1.0
    fh_score = fh_pct if fh_pct is not None else min_pct
    latency = entry.get("latency_ms")
    neg_latency = -int(latency) if isinstance(latency, (int, float)) else -999999
    return (1, avail, not_low, min_pct, fh_score, neg_latency)


def _strip_internal(data: dict) -> dict:
    out = {k: v for k, v in data.items() if not k.startswith("_")}
    if "_latency_ms" in data:
        out["latency_ms"] = data["_latency_ms"]
    return out


TOOLS = [
    {
        "name": "list_agy_devices",
        "description": "List all configured Antigravity devices (e.g., win, mac, air) with live online status, latency, active running task count, workspaces, Claude CLI availability, and quota summary.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "list_agy_conversations",
        "description": "List recent Antigravity App conversations on a specific configured device (e.g., win, mac, or air).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device": {"type": "string", "description": "Target device ID configured in mcp_config.json (e.g., 'win', 'mac', 'air')."},
                "limit": {"type": "integer", "description": "Max conversations to return (default 20, max 100).", "default": 20},
                "workspace": {"type": "string", "description": "Optional workspace/project name substring filter."},
            },
            "required": ["device"],
            "additionalProperties": False,
        },
    },
    {
        "name": "read_agy_messages",
        "description": "Read the chat transcript and current run status of an Antigravity conversation on a specific device.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device": {"type": "string", "description": "Target device ID (e.g., 'win', 'mac', 'air')."},
                "conversation_id": {"type": "string", "description": "Conversation UUID from list_agy_conversations."},
                "limit": {"type": "integer", "description": "Max recent messages to return (default 30, max 200).", "default": 30},
            },
            "required": ["device", "conversation_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "send_to_agy",
        "description": "Send a prompt to an Antigravity desktop App on a configured device. Creates a new native conversation by default (supporting optional model, effort, title), or continues an existing conversation when conversation_id is provided.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device": {"type": "string", "description": "Target device ID (e.g., 'win', 'mac', 'air')."},
                "prompt": {"type": "string", "description": "Instruction or message to execute in the target device's Antigravity App."},
                "conversation_id": {"type": "string", "description": "Optional existing conversation UUID to append the message to instead of starting a new conversation."},
                "model": {"type": "string", "description": "Optional model ID when starting a new conversation."},
                "effort": {"type": "string", "description": "Optional reasoning effort level when starting a new conversation."},
                "title": {"type": "string", "description": "Optional conversation title when starting a new conversation."},
            },
            "required": ["device", "prompt"],
            "additionalProperties": False,
        },
    },
    {
        "name": "check_agy_quotas",
        "description": "Check Antigravity 5h/weekly quota status across all devices (in parallel) or one specific device, flag low_quota_warning when remaining % <= threshold_pct, and recommend the healthiest online device.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device": {"type": "string", "description": "Optional single device ID to query; omit to check all configured devices in parallel."},
                "refresh": {"type": "boolean", "description": "If true, force a live quota refresh (?refresh=1) on target device(s).", "default": False},
                "threshold_pct": {"type": "integer", "description": "Remaining percentage threshold at or below which low_quota_warning is triggered (default 20).", "default": 20},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "list_claude_conversations",
        "description": "List recent Claude Code CLI sessions on a specific device.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device": {"type": "string", "description": "Target device ID (e.g., 'win', 'mac', 'air')."},
                "limit": {"type": "integer", "description": "Max sessions to return (default 30, max 200).", "default": 30},
            },
            "required": ["device"],
            "additionalProperties": False,
        },
    },
    {
        "name": "read_claude_messages",
        "description": "Read the message transcript of a Claude Code CLI session on a specific device.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device": {"type": "string", "description": "Target device ID."},
                "project_dir": {"type": "string", "description": "Encoded Claude project directory name from list_claude_conversations."},
                "session_id": {"type": "string", "description": "Claude session UUID."},
                "limit": {"type": "integer", "description": "Max messages to return (default 60, max 400).", "default": 60},
            },
            "required": ["device", "project_dir", "session_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "send_to_claude",
        "description": "Send a prompt to Claude Code CLI on a target device, either starting a new session or resuming an existing session_id.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device": {"type": "string", "description": "Target device ID."},
                "prompt": {"type": "string", "description": "Prompt to send to Claude Code."},
                "session_id": {"type": "string", "description": "Optional existing session UUID to resume."},
                "cwd": {"type": "string", "description": "Optional working directory path on the target device."},
                "model": {"type": "string", "description": "Optional Claude model ID."},
                "effort": {"type": "string", "description": "Optional effort level (e.g., low, medium, high)."},
            },
            "required": ["device", "prompt"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_agy_artifacts",
        "description": "List generated artifacts (markdown docs, screenshots, etc.) for an Antigravity conversation on a specific device.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device": {"type": "string", "description": "Target device ID."},
                "conversation_id": {"type": "string", "description": "Conversation UUID."},
            },
            "required": ["device", "conversation_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "read_agy_artifact",
        "description": "Read a specific artifact from an Antigravity conversation. Returns markdown content for text artifacts or a metadata summary (content_type, size, sha256) for binary/image artifacts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device": {"type": "string", "description": "Target device ID."},
                "conversation_id": {"type": "string", "description": "Conversation UUID."},
                "filename": {"type": "string", "description": "Artifact filename from list_agy_artifacts."},
            },
            "required": ["device", "conversation_id", "filename"],
            "additionalProperties": False,
        },
    },
    {
        "name": "handoff_context",
        "description": "Package context from a conversation on from_device (metadata, recent turns, artifact names, optional summary) into a structured brief and send it to to_device (new conversation or existing to_conversation_id).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "from_device": {"type": "string", "description": "Source device ID."},
                "from_conversation_id": {"type": "string", "description": "Source conversation UUID."},
                "to_device": {"type": "string", "description": "Destination device ID."},
                "instruction": {"type": "string", "description": "Concrete task/instruction for the destination agent."},
                "summary": {"type": "string", "description": "Optional caller-provided summary of prior work."},
                "recent_turns": {"type": "integer", "description": "Number of recent turns to pull from source conversation (default 6, max 30).", "default": 6},
                "to_conversation_id": {"type": "string", "description": "Optional existing destination conversation UUID to append to."},
                "model": {"type": "string", "description": "Optional model ID when creating a new destination conversation."},
                "effort": {"type": "string", "description": "Optional effort level when creating a new destination conversation."},
            },
            "required": ["from_device", "from_conversation_id", "to_device", "instruction"],
            "additionalProperties": False,
        },
    },
    {
        "name": "exec_on_device",
        "description": "Run a command (argv list, shell=False) on a target device. Read-only allowlisted commands execute immediately (status='executed', HTTP 200). Non-allowlisted commands do NOT run immediately; they return status='pending_approval' (HTTP 202) with an approval_id requiring explicit confirmation via manage_device_approval.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device": {"type": "string", "description": "Target device ID."},
                "command": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "description": "Command argv list (e.g., ['git', 'status']). Executed with shell=False.",
                },
                "cwd": {"type": "string", "description": "Optional working directory on the target device."},
                "timeout": {"type": "integer", "description": "Optional timeout in seconds (1-60)."},
                "reason": {"type": "string", "description": "Optional human-readable reason for audit and approval review."},
            },
            "required": ["device", "command"],
            "additionalProperties": False,
        },
    },
    {
        "name": "manage_device_approval",
        "description": "List, approve, or reject pending remote command execution approvals on a target device.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device": {"type": "string", "description": "Target device ID."},
                "action": {"type": "string", "enum": ["list", "approve", "reject"], "description": "Approval action to perform."},
                "approval_id": {"type": "string", "description": "Approval ID (required for 'approve' and 'reject')."},
            },
            "required": ["device", "action"],
            "additionalProperties": False,
        },
    },
    {
        "name": "transfer_file_between_devices",
        "description": "Manage staged cross-device file transfers (max 10 MB) with SHA-256 integrity verification: list files on a device, upload a local file, copy a file between two devices, download to local disk, or delete a staged file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["list", "upload_local", "copy_between", "download_local", "delete"],
                    "description": "Transfer operation to perform.",
                },
                "device": {"type": "string", "description": "Target device ID (for list, upload_local, download_local, delete)."},
                "from_device": {"type": "string", "description": "Source device ID (for copy_between)."},
                "to_device": {"type": "string", "description": "Destination device ID (for copy_between)."},
                "filename": {"type": "string", "description": "Staged filename (required for copy_between, download_local, delete; optional for upload_local)."},
                "local_path": {"type": "string", "description": "Local filesystem path (required for upload_local and download_local)."},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
    },
    {
        "name": "read_device_audit",
        "description": "Read recent structured audit log entries from a target device's node agent.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device": {"type": "string", "description": "Target device ID."},
                "limit": {"type": "integer", "description": "Max audit entries to return (default 50, max 500).", "default": 50},
            },
            "required": ["device"],
            "additionalProperties": False,
        },
    },
]


def _format_turn_text(msg: dict, max_chars: int = 1200) -> str:
    role = msg.get("role") or msg.get("author") or "unknown"
    text = str(msg.get("text") or msg.get("content") or "").strip()
    if len(text) > max_chars:
        text = text[:max_chars] + "... [truncated]"
    return f"[{role}]: {text}"


def execute_tool(name: str, args: dict) -> dict:
    cfg = load_cfg()
    default_token = cfg.get("node_token", "")

    if name == "list_agy_devices":
        devs = cfg.get("devices", [])

        def _probe(d: dict) -> dict:
            tok = get_device_token(cfg, d)
            code, data = call_node(d, tok, "GET", "/api/info", timeout=2.5)
            out: dict = {"id": d["id"], "name": d["name"], "online": code == 200 and bool(data.get("online"))}
            if out["online"]:
                out.update({
                    "latency_ms": data.get("_latency_ms"),
                    "running_count": data.get("running_count", 0),
                    "total_conversations": data.get("total_conversations", 0),
                    "workspaces": data.get("workspaces", []),
                    "latest_title": data.get("latest_title", ""),
                })
                if "has_claude" in data:
                    out["has_claude"] = bool(data["has_claude"])
                q_summary = _summarize_quota(data.get("quota"))
                if q_summary is not None:
                    out["quota"] = q_summary
            else:
                out["error"] = data.get("error", "offline")
            return out

        with concurrent.futures.ThreadPoolExecutor(max_workers=len(devs) or 1) as ex:
            return {"devices": list(ex.map(_probe, devs))}

    if name == "list_agy_conversations":
        dev = find_device(cfg, args["device"])
        tok = get_device_token(cfg, dev)
        limit = max(1, min(int(args.get("limit", 20)), 100))
        code, data = call_node(dev, tok, "GET", f"/api/conversations?limit={limit}", timeout=5.0)
        if code != 200:
            raise RuntimeError(data.get("error", f"HTTP {code}"))
        convs = data.get("conversations", [])
        ws_filter = (args.get("workspace") or "").strip().lower()
        if ws_filter:
            convs = [
                c for c in convs
                if ws_filter in (c.get("workspace") or "").lower()
                or ws_filter in (c.get("title") or "").lower()
            ]
        return {"device": dev["id"], "count": len(convs), "conversations": convs}

    if name == "read_agy_messages":
        dev = find_device(cfg, args["device"])
        tok = get_device_token(cfg, dev)
        cid = args["conversation_id"].strip()
        limit = max(1, min(int(args.get("limit", 30)), 200))
        code, data = call_node(
            dev, tok, "GET", f"/api/conversations/{urllib.parse.quote(cid, safe='')}/messages?limit={limit}", timeout=6.0
        )
        if code != 200:
            raise RuntimeError(data.get("error", f"HTTP {code}"))
        out = {"device": dev["id"], "conversation": data.get("conversation"), "messages": data.get("messages", [])}
        if "context" in data:
            out["context"] = data["context"]
        return out

    if name == "send_to_agy":
        dev = find_device(cfg, args["device"])
        tok = get_device_token(cfg, dev)
        prompt = (args.get("prompt") or "").strip()
        cid = (args.get("conversation_id") or "").strip()
        if not prompt:
            raise ValueError("prompt cannot be empty")
        if cid:
            code, data = call_node(
                dev,
                tok,
                "POST",
                f"/api/conversations/{urllib.parse.quote(cid, safe='')}/messages",
                body={"prompt": prompt},
                timeout=20.0,
            )
        else:
            body: dict = {"prompt": prompt}
            for field in ("model", "effort", "title"):
                val = (args.get(field) or "").strip()
                if val:
                    body[field] = val
            code, data = call_node(dev, tok, "POST", "/api/conversations", body=body, timeout=20.0)
        if code != 200 or not data.get("ok"):
            raise RuntimeError(data.get("error", f"HTTP {code}"))
        res = {"ok": True, "device": dev["id"], "conversation_id": data.get("conversation_id", cid)}
        if data.get("model"):
            res["model"] = data["model"]
        return res

    if name == "check_agy_quotas":
        dev_filter = (args.get("device") or "").strip()
        refresh = bool(args.get("refresh", False))
        threshold_pct = max(0, min(int(args.get("threshold_pct", 20)), 100))
        targets = [find_device(cfg, dev_filter)] if dev_filter else list(cfg.get("devices", []))
        path = "/api/quota?refresh=1" if refresh else "/api/quota"
        req_timeout = 25.0 if refresh else 5.0

        def _check_one(d: dict) -> dict:
            tok = get_device_token(cfg, d)
            code, data = call_node(d, tok, "GET", path, timeout=req_timeout)
            if code != 200:
                return {
                    "id": d["id"],
                    "name": d.get("name", d["id"]),
                    "online": False,
                    "available": False,
                    "low_quota_warning": False,
                    "low_quota_reasons": [],
                    "error": data.get("error", f"HTTP {code}"),
                }
            quota = data.get("quota") if isinstance(data.get("quota"), dict) else data
            summary = _summarize_quota(quota, threshold_pct=threshold_pct) or {
                "available": False,
                "low_quota_warning": False,
                "low_quota_reasons": [],
            }
            return {
                "id": d["id"],
                "name": d.get("name", d["id"]),
                "online": True,
                "latency_ms": data.get("_latency_ms"),
                **summary,
            }

        with concurrent.futures.ThreadPoolExecutor(max_workers=len(targets) or 1) as ex:
            results = list(ex.map(_check_one, targets))

        online_devs = [r for r in results if r.get("online")]
        recommended: str | None = None
        reason = "No online devices available."
        if online_devs:
            best = max(online_devs, key=_device_health_sort_key)
            recommended = best["id"]
            if best.get("available") and not best.get("low_quota_warning"):
                fh = (best.get("five_hour") or {}).get("remaining_pct")
                wk = (best.get("weekly") or {}).get("remaining_pct")
                reason = f"Online with healthy quota (5h={fh}%, weekly={wk}%)."
            elif best.get("available"):
                reason = "Online with highest remaining quota among low-quota devices."
            else:
                reason = "Online (quota metrics unavailable)."

        return {
            "threshold_pct": threshold_pct,
            "any_low_quota_warning": any(r.get("low_quota_warning") for r in results),
            "recommended_device": recommended,
            "recommendation_reason": reason,
            "devices": results,
        }

    if name == "list_claude_conversations":
        dev = find_device(cfg, args["device"])
        tok = get_device_token(cfg, dev)
        limit = max(1, min(int(args.get("limit", 30)), 200))
        code, data = call_node(dev, tok, "GET", f"/api/claude/conversations?limit={limit}", timeout=6.0)
        if code != 200:
            raise RuntimeError(data.get("error", f"HTTP {code}"))
        convs = data.get("conversations", [])
        return {
            "device": dev["id"],
            "available": bool(data.get("available", False)),
            "count": len(convs),
            "conversations": convs,
        }

    if name == "read_claude_messages":
        dev = find_device(cfg, args["device"])
        tok = get_device_token(cfg, dev)
        project_dir = (args.get("project_dir") or "").strip()
        session_id = (args.get("session_id") or "").strip()
        if not project_dir or not session_id:
            raise ValueError("project_dir and session_id are required")
        limit = max(1, min(int(args.get("limit", 60)), 400))
        q_proj = urllib.parse.quote(project_dir, safe="")
        q_sid = urllib.parse.quote(session_id, safe="")
        code, data = call_node(
            dev, tok, "GET", f"/api/claude/conversations/{q_proj}/{q_sid}/messages?limit={limit}", timeout=8.0
        )
        if code != 200:
            raise RuntimeError(data.get("error", f"HTTP {code}"))
        return {
            "device": dev["id"],
            "conversation": data.get("conversation"),
            "messages": data.get("messages", []),
            "context": data.get("context"),
        }

    if name == "send_to_claude":
        dev = find_device(cfg, args["device"])
        tok = get_device_token(cfg, dev)
        prompt = (args.get("prompt") or "").strip()
        if not prompt:
            raise ValueError("prompt cannot be empty")
        body: dict = {"prompt": prompt}
        for field in ("session_id", "cwd", "model", "effort"):
            val = (args.get(field) or "").strip()
            if val:
                body[field] = val
        code, data = call_node(dev, tok, "POST", "/api/claude/conversations", body=body, timeout=15.0)
        if code != 200 or not data.get("ok"):
            raise RuntimeError(data.get("error", f"HTTP {code}"))
        return {
            "ok": True,
            "device": dev["id"],
            "started": bool(data.get("started", True)),
            "session_id": data.get("session_id", ""),
        }

    if name == "list_agy_artifacts":
        dev = find_device(cfg, args["device"])
        tok = get_device_token(cfg, dev)
        cid = (args.get("conversation_id") or "").strip()
        if not cid:
            raise ValueError("conversation_id is required")
        code, data = call_node(
            dev, tok, "GET", f"/api/conversations/{urllib.parse.quote(cid, safe='')}/artifacts", timeout=6.0
        )
        if code != 200:
            raise RuntimeError(data.get("error", f"HTTP {code}"))
        arts = data.get("artifacts", [])
        return {"device": dev["id"], "conversation_id": cid, "count": len(arts), "artifacts": arts}

    if name == "read_agy_artifact":
        dev = find_device(cfg, args["device"])
        tok = get_device_token(cfg, dev)
        cid = (args.get("conversation_id") or "").strip()
        fname = (args.get("filename") or "").strip()
        if not cid or not fname:
            raise ValueError("conversation_id and filename are required")
        path = f"/api/conversations/{urllib.parse.quote(cid, safe='')}/artifacts/{urllib.parse.quote(fname, safe='')}"
        status, raw, ctype, _latency = call_node_raw(dev, tok, "GET", path, timeout=10.0)
        if status != 200:
            try:
                err = json.loads(raw.decode("utf-8", errors="replace")).get("error", f"HTTP {status}")
            except Exception:
                err = f"HTTP {status}"
            raise RuntimeError(err)
        if "json" in ctype.lower():
            data = json.loads(raw.decode("utf-8", errors="replace"))
            return {
                "device": dev["id"],
                "conversation_id": cid,
                "name": data.get("name", fname),
                "kind": data.get("kind", "markdown"),
                "content": data.get("content", ""),
            }
        return {
            "device": dev["id"],
            "conversation_id": cid,
            "name": fname,
            "kind": "binary",
            "content_type": ctype or "application/octet-stream",
            "size": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }

    if name == "handoff_context":
        from_dev = find_device(cfg, args["from_device"])
        to_dev = find_device(cfg, args["to_device"])
        from_cid = (args.get("from_conversation_id") or "").strip()
        instruction = (args.get("instruction") or "").strip()
        summary = (args.get("summary") or "").strip()
        recent_turns = max(0, min(int(args.get("recent_turns", 6)), 30))
        to_cid = (args.get("to_conversation_id") or "").strip()
        if not from_cid:
            raise ValueError("from_conversation_id is required")
        if not instruction:
            raise ValueError("instruction cannot be empty")

        from_tok = get_device_token(cfg, from_dev)
        to_tok = get_device_token(cfg, to_dev)
        q_from_cid = urllib.parse.quote(from_cid, safe="")

        source_warnings: list[str] = []
        src_meta: dict = {}
        src_msgs: list[dict] = []
        src_artifacts: list[str] = []

        msg_limit = max(recent_turns, 1)
        m_code, m_data = call_node(
            from_dev, from_tok, "GET", f"/api/conversations/{q_from_cid}/messages?limit={msg_limit}", timeout=8.0
        )
        if m_code == 200:
            src_meta = m_data.get("conversation") or {}
            if recent_turns > 0:
                src_msgs = (m_data.get("messages") or [])[-recent_turns:]
        else:
            source_warnings.append(f"Failed to read source messages: {m_data.get('error', f'HTTP {m_code}')}")

        a_code, a_data = call_node(
            from_dev, from_tok, "GET", f"/api/conversations/{q_from_cid}/artifacts", timeout=6.0
        )
        if a_code == 200:
            for item in a_data.get("artifacts") or []:
                if isinstance(item, dict) and item.get("name"):
                    src_artifacts.append(str(item["name"]))
                elif isinstance(item, str):
                    src_artifacts.append(item)
        else:
            source_warnings.append(f"Failed to read source artifacts: {a_data.get('error', f'HTTP {a_code}')}")

        src_title = str(src_meta.get("title") or "").strip()
        src_workspace = str(src_meta.get("workspace") or "").strip()

        lines: list[str] = [
            "[CROSS-DEVICE HANDOFF]",
            f"Source Device: {from_dev['id']} ({from_dev.get('name', from_dev['id'])})",
            f"Source Conversation: {from_cid}",
        ]
        if src_title:
            lines.append(f"Source Title: {src_title}")
        if src_workspace:
            lines.append(f"Workspace: {src_workspace}")
        if summary:
            lines.extend(["", "## Summary", summary])
        if src_msgs:
            lines.extend(["", f"## Recent Context (last {len(src_msgs)} turns)"])
            for m in src_msgs:
                lines.append(_format_turn_text(m))
        if src_artifacts:
            lines.extend(["", "## Source Artifacts", ", ".join(src_artifacts)])
        if source_warnings:
            lines.extend(["", "## Source Read Notes", *[f"- {w}" for w in source_warnings]])
        lines.extend(["", "## Instruction", instruction])
        brief = "\n".join(lines)

        if to_cid:
            s_code, s_data = call_node(
                to_dev,
                to_tok,
                "POST",
                f"/api/conversations/{urllib.parse.quote(to_cid, safe='')}/messages",
                body={"prompt": brief},
                timeout=20.0,
            )
        else:
            body = {"prompt": brief}
            for field in ("model", "effort"):
                val = (args.get(field) or "").strip()
                if val:
                    body[field] = val
            handoff_title = f"Handoff from {from_dev['id']}: {src_title}" if src_title else f"Handoff from {from_dev['id']}"
            body["title"] = handoff_title[:120]
            s_code, s_data = call_node(to_dev, to_tok, "POST", "/api/conversations", body=body, timeout=20.0)

        if s_code != 200 or not s_data.get("ok"):
            raise RuntimeError(s_data.get("error", f"HTTP {s_code}"))

        return {
            "ok": True,
            "from_device": from_dev["id"],
            "from_conversation_id": from_cid,
            "to_device": to_dev["id"],
            "to_conversation_id": s_data.get("conversation_id", to_cid),
            "turns_included": len(src_msgs),
            "artifacts_listed": src_artifacts,
            "source_warnings": source_warnings,
            "brief_length": len(brief),
        }

    if name == "exec_on_device":
        dev = find_device(cfg, args["device"])
        tok = get_device_token(cfg, dev)
        command = args.get("command")
        if not isinstance(command, list) or not command or not all(isinstance(x, str) and x for x in command):
            raise ValueError("command must be a non-empty list of non-empty strings")
        body: dict = {"command": command}
        if args.get("cwd"):
            body["cwd"] = str(args["cwd"])
        req_timeout = 20.0
        if args.get("timeout") is not None:
            t_val = max(1, min(int(args["timeout"]), 60))
            body["timeout"] = t_val
            req_timeout = max(15.0, float(t_val) + 10.0)
        if args.get("reason"):
            body["reason"] = str(args["reason"])
        code, data = call_node(dev, tok, "POST", "/api/exec", body=body, timeout=req_timeout)
        if code not in (200, 202):
            raise RuntimeError(data.get("error", f"HTTP {code}"))
        return {"device": dev["id"], "http_status": code, **_strip_internal(data)}

    if name == "manage_device_approval":
        dev = find_device(cfg, args["device"])
        tok = get_device_token(cfg, dev)
        action = (args.get("action") or "").strip().lower()
        aid = (args.get("approval_id") or "").strip()
        if action == "list":
            code, data = call_node(dev, tok, "GET", "/api/approvals", timeout=6.0)
            if code != 200:
                raise RuntimeError(data.get("error", f"HTTP {code}"))
            return {"device": dev["id"], "approvals": data.get("approvals", [])}
        if action in ("approve", "reject"):
            if not aid:
                raise ValueError(f"approval_id is required for action '{action}'")
            q_aid = urllib.parse.quote(aid, safe="")
            req_timeout = 70.0 if action == "approve" else 8.0
            code, data = call_node(dev, tok, "POST", f"/api/approvals/{q_aid}/{action}", body={}, timeout=req_timeout)
            if code != 200:
                raise RuntimeError(data.get("error", f"HTTP {code}"))
            return {"device": dev["id"], **_strip_internal(data)}
        raise ValueError(f"Unsupported action '{action}'. Expected one of: list, approve, reject")

    if name == "transfer_file_between_devices":
        action = (args.get("action") or "").strip().lower()

        if action == "list":
            dev = find_device(cfg, args["device"])
            tok = get_device_token(cfg, dev)
            code, data = call_node(dev, tok, "GET", "/api/transfer", timeout=6.0)
            if code != 200:
                raise RuntimeError(data.get("error", f"HTTP {code}"))
            files = data.get("files", [])
            return {"action": "list", "device": dev["id"], "count": len(files), "files": files}

        if action == "upload_local":
            dev = find_device(cfg, args["device"])
            tok = get_device_token(cfg, dev)
            local_path_str = (args.get("local_path") or "").strip()
            if not local_path_str:
                raise ValueError("local_path is required for upload_local")
            src = pathlib.Path(local_path_str).expanduser()
            if not src.is_file():
                raise ValueError(f"Local file not found: {src}")
            raw = src.read_bytes()
            if len(raw) > MAX_TRANSFER_BYTES:
                raise ValueError(f"File exceeds 10 MB transfer limit ({len(raw)} bytes)")
            fname = (args.get("filename") or src.name).strip()
            expected_sha = hashlib.sha256(raw).hexdigest()
            b64 = base64.b64encode(raw).decode("ascii")
            code, data = call_node(
                dev, tok, "POST", "/api/transfer", body={"name": fname, "content_b64": b64}, timeout=30.0
            )
            if code != 200 or not data.get("ok"):
                raise RuntimeError(data.get("error", f"HTTP {code}"))
            remote_sha = data.get("sha256")
            if remote_sha and remote_sha != expected_sha:
                raise RuntimeError(f"SHA-256 mismatch on upload: local={expected_sha}, remote={remote_sha}")
            return {
                "ok": True,
                "action": "upload_local",
                "device": dev["id"],
                "name": data.get("name", fname),
                "size": len(raw),
                "sha256": expected_sha,
                "verified": True,
            }

        if action == "copy_between":
            from_dev = find_device(cfg, args["from_device"])
            to_dev = find_device(cfg, args["to_device"])
            fname = (args.get("filename") or "").strip()
            if not fname:
                raise ValueError("filename is required for copy_between")
            from_tok = get_device_token(cfg, from_dev)
            to_tok = get_device_token(cfg, to_dev)
            q_fname = urllib.parse.quote(fname, safe="")
            g_code, g_data = call_node(
                from_dev, from_tok, "GET", f"/api/transfer/{q_fname}?format=json", timeout=30.0
            )
            if g_code != 200:
                raise RuntimeError(g_data.get("error", f"HTTP {g_code}"))
            b64 = g_data.get("content_b64")
            if not isinstance(b64, str):
                raise RuntimeError("Source device did not return content_b64")
            raw = base64.b64decode(b64.encode("ascii"), validate=True)
            if len(raw) > MAX_TRANSFER_BYTES:
                raise ValueError(f"File exceeds 10 MB transfer limit ({len(raw)} bytes)")
            computed_sha = hashlib.sha256(raw).hexdigest()
            src_sha = g_data.get("sha256")
            if src_sha and src_sha != computed_sha:
                raise RuntimeError(f"SHA-256 mismatch on source read: declared={src_sha}, actual={computed_sha}")
            p_code, p_data = call_node(
                to_dev, to_tok, "POST", "/api/transfer", body={"name": fname, "content_b64": b64}, timeout=30.0
            )
            if p_code != 200 or not p_data.get("ok"):
                raise RuntimeError(p_data.get("error", f"HTTP {p_code}"))
            dst_sha = p_data.get("sha256")
            if dst_sha and dst_sha != computed_sha:
                raise RuntimeError(f"SHA-256 mismatch on destination write: expected={computed_sha}, remote={dst_sha}")
            return {
                "ok": True,
                "action": "copy_between",
                "from_device": from_dev["id"],
                "to_device": to_dev["id"],
                "name": p_data.get("name", fname),
                "size": len(raw),
                "sha256": computed_sha,
                "verified": True,
            }

        if action == "download_local":
            dev = find_device(cfg, args["device"])
            tok = get_device_token(cfg, dev)
            fname = (args.get("filename") or "").strip()
            local_path_str = (args.get("local_path") or "").strip()
            if not fname or not local_path_str:
                raise ValueError("filename and local_path are required for download_local")
            q_fname = urllib.parse.quote(fname, safe="")
            code, data = call_node(dev, tok, "GET", f"/api/transfer/{q_fname}?format=json", timeout=30.0)
            if code != 200:
                raise RuntimeError(data.get("error", f"HTTP {code}"))
            b64 = data.get("content_b64")
            if not isinstance(b64, str):
                raise RuntimeError("Device did not return content_b64")
            raw = base64.b64decode(b64.encode("ascii"), validate=True)
            if len(raw) > MAX_TRANSFER_BYTES:
                raise ValueError(f"File exceeds 10 MB transfer limit ({len(raw)} bytes)")
            computed_sha = hashlib.sha256(raw).hexdigest()
            remote_sha = data.get("sha256")
            if remote_sha and remote_sha != computed_sha:
                raise RuntimeError(f"SHA-256 mismatch on download: remote={remote_sha}, actual={computed_sha}")
            dest = pathlib.Path(local_path_str).expanduser()
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
            return {
                "ok": True,
                "action": "download_local",
                "device": dev["id"],
                "name": fname,
                "local_path": str(dest),
                "size": len(raw),
                "sha256": computed_sha,
                "verified": True,
            }

        if action == "delete":
            dev = find_device(cfg, args["device"])
            tok = get_device_token(cfg, dev)
            fname = (args.get("filename") or "").strip()
            if not fname:
                raise ValueError("filename is required for delete")
            q_fname = urllib.parse.quote(fname, safe="")
            code, data = call_node(dev, tok, "DELETE", f"/api/transfer/{q_fname}", timeout=8.0)
            if code != 200 or not data.get("ok"):
                raise RuntimeError(data.get("error", f"HTTP {code}"))
            return {"ok": True, "action": "delete", "device": dev["id"], "name": data.get("name", fname)}

        raise ValueError(
            f"Unsupported transfer action '{action}'. Expected one of: list, upload_local, copy_between, download_local, delete"
        )

    if name == "read_device_audit":
        dev = find_device(cfg, args["device"])
        tok = get_device_token(cfg, dev)
        limit = max(1, min(int(args.get("limit", 50)), 500))
        code, data = call_node(dev, tok, "GET", f"/api/audit?limit={limit}", timeout=6.0)
        if code != 200:
            raise RuntimeError(data.get("error", f"HTTP {code}"))
        entries = data.get("entries", [])
        return {"device": dev["id"], "count": len(entries), "entries": entries}

    # Unused default_token kept for clarity when extending
    _ = default_token
    raise ValueError(f"Unknown tool: {name}")


def handle_rpc_request(req: dict) -> dict | None:
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    # Notifications have no id
    if req_id is None:
        return None

    try:
        if method == "initialize":
            proto = params.get("protocolVersion") or "2024-11-05"
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "agy-hub", "version": "2.0.0"},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
        if method == "tools/call":
            tname = params.get("name", "")
            targs = params.get("arguments") or {}
            try:
                res = execute_tool(tname, targs)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Error: {exc}"}],
                        "isError": True,
                    },
                }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }
    except Exception as exc:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32603, "message": str(exc)},
        }


def write_msg(obj: dict) -> None:
    line = json.dumps(obj, ensure_ascii=False)
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def main() -> None:
    # Force UTF-8 stdio on Windows
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    for raw_line in sys.stdin:
        raw_line = raw_line.strip()
        if not raw_line:
            continue
        try:
            req = json.loads(raw_line)
        except Exception:
            continue

        resp = handle_rpc_request(req)
        if resp is not None:
            write_msg(resp)


if __name__ == "__main__":
    main()
