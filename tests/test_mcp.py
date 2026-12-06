#!/usr/bin/env python3
"""Unit tests for agy_hub_mcp.py using local ephemeral mock HTTP nodes."""
from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import pathlib
import sys
import tempfile
import threading
import unittest
import urllib.parse

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import agy_hub_mcp as mcp


class MockNodeState:
    def __init__(self, expected_token: str, node_name: str, quota: dict | None = None):
        self.expected_token = expected_token
        self.node_name = node_name
        self.quota = quota or {
            "available": True,
            "updated_at": "2026-12-06T12:00:00Z",
            "five_hour": {"remaining_pct": 85, "resets_in": "3h"},
            "weekly": {"remaining_pct": 70, "resets_in": "5d"},
            "groups": [],
        }
        self.requests: list[tuple[str, str, dict | None]] = []
        self.created_convs: list[dict] = []
        self.appended_msgs: list[tuple[str, dict]] = []
        self.claude_posts: list[dict] = []
        self.approvals: dict[str, dict] = {}
        self.transfer_files: dict[str, bytes] = {}
        self.corrupt_transfer_sha = False
        self.audit_entries: list[dict] = [
            {"ts": "2026-12-06T12:00:00Z", "action": "exec", "status": 200, "summary": "git status"},
            {"ts": "2026-12-06T12:01:00Z", "action": "transfer", "status": 200, "summary": "upload demo.txt"},
        ]


def start_mock_node(state: MockNodeState) -> tuple[http.server.ThreadingHTTPServer, str]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _send_json(self, code: int, obj: dict):
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_bytes(self, code: int, raw: bytes, ctype: str):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _check_auth(self) -> bool:
            got = self.headers.get("X-Hub-Token", "")
            if got != state.expected_token:
                self._send_json(401, {"error": "unauthorized"})
                return False
            return True

        def _read_json(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                return {}
            return json.loads(self.rfile.read(length).decode("utf-8"))

        def do_GET(self):
            if not self._check_auth():
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path.rstrip("/")
            qs = urllib.parse.parse_qs(parsed.query)
            state.requests.append(("GET", self.path, None))

            if path == "/api/info":
                self._send_json(200, {
                    "online": True,
                    "hostname": state.node_name,
                    "running_count": 1,
                    "total_conversations": 2,
                    "workspaces": ["agy-mobile-hub", "demo-app"],
                    "latest_title": "Latest Task",
                    "has_claude": True,
                    "quota": state.quota,
                })
                return

            if path == "/api/quota":
                self._send_json(200, {"quota": state.quota, "refreshed": qs.get("refresh", ["0"])[0] == "1"})
                return

            if path == "/api/conversations":
                self._send_json(200, {
                    "conversations": [
                        {"id": "conv-1", "title": "Fix hub", "workspace": "agy-mobile-hub"},
                        {"id": "conv-2", "title": "Other task", "workspace": "demo-app"},
                    ]
                })
                return

            if path == "/api/conversations/conv-1/messages":
                self._send_json(200, {
                    "conversation": {"id": "conv-1", "title": "Fix hub", "workspace": "agy-mobile-hub", "running": False},
                    "messages": [
                        {"role": "user", "text": "Please inspect node_agent.py"},
                        {"role": "assistant", "text": "Checked endpoints and auth."},
                    ],
                    "context": {"model": "gemini-2.5-pro"},
                })
                return

            if path == "/api/conversations/conv-1/artifacts":
                self._send_json(200, {
                    "artifacts": [
                        {"name": "plan.md", "kind": "markdown", "size": 42},
                        {"name": "screen.png", "kind": "image", "size": 16},
                    ]
                })
                return

            if path == "/api/conversations/conv-1/artifacts/plan.md":
                self._send_json(200, {"name": "plan.md", "kind": "markdown", "content": "# Plan\nAll good."})
                return

            if path == "/api/conversations/conv-1/artifacts/screen.png":
                self._send_bytes(200, b"\x89PNG\r\n\x1a\nFAKEPNG!", "image/png")
                return

            if path == "/api/claude/conversations":
                self._send_json(200, {
                    "available": True,
                    "conversations": [
                        {"project_dir": "-Users-dev-proj", "session_id": "csess-1", "title": "Claude session"}
                    ],
                })
                return

            if path == "/api/claude/conversations/-Users-dev-proj/csess-1/messages":
                self._send_json(200, {
                    "conversation": {"session_id": "csess-1", "project_dir": "-Users-dev-proj"},
                    "messages": [{"role": "user", "text": "hi claude"}, {"role": "assistant", "text": "hello!"}],
                    "context": {"cwd": "/tmp/proj"},
                })
                return

            if path == "/api/approvals":
                self._send_json(200, {"approvals": list(state.approvals.values())})
                return

            if path == "/api/transfer":
                files = []
                for fname, raw in state.transfer_files.items():
                    files.append({
                        "name": fname,
                        "size": len(raw),
                        "sha256": hashlib.sha256(raw).hexdigest(),
                        "mtime": "2026-12-06T12:00:00Z",
                    })
                self._send_json(200, {"files": files})
                return

            if path.startswith("/api/transfer/"):
                fname = urllib.parse.unquote(path[len("/api/transfer/"):])
                if fname not in state.transfer_files:
                    self._send_json(404, {"error": "file not found"})
                    return
                raw = state.transfer_files[fname]
                sha = "0" * 64 if state.corrupt_transfer_sha else hashlib.sha256(raw).hexdigest()
                if qs.get("format", [""])[0] == "json":
                    self._send_json(200, {
                        "name": fname,
                        "size": len(raw),
                        "sha256": sha,
                        "content_b64": base64.b64encode(raw).decode("ascii"),
                    })
                else:
                    self._send_bytes(200, raw, "application/octet-stream")
                return

            if path == "/api/audit":
                limit = int(qs.get("limit", ["50"])[0])
                self._send_json(200, {"entries": state.audit_entries[:limit]})
                return

            self._send_json(404, {"error": f"not found: {path}"})

        def do_POST(self):
            if not self._check_auth():
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path.rstrip("/")
            body = self._read_json()
            state.requests.append(("POST", self.path, body))

            if path == "/api/conversations":
                state.created_convs.append(body)
                self._send_json(200, {
                    "ok": True,
                    "conversation_id": f"new-conv-{len(state.created_convs)}",
                    "model": body.get("model", ""),
                })
                return

            if path.startswith("/api/conversations/") and path.endswith("/messages"):
                cid = path.split("/")[3]
                state.appended_msgs.append((cid, body))
                self._send_json(200, {"ok": True, "conversation_id": cid})
                return

            if path == "/api/claude/conversations":
                state.claude_posts.append(body)
                self._send_json(200, {
                    "ok": True,
                    "started": True,
                    "session_id": body.get("session_id") or "claude-new-1",
                })
                return

            if path == "/api/exec":
                cmd = body.get("command") or []
                if cmd[:2] == ["git", "status"]:
                    self._send_json(200, {
                        "ok": True,
                        "status": "executed",
                        "command": cmd,
                        "cwd": body.get("cwd", "/tmp"),
                        "returncode": 0,
                        "stdout": "On branch main\nnothing to commit\n",
                        "stderr": "",
                        "duration_ms": 12,
                    })
                    return
                if cmd and cmd[0] == "rm":
                    self._send_json(403, {"ok": False, "status": "blocked", "error": "destructive command blocked"})
                    return
                aid = f"appr-{len(state.approvals) + 1}"
                rec = {
                    "approval_id": aid,
                    "status": "pending",
                    "command": cmd,
                    "cwd": body.get("cwd", "/tmp"),
                    "reason": body.get("reason", ""),
                    "expires_at": "2026-12-06T12:05:00Z",
                }
                state.approvals[aid] = rec
                self._send_json(202, {
                    "ok": True,
                    "status": "pending_approval",
                    "approval_id": aid,
                    "command": cmd,
                    "cwd": rec["cwd"],
                    "reason": rec["reason"],
                    "expires_at": rec["expires_at"],
                })
                return

            if path.startswith("/api/approvals/") and path.endswith("/approve"):
                aid = path.split("/")[3]
                if aid not in state.approvals:
                    self._send_json(404, {"error": "approval not found"})
                    return
                state.approvals[aid]["status"] = "approved"
                self._send_json(200, {
                    "ok": True,
                    "status": "executed",
                    "approval_id": aid,
                    "returncode": 0,
                    "stdout": "approved-output\n",
                    "stderr": "",
                    "duration_ms": 19,
                })
                return

            if path.startswith("/api/approvals/") and path.endswith("/reject"):
                aid = path.split("/")[3]
                if aid not in state.approvals:
                    self._send_json(404, {"error": "approval not found"})
                    return
                state.approvals[aid]["status"] = "rejected"
                self._send_json(200, {"ok": True, "status": "rejected", "approval_id": aid})
                return

            if path == "/api/transfer":
                fname = body.get("name", "")
                b64 = body.get("content_b64", "")
                raw = base64.b64decode(b64.encode("ascii"))
                state.transfer_files[fname] = raw
                sha = "f" * 64 if state.corrupt_transfer_sha else hashlib.sha256(raw).hexdigest()
                self._send_json(200, {
                    "ok": True,
                    "name": fname,
                    "size": len(raw),
                    "sha256": sha,
                    "path": f"/transfer/{fname}",
                })
                return

            self._send_json(404, {"error": f"not found: {path}"})

        def do_DELETE(self):
            if not self._check_auth():
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path.rstrip("/")
            state.requests.append(("DELETE", self.path, None))
            if path.startswith("/api/transfer/"):
                fname = urllib.parse.unquote(path[len("/api/transfer/"):])
                if fname not in state.transfer_files:
                    self._send_json(404, {"error": "file not found"})
                    return
                del state.transfer_files[fname]
                self._send_json(200, {"ok": True, "name": fname})
                return
            self._send_json(404, {"error": "not found"})

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, f"http://127.0.0.1:{port}"


class TestAgyHubMcp(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp_path = pathlib.Path(self.tmpdir.name)

        self.state_a = MockNodeState(
            expected_token="default-shared-token",
            node_name="node-a-host",
            quota={
                "available": True,
                "updated_at": "2026-12-06T12:00:00Z",
                "five_hour": {"remaining_pct": 15, "resets_in": "1h"},
                "weekly": {"remaining_pct": 60, "resets_in": "4d"},
            },
        )
        self.state_b = MockNodeState(
            expected_token="per-device-secret-b",
            node_name="node-b-host",
            quota={
                "available": True,
                "updated_at": "2026-12-06T12:00:00Z",
                "five_hour": {"remaining_pct": 88, "resets_in": "4h"},
                "weekly": {"remaining_pct": 75, "resets_in": "5d"},
            },
        )
        self.srv_a, self.url_a = start_mock_node(self.state_a)
        self.srv_b, self.url_b = start_mock_node(self.state_b)

        self.cfg_file = self.tmp_path / "mcp_config.json"
        self.cfg_file.write_text(json.dumps({
            "node_token": "default-shared-token",
            "devices": [
                {"id": "mac", "name": "Mac Dev", "endpoints": [self.url_a]},
                {"id": "custom-gpu", "name": "GPU Box", "token": "per-device-secret-b", "endpoints": [self.url_b]},
                {"id": "offline-node", "name": "Offline Box", "endpoints": ["http://127.0.0.1:1"]},
            ],
        }), encoding="utf-8")

        self._orig_env = os.environ.get("AGY_MCP_CONFIG")
        os.environ["AGY_MCP_CONFIG"] = str(self.cfg_file)

    def tearDown(self):
        if self._orig_env is None:
            os.environ.pop("AGY_MCP_CONFIG", None)
        else:
            os.environ["AGY_MCP_CONFIG"] = self._orig_env
        self.srv_a.shutdown()
        self.srv_a.server_close()
        self.srv_b.shutdown()
        self.srv_b.server_close()
        self.tmpdir.cleanup()

    def _call_rpc_tool(self, name: str, arguments: dict) -> tuple[bool, dict | str]:
        resp = mcp.handle_rpc_request({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        })
        assert resp is not None
        result = resp["result"]
        text = result["content"][0]["text"]
        if result["isError"]:
            return True, text
        return False, json.loads(text)

    def test_jsonrpc_lifecycle_and_tools_list(self):
        # Notification returns None
        self.assertIsNone(mcp.handle_rpc_request({"jsonrpc": "2.0", "method": "notifications/initialized"}))

        init = mcp.handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "agy-hub")
        self.assertEqual(init["result"]["protocolVersion"], "2024-11-05")

        ping = mcp.handle_rpc_request({"jsonrpc": "2.0", "id": 2, "method": "ping"})
        self.assertEqual(ping["result"], {})

        tlist = mcp.handle_rpc_request({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        tools = tlist["result"]["tools"]
        names = {t["name"] for t in tools}
        expected = {
            "list_agy_devices", "list_agy_conversations", "read_agy_messages", "send_to_agy",
            "check_agy_quotas", "list_claude_conversations", "read_claude_messages", "send_to_claude",
            "list_agy_artifacts", "read_agy_artifact", "handoff_context",
            "exec_on_device", "manage_device_approval", "transfer_file_between_devices", "read_device_audit",
        }
        self.assertEqual(names, expected)
        # Dynamic device IDs: no hardcoded enum on device field
        for t in tools:
            props = t["inputSchema"].get("properties", {})
            if "device" in props:
                self.assertNotIn("enum", props["device"])

        unknown = mcp.handle_rpc_request({"jsonrpc": "2.0", "id": 4, "method": "nonexistent/method"})
        self.assertEqual(unknown["error"]["code"], -32601)

    def test_list_devices_and_per_device_token(self):
        is_err, data = self._call_rpc_tool("list_agy_devices", {})
        self.assertFalse(is_err)
        by_id = {d["id"]: d for d in data["devices"]}
        self.assertTrue(by_id["mac"]["online"])
        self.assertTrue(by_id["mac"]["has_claude"])
        self.assertTrue(by_id["mac"]["quota"]["low_quota_warning"])
        # custom-gpu requires per-device token; if override failed it would be 401/offline
        self.assertTrue(by_id["custom-gpu"]["online"])
        self.assertFalse(by_id["custom-gpu"]["quota"]["low_quota_warning"])
        self.assertFalse(by_id["offline-node"]["online"])

    def test_core_agy_tools_backward_compatible(self):
        is_err, convs = self._call_rpc_tool("list_agy_conversations", {"device": "mac", "workspace": "mobile"})
        self.assertFalse(is_err)
        self.assertEqual(convs["count"], 1)
        self.assertEqual(convs["conversations"][0]["id"], "conv-1")

        is_err, msgs = self._call_rpc_tool("read_agy_messages", {"device": "mac", "conversation_id": "conv-1"})
        self.assertFalse(is_err)
        self.assertEqual(len(msgs["messages"]), 2)
        self.assertEqual(msgs["conversation"]["title"], "Fix hub")

        is_err, sent = self._call_rpc_tool("send_to_agy", {
            "device": "custom-gpu",
            "prompt": "Build release",
            "model": "gemini-2.5-pro",
            "effort": "high",
            "title": "Release Build",
        })
        self.assertFalse(is_err)
        self.assertTrue(sent["ok"])
        self.assertEqual(self.state_b.created_convs[-1]["model"], "gemini-2.5-pro")
        self.assertEqual(self.state_b.created_convs[-1]["effort"], "high")
        self.assertEqual(self.state_b.created_convs[-1]["title"], "Release Build")

        is_err, appended = self._call_rpc_tool("send_to_agy", {
            "device": "custom-gpu",
            "conversation_id": "conv-99",
            "prompt": "Follow up",
        })
        self.assertFalse(is_err)
        self.assertEqual(appended["conversation_id"], "conv-99")
        self.assertEqual(self.state_b.appended_msgs[-1], ("conv-99", {"prompt": "Follow up"}))

    def test_check_agy_quotas_warning_and_recommendation(self):
        is_err, res = self._call_rpc_tool("check_agy_quotas", {"refresh": True, "threshold_pct": 20})
        self.assertFalse(is_err)
        self.assertTrue(res["any_low_quota_warning"])
        self.assertEqual(res["recommended_device"], "custom-gpu")
        by_id = {d["id"]: d for d in res["devices"]}
        self.assertTrue(by_id["mac"]["low_quota_warning"])
        self.assertTrue(any("5h" in r for r in by_id["mac"]["low_quota_reasons"]))
        self.assertFalse(by_id["custom-gpu"]["low_quota_warning"])
        self.assertFalse(by_id["offline-node"]["online"])
        self.assertTrue(any(path == "/api/quota?refresh=1" for _, path, _ in self.state_a.requests))

        # Lower threshold to 10%: mac at 15% should no longer warn
        is_err, res2 = self._call_rpc_tool("check_agy_quotas", {"device": "mac", "threshold_pct": 10})
        self.assertFalse(is_err)
        self.assertFalse(res2["any_low_quota_warning"])
        self.assertEqual(res2["recommended_device"], "mac")

    def test_claude_tools(self):
        is_err, listed = self._call_rpc_tool("list_claude_conversations", {"device": "mac"})
        self.assertFalse(is_err)
        self.assertTrue(listed["available"])
        self.assertEqual(listed["count"], 1)

        is_err, msgs = self._call_rpc_tool("read_claude_messages", {
            "device": "mac",
            "project_dir": "-Users-dev-proj",
            "session_id": "csess-1",
        })
        self.assertFalse(is_err)
        self.assertEqual(len(msgs["messages"]), 2)

        is_err, sent = self._call_rpc_tool("send_to_claude", {
            "device": "custom-gpu",
            "prompt": "Run tests",
            "session_id": "csess-1",
            "cwd": "/tmp/proj",
            "model": "claude-sonnet-4",
            "effort": "medium",
        })
        self.assertFalse(is_err)
        self.assertTrue(sent["started"])
        self.assertEqual(sent["session_id"], "csess-1")
        self.assertEqual(self.state_b.claude_posts[-1]["cwd"], "/tmp/proj")

    def test_artifact_tools_markdown_and_binary(self):
        is_err, arts = self._call_rpc_tool("list_agy_artifacts", {"device": "mac", "conversation_id": "conv-1"})
        self.assertFalse(is_err)
        self.assertEqual(arts["count"], 2)

        is_err, md = self._call_rpc_tool("read_agy_artifact", {
            "device": "mac",
            "conversation_id": "conv-1",
            "filename": "plan.md",
        })
        self.assertFalse(is_err)
        self.assertEqual(md["kind"], "markdown")
        self.assertIn("# Plan", md["content"])

        is_err, img = self._call_rpc_tool("read_agy_artifact", {
            "device": "mac",
            "conversation_id": "conv-1",
            "filename": "screen.png",
        })
        self.assertFalse(is_err)
        self.assertEqual(img["kind"], "binary")
        self.assertEqual(img["content_type"], "image/png")
        self.assertEqual(img["size"], len(b"\x89PNG\r\n\x1a\nFAKEPNG!"))
        self.assertEqual(img["sha256"], hashlib.sha256(b"\x89PNG\r\n\x1a\nFAKEPNG!").hexdigest())

    def test_handoff_context_normal_and_degraded(self):
        is_err, res = self._call_rpc_tool("handoff_context", {
            "from_device": "mac",
            "from_conversation_id": "conv-1",
            "to_device": "custom-gpu",
            "instruction": "Continue fixing the tests",
            "summary": "Auth layer is done.",
            "recent_turns": 4,
            "model": "gemini-2.5-pro",
        })
        self.assertFalse(is_err)
        self.assertTrue(res["ok"])
        self.assertEqual(res["turns_included"], 2)
        self.assertEqual(res["artifacts_listed"], ["plan.md", "screen.png"])
        self.assertEqual(res["source_warnings"], [])
        prompt_sent = self.state_b.created_convs[-1]["prompt"]
        self.assertIn("[CROSS-DEVICE HANDOFF]", prompt_sent)
        self.assertIn("Auth layer is done.", prompt_sent)
        self.assertIn("plan.md, screen.png", prompt_sent)
        self.assertIn("Continue fixing the tests", prompt_sent)

        # Degraded handoff when source device is offline
        is_err, degraded = self._call_rpc_tool("handoff_context", {
            "from_device": "offline-node",
            "from_conversation_id": "conv-offline",
            "to_device": "custom-gpu",
            "to_conversation_id": "conv-existing",
            "summary": "Offline summary fallback",
            "instruction": "Pick up from summary",
        })
        self.assertFalse(is_err)
        self.assertTrue(degraded["ok"])
        self.assertEqual(degraded["to_conversation_id"], "conv-existing")
        self.assertTrue(len(degraded["source_warnings"]) >= 1)
        cid, msg_body = self.state_b.appended_msgs[-1]
        self.assertEqual(cid, "conv-existing")
        self.assertIn("Offline summary fallback", msg_body["prompt"])

    def test_exec_on_device_and_approvals(self):
        # 200 immediate execution for allowlisted read-only command
        is_err, res_ok = self._call_rpc_tool("exec_on_device", {
            "device": "mac",
            "command": ["git", "status"],
            "cwd": "/tmp",
            "reason": "check clean tree",
        })
        self.assertFalse(is_err)
        self.assertEqual(res_ok["http_status"], 200)
        self.assertEqual(res_ok["status"], "executed")
        self.assertIn("On branch main", res_ok["stdout"])

        # 202 pending_approval is NOT an MCP error!
        is_err, res_pending = self._call_rpc_tool("exec_on_device", {
            "device": "mac",
            "command": ["npm", "test"],
            "reason": "run test suite",
        })
        self.assertFalse(is_err)
        self.assertEqual(res_pending["http_status"], 202)
        self.assertEqual(res_pending["status"], "pending_approval")
        aid = res_pending["approval_id"]

        # List approvals
        is_err, listed = self._call_rpc_tool("manage_device_approval", {"device": "mac", "action": "list"})
        self.assertFalse(is_err)
        self.assertEqual(len(listed["approvals"]), 1)

        # Approve
        is_err, approved = self._call_rpc_tool("manage_device_approval", {
            "device": "mac",
            "action": "approve",
            "approval_id": aid,
        })
        self.assertFalse(is_err)
        self.assertEqual(approved["status"], "executed")
        self.assertIn("approved-output", approved["stdout"])

        # Second pending -> Reject
        is_err, res_pending2 = self._call_rpc_tool("exec_on_device", {
            "device": "mac",
            "command": ["pip", "install", "foo"],
        })
        self.assertFalse(is_err)
        aid2 = res_pending2["approval_id"]
        is_err, rejected = self._call_rpc_tool("manage_device_approval", {
            "device": "mac",
            "action": "reject",
            "approval_id": aid2,
        })
        self.assertFalse(is_err)
        self.assertEqual(rejected["status"], "rejected")

        # 403 blocked command returns MCP error
        is_err, err_text = self._call_rpc_tool("exec_on_device", {
            "device": "mac",
            "command": ["rm", "-rf", "/"],
        })
        self.assertTrue(is_err)
        self.assertIn("blocked", err_text)

    def test_transfer_file_between_devices_and_sha256(self):
        payload = b"hello cross-device transfer!\n"
        expected_sha = hashlib.sha256(payload).hexdigest()
        src_file = self.tmp_path / "sample.txt"
        src_file.write_bytes(payload)

        # upload_local -> mac
        is_err, up = self._call_rpc_tool("transfer_file_between_devices", {
            "action": "upload_local",
            "device": "mac",
            "local_path": str(src_file),
            "filename": "sample.txt",
        })
        self.assertFalse(is_err)
        self.assertEqual(up["sha256"], expected_sha)
        self.assertTrue(up["verified"])

        # list -> mac
        is_err, listed = self._call_rpc_tool("transfer_file_between_devices", {
            "action": "list",
            "device": "mac",
        })
        self.assertFalse(is_err)
        self.assertEqual(listed["count"], 1)
        self.assertEqual(listed["files"][0]["name"], "sample.txt")

        # copy_between mac -> custom-gpu
        is_err, copied = self._call_rpc_tool("transfer_file_between_devices", {
            "action": "copy_between",
            "from_device": "mac",
            "to_device": "custom-gpu",
            "filename": "sample.txt",
        })
        self.assertFalse(is_err)
        self.assertEqual(copied["sha256"], expected_sha)
        self.assertIn("sample.txt", self.state_b.transfer_files)

        # download_local from custom-gpu
        dst_file = self.tmp_path / "downloaded" / "sample.txt"
        is_err, dl = self._call_rpc_tool("transfer_file_between_devices", {
            "action": "download_local",
            "device": "custom-gpu",
            "filename": "sample.txt",
            "local_path": str(dst_file),
        })
        self.assertFalse(is_err)
        self.assertEqual(dl["sha256"], expected_sha)
        self.assertEqual(dst_file.read_bytes(), payload)

        # SHA-256 mismatch detection
        self.state_b.corrupt_transfer_sha = True
        is_err, err_msg = self._call_rpc_tool("transfer_file_between_devices", {
            "action": "download_local",
            "device": "custom-gpu",
            "filename": "sample.txt",
            "local_path": str(self.tmp_path / "bad.txt"),
        })
        self.assertTrue(is_err)
        self.assertIn("SHA-256 mismatch", err_msg)
        self.state_b.corrupt_transfer_sha = False

        # delete
        is_err, deleted = self._call_rpc_tool("transfer_file_between_devices", {
            "action": "delete",
            "device": "mac",
            "filename": "sample.txt",
        })
        self.assertFalse(is_err)
        self.assertTrue(deleted["ok"])
        self.assertNotIn("sample.txt", self.state_a.transfer_files)

    def test_read_device_audit(self):
        is_err, audit = self._call_rpc_tool("read_device_audit", {"device": "mac", "limit": 1})
        self.assertFalse(is_err)
        self.assertEqual(audit["count"], 1)
        self.assertEqual(audit["entries"][0]["action"], "exec")


if __name__ == "__main__":
    unittest.main()
