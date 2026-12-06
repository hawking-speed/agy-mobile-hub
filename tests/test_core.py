#!/usr/bin/env python3
"""
End-to-end integration test suite for agy-mobile-hub.

Wires together the REAL:
  - node_agent.NodeAPIHandler (on ephemeral 127.0.0.1:0)
  - hub_server.HubHandler (on ephemeral 127.0.0.1:0)
  - agy_hub_mcp.execute_tool (pointed at the real ephemeral NodeAPIHandler)

All filesystem paths, caches, approval state, and environment variables are
isolated inside a TemporaryDirectory and fully restored in tearDown.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import pathlib
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import agy_hub_mcp as mcp
import hub_server
import node_agent


def _pbkdf2_hex(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        100_000,
    ).hex()


def _http_request(
    port: int,
    method: str,
    path: str,
    body: dict | bytes | None = None,
    headers: dict[str, str] | None = None,
    raw_content_length: int | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Low-level HTTP request helper against 127.0.0.1:<port> preserving headers and status."""
    hdrs = dict(headers or {})
    payload: bytes | None = None
    if isinstance(body, dict):
        payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json; charset=utf-8")
    elif isinstance(body, (bytes, bytearray)):
        payload = bytes(body)

    if raw_content_length is not None:
        hdrs["Content-Length"] = str(raw_content_length)
    elif payload is not None:
        hdrs["Content-Length"] = str(len(payload))

    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        conn.putrequest(method, path)
        for k, v in hdrs.items():
            conn.putheader(k, v)
        conn.endheaders()
        if payload is not None:
            conn.send(payload)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw
    finally:
        conn.close()


def _extract_cookie(set_cookie_header: str, name: str) -> str:
    for part in set_cookie_header.split(";"):
        part = part.strip()
        if part.startswith(f"{name}="):
            return part
    return ""


class IsolatedHubNodeMixin:
    """Base mixin that starts real ephemeral NodeAPIHandler + HubHandler in full isolation."""

    TEST_PASSWORD = "test-hub-password-123"
    TEST_SALT = "test-salt-unit"
    TEST_SESSION_SECRET = "test-session-secret-unit"
    TEST_NODE_TOKEN = "test-node-token-primary"
    TEST_GLOBAL_TOKEN = "test-global-token-default"

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._td.name)

        # Save env vars we touch
        self._env_keys = (
            "AGY_NODE_TOKEN",
            "AGY_REQUIRE_TOKEN",
            "AGY_LOW_QUOTA_PCT",
            "HUB_CONFIG_PATH",
            "HUB_ALLOWED_ORIGINS",
            "AGY_MCP_CONFIG",
        )
        self._saved_env = {k: os.environ.get(k) for k in self._env_keys}
        for k in self._env_keys:
            os.environ.pop(k, None)

        # Save node_agent module globals
        self._saved_node_attrs = {
            name: getattr(node_agent, name)
            for name in (
                "INBOX",
                "PENDING",
                "PROCESSING",
                "DONE",
                "FAILED",
                "UPLOADS",
                "TRANSFER_DIR",
                "AUDIT_LOG",
                "EXEC_POLICY_FILE",
                "DELETED_CONVS_FILE",
                "TOKEN_FILE",
                "DB_PATH",
                "BRAIN_DIR",
                "ANNOTATIONS_DIR",
                "CLAUDE_PROJECTS_DIR",
                "_QUOTA_CACHE",
                "_QUOTA_LAST_TS",
            )
        }
        with node_agent._APPROVALS_LOCK:
            self._saved_approvals = dict(node_agent._APPROVALS)
            node_agent._APPROVALS.clear()

        # Save hub_server module globals
        self._saved_hub_attrs = {
            name: getattr(hub_server, name)
            for name in (
                "CONFIG_PATH",
                "USER_CONFIG_PATH",
                "_CONFIG_CACHE_KEY",
                "_CONFIG_CACHE_DATA",
            )
        }
        with hub_server._LOGIN_LOCK:
            self._saved_login_failures = {k: list(v) for k, v in hub_server._LOGIN_FAILURES.items()}
            hub_server._LOGIN_FAILURES.clear()

        # Save agy_hub_mcp module globals
        self._saved_mcp_attrs = {
            name: getattr(mcp, name)
            for name in ("CONFIG_PATH", "FALLBACK_CONFIG_PATH")
        }

        # Set up isolated filesystem tree for node_agent
        self.inbox_dir = self.tmp / "inbox"
        self.transfer_dir = self.inbox_dir / "transfer"
        self.audit_log = self.inbox_dir / "audit.jsonl"
        self.exec_policy_file = self.inbox_dir / "exec_policy.json"
        self.token_file = self.tmp / "isolated_node_token.txt"
        self.token_file.write_text(self.TEST_NODE_TOKEN + "\n", encoding="utf-8")

        for d in (
            self.inbox_dir / "pending",
            self.inbox_dir / "processing",
            self.inbox_dir / "done",
            self.inbox_dir / "failed",
            self.inbox_dir / "uploads",
            self.transfer_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)

        node_agent.INBOX = self.inbox_dir
        node_agent.PENDING = self.inbox_dir / "pending"
        node_agent.PROCESSING = self.inbox_dir / "processing"
        node_agent.DONE = self.inbox_dir / "done"
        node_agent.FAILED = self.inbox_dir / "failed"
        node_agent.UPLOADS = self.inbox_dir / "uploads"
        node_agent.TRANSFER_DIR = self.transfer_dir
        node_agent.AUDIT_LOG = self.audit_log
        node_agent.EXEC_POLICY_FILE = self.exec_policy_file
        node_agent.DELETED_CONVS_FILE = self.inbox_dir / "deleted_convs.json"
        node_agent.TOKEN_FILE = self.token_file
        node_agent.DB_PATH = self.tmp / "nonexistent_summaries.db"
        node_agent.BRAIN_DIR = self.tmp / "brain"
        node_agent.ANNOTATIONS_DIR = self.tmp / "annotations"
        node_agent.CLAUDE_PROJECTS_DIR = self.tmp / "claude_projects"

        # Seed deterministic quota cache so /api/info and /api/quota never invoke real `agy` CLI
        with node_agent._QUOTA_LOCK:
            node_agent._QUOTA_CACHE = {
                "available": True,
                "updated_at": "2026-12-06T12:00:00Z",
                "five_hour": {"remaining_pct": 15, "remaining_fraction": 0.15, "reset_time": "2026-12-06T17:00:00Z"},
                "weekly": {"remaining_pct": 80, "remaining_fraction": 0.80, "reset_time": "2026-12-13T00:00:00Z"},
                "groups": [
                    {
                        "name": "Gemini",
                        "five_hour": {"remaining_pct": 15, "remaining_fraction": 0.15, "reset_time": "2026-12-06T17:00:00Z"},
                        "weekly": {"remaining_pct": 80, "remaining_fraction": 0.80, "reset_time": "2026-12-13T00:00:00Z"},
                    },
                    {
                        "name": "Claude/GPT",
                        "five_hour": {"remaining_pct": 60, "remaining_fraction": 0.60, "reset_time": "2026-12-06T17:00:00Z"},
                        "weekly": {"remaining_pct": 10, "remaining_fraction": 0.10, "reset_time": "2026-12-13T00:00:00Z"},
                    },
                ],
            }
            node_agent._QUOTA_LAST_TS = time.monotonic()

        # Start real ephemeral NodeAPIHandler
        self.node_server = ThreadingHTTPServer(("127.0.0.1", 0), node_agent.NodeAPIHandler)
        self.node_port = self.node_server.server_address[1]
        self.node_url = f"http://127.0.0.1:{self.node_port}"
        self.node_thread = threading.Thread(target=self.node_server.serve_forever, daemon=True)
        self.node_thread.start()

        # Build isolated hub config pointing to the real ephemeral node
        self.hub_config_path = self.tmp / "isolated_hub_cfg.json"
        self.hub_cfg_data = {
            "auth": {
                "salt": self.TEST_SALT,
                "password_hash": _pbkdf2_hex(self.TEST_PASSWORD, self.TEST_SALT),
                "session_secret": self.TEST_SESSION_SECRET,
            },
            "node_token": self.TEST_NODE_TOKEN,
            "allowed_origins": ["https://hub.example.com"],
            "devices": [
                {
                    "id": "node1",
                    "name": "Test Node 1",
                    "endpoints": [self.node_url],
                },
                {
                    "id": "node_bad_tok",
                    "name": "Test Node Bad Override",
                    "token": "test-wrong-override-token",
                    "endpoints": [self.node_url],
                },
            ],
        }
        self._write_hub_config(self.hub_cfg_data)

        hub_server.USER_CONFIG_PATH = self.tmp / "nonexistent_user_cfg.json"
        hub_server.CONFIG_PATH = self.hub_config_path
        with hub_server._CONFIG_LOCK:
            hub_server._CONFIG_CACHE_KEY = None
            hub_server._CONFIG_CACHE_DATA = None

        # Start real ephemeral HubHandler
        self.hub_server = ThreadingHTTPServer(("127.0.0.1", 0), hub_server.HubHandler)
        self.hub_port = self.hub_server.server_address[1]
        self.hub_url = f"http://127.0.0.1:{self.hub_port}"
        self.hub_thread = threading.Thread(target=self.hub_server.serve_forever, daemon=True)
        self.hub_thread.start()

        # Build isolated MCP config pointing to the real ephemeral node
        self.mcp_config_path = self.tmp / "isolated_mcp_cfg.json"
        self.mcp_cfg_data = {
            "node_token": self.TEST_NODE_TOKEN,
            "devices": [
                {
                    "id": "node1",
                    "name": "Test Node 1",
                    "endpoints": [self.node_url],
                },
            ],
        }
        self.mcp_config_path.write_text(json.dumps(self.mcp_cfg_data), encoding="utf-8")
        mcp.CONFIG_PATH = self.mcp_config_path
        mcp.FALLBACK_CONFIG_PATH = self.tmp / "nonexistent_mcp_fallback.json"

    def tearDown(self) -> None:
        self.hub_server.shutdown()
        self.hub_server.server_close()
        self.hub_thread.join(timeout=5)

        self.node_server.shutdown()
        self.node_server.server_close()
        self.node_thread.join(timeout=5)

        # Restore node_agent globals
        for name, val in self._saved_node_attrs.items():
            setattr(node_agent, name, val)
        with node_agent._APPROVALS_LOCK:
            node_agent._APPROVALS.clear()
            node_agent._APPROVALS.update(self._saved_approvals)

        # Restore hub_server globals
        for name, val in self._saved_hub_attrs.items():
            setattr(hub_server, name, val)
        with hub_server._LOGIN_LOCK:
            hub_server._LOGIN_FAILURES.clear()
            hub_server._LOGIN_FAILURES.update(self._saved_login_failures)

        # Restore agy_hub_mcp globals
        for name, val in self._saved_mcp_attrs.items():
            setattr(mcp, name, val)

        # Restore env vars
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

        self._td.cleanup()

    def _write_hub_config(self, data: dict, bump_mtime_ns: int | None = None) -> None:
        self.hub_config_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        if bump_mtime_ns is not None:
            os.utime(self.hub_config_path, ns=(bump_mtime_ns, bump_mtime_ns))

    def _hub_login(self, password: str | None = None, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], dict, str]:
        pw = self.TEST_PASSWORD if password is None else password
        code, hdrs, raw = _http_request(
            self.hub_port,
            "POST",
            "/api/auth/login",
            body={"password": pw},
            headers=headers,
        )
        data = json.loads(raw.decode("utf-8")) if raw else {}
        cookie = _extract_cookie(hdrs.get("set-cookie", ""), hub_server.SESSION_COOKIE)
        return code, hdrs, data, cookie


class TestHubServerSecurityAndConfig(IsolatedHubNodeMixin, unittest.TestCase):
    def test_config_loading_and_mtime_cache(self) -> None:
        cfg1 = hub_server.load_config()
        cfg2 = hub_server.load_config()
        self.assertIs(cfg1, cfg2, "Unchanged mtime should return cached config dict")
        self.assertEqual(cfg1["node_token"], self.TEST_NODE_TOKEN)

        # Mutate config file and advance mtime_ns deterministically
        old_mtime_ns = self.hub_config_path.stat().st_mtime_ns
        updated = dict(self.hub_cfg_data)
        updated["allowed_origins"] = ["https://reloaded.example.com"]
        self._write_hub_config(updated, bump_mtime_ns=old_mtime_ns + 5_000_000_000)

        cfg3 = hub_server.load_config()
        self.assertIsNot(cfg3, cfg1, "Changed mtime should invalidate cache and reload config")
        self.assertEqual(cfg3["allowed_origins"], ["https://reloaded.example.com"])

    def test_pbkdf2_login_session_cookie_and_logout(self) -> None:
        # Initially unauthenticated
        code, hdrs, raw = _http_request(self.hub_port, "GET", "/api/auth/me")
        self.assertEqual(code, 200)
        self.assertFalse(json.loads(raw)["authenticated"])

        # Protected route rejects unauthenticated access
        code, _, _ = _http_request(self.hub_port, "GET", "/api/devices")
        self.assertEqual(code, 401)

        # Bad password fails with 401
        code, _, _, bad_cookie = self._hub_login(
            password="wrong-password",
            headers={"X-Forwarded-For": "192.0.2.5"},
        )
        self.assertEqual(code, 401)
        self.assertEqual(bad_cookie, "")

        # Valid PBKDF2 login succeeds with HttpOnly SameSite=Lax cookie
        code, hdrs, data, cookie = self._hub_login(
            headers={"X-Forwarded-For": "192.0.2.5", "X-Forwarded-Proto": "https"}
        )
        self.assertEqual(code, 200)
        self.assertTrue(data["ok"])
        self.assertTrue(cookie.startswith(f"{hub_server.SESSION_COOKIE}=v1:"))
        sc = hdrs.get("set-cookie", "")
        self.assertIn("HttpOnly", sc)
        self.assertIn("SameSite=Lax", sc)
        self.assertIn("Secure", sc)

        # Authenticated session passes /api/auth/me and /api/devices
        code, _, raw = _http_request(self.hub_port, "GET", "/api/auth/me", headers={"Cookie": cookie})
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(raw)["authenticated"])

        # Logout clears cookie
        code, hdrs, raw = _http_request(self.hub_port, "POST", "/api/auth/logout", body={}, headers={"Cookie": cookie})
        self.assertEqual(code, 200)
        self.assertIn("Max-Age=0", hdrs.get("set-cookie", ""))

    def test_login_bruteforce_rate_limit_isolation_and_clear(self) -> None:
        ip_a = "192.0.2.10"
        ip_b = "192.0.2.20"
        ip_c = "192.0.2.30"

        # 5 bad attempts from IP A -> 401 each
        for _ in range(5):
            code, _, _, _ = self._hub_login(password="bad-pass", headers={"X-Forwarded-For": ip_a})
            self.assertEqual(code, 401)

        # 6th attempt from IP A -> 429 with Retry-After header even with valid password
        code, hdrs, data, _ = self._hub_login(password=self.TEST_PASSWORD, headers={"X-Forwarded-For": ip_a})
        self.assertEqual(code, 429)
        self.assertGreaterEqual(int(data["retry_after"]), 1)
        self.assertGreaterEqual(int(hdrs.get("retry-after", "0")), 1)

        # Separate IP B is unaffected
        code, _, data, _ = self._hub_login(password=self.TEST_PASSWORD, headers={"X-Forwarded-For": ip_b})
        self.assertEqual(code, 200)
        self.assertTrue(data["ok"])

        # IP C: 2 bad attempts -> 1 valid login clears failures -> 4 more bad attempts still 401 (not 429)
        for _ in range(2):
            code, _, _, _ = self._hub_login(password="bad-pass", headers={"X-Forwarded-For": ip_c})
            self.assertEqual(code, 401)
        code, _, _, _ = self._hub_login(password=self.TEST_PASSWORD, headers={"X-Forwarded-For": ip_c})
        self.assertEqual(code, 200)
        with hub_server._LOGIN_LOCK:
            self.assertNotIn(ip_c, hub_server._LOGIN_FAILURES)
        for _ in range(4):
            code, _, _, _ = self._hub_login(password="bad-pass", headers={"X-Forwarded-For": ip_c})
            self.assertEqual(code, 401)

    def test_csrf_origin_enforcement(self) -> None:
        _, _, _, cookie = self._hub_login()
        same_origin = f"http://127.0.0.1:{self.hub_port}"

        # Cross-site Sec-Fetch-Site -> 403
        code, _, raw = _http_request(
            self.hub_port,
            "POST",
            "/api/devices/node1/exec",
            body={"command": ["pwd"]},
            headers={"Cookie": cookie, "Sec-Fetch-Site": "cross-site"},
        )
        self.assertEqual(code, 403)
        self.assertIn("forbidden origin", json.loads(raw)["error"])

        # Mismatched Origin -> 403
        code, _, _ = _http_request(
            self.hub_port,
            "POST",
            "/api/devices/node1/exec",
            body={"command": ["pwd"]},
            headers={"Cookie": cookie, "Origin": "https://evil.example"},
        )
        self.assertEqual(code, 403)

        # Mismatched Referer (when Origin omitted) -> 403
        code, _, _ = _http_request(
            self.hub_port,
            "DELETE",
            "/api/devices/node1/transfer/nonexistent.txt",
            headers={"Cookie": cookie, "Referer": "https://evil.example/attack"},
        )
        self.assertEqual(code, 403)

        # Same-origin Origin matching Host -> allowed (200)
        code, _, raw = _http_request(
            self.hub_port,
            "POST",
            "/api/devices/node1/exec",
            body={"command": ["pwd"], "cwd": str(self.tmp)},
            headers={"Cookie": cookie, "Origin": same_origin, "Sec-Fetch-Site": "same-origin"},
        )
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["status"], "executed")

        # Explicitly configured allowed_origins -> allowed (200)
        code, _, raw = _http_request(
            self.hub_port,
            "POST",
            "/api/devices/node1/exec",
            body={"command": ["pwd"], "cwd": str(self.tmp)},
            headers={"Cookie": cookie, "Origin": "https://hub.example.com"},
        )
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["status"], "executed")

        # Non-browser API client (no Origin, Referer, or Sec-Fetch-Site) -> allowed (200)
        code, _, raw = _http_request(
            self.hub_port,
            "POST",
            "/api/devices/node1/exec",
            body={"command": ["pwd"], "cwd": str(self.tmp)},
            headers={"Cookie": cookie},
        )
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["status"], "executed")

    def test_security_headers_on_api_and_static(self) -> None:
        for path in ("/api/auth/me", "/api/devices", "/manifest.json"):
            code, hdrs, _ = _http_request(self.hub_port, "GET", path)
            self.assertIn(code, (200, 401))
            self.assertEqual(hdrs.get("x-content-type-options"), "nosniff", f"Missing nosniff on {path}")
            self.assertEqual(hdrs.get("x-frame-options"), "DENY", f"Missing X-Frame-Options on {path}")
            self.assertEqual(hdrs.get("referrer-policy"), "same-origin", f"Missing Referrer-Policy on {path}")

    def test_body_size_limits(self) -> None:
        _, _, _, cookie = self._hub_login()

        # Control endpoint (/api/auth/login) rejects > 64 KB with 413
        oversized_control = json.dumps({"password": "x" * (hub_server.MAX_BODY_CONTROL + 1024)}).encode("utf-8")
        code, _, raw = _http_request(
            self.hub_port,
            "POST",
            "/api/auth/login",
            body=oversized_control,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(code, 413)
        self.assertIn("too large", json.loads(raw)["error"])

        # Control endpoint (/api/devices/node1/exec) rejects > 64 KB with 413
        oversized_exec = json.dumps({"command": ["pwd"], "reason": "a" * (hub_server.MAX_BODY_CONTROL + 512)}).encode("utf-8")
        code, _, raw = _http_request(
            self.hub_port,
            "POST",
            "/api/devices/node1/exec",
            body=oversized_exec,
            headers={"Cookie": cookie, "Content-Type": "application/json"},
        )
        self.assertEqual(code, 413)

        # Large-body transfer route accepts > 64 KB payload (e.g. ~80 KB)
        payload_bytes = b"A" * (70 * 1024)
        code, _, raw = _http_request(
            self.hub_port,
            "POST",
            "/api/devices/node1/transfer",
            body={"name": "large_ok.bin", "content_b64": base64.b64encode(payload_bytes).decode("ascii")},
            headers={"Cookie": cookie},
        )
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(raw)["ok"])

        # Large-body transfer route rejects > 20 MB declared Content-Length with 413
        code, _, _ = _http_request(
            self.hub_port,
            "POST",
            "/api/devices/node1/transfer",
            body=b"{}",
            headers={"Cookie": cookie, "Content-Type": "application/json"},
            raw_content_length=hub_server.MAX_BODY_LARGE + 1,
        )
        self.assertEqual(code, 413)

    def test_per_device_token_override(self) -> None:
        # Reconfigure hub with a wrong global node_token, and a valid per-device token override on dev_override
        old_mtime_ns = self.hub_config_path.stat().st_mtime_ns
        cfg = dict(self.hub_cfg_data)
        cfg["node_token"] = self.TEST_GLOBAL_TOKEN  # Does NOT match NodeAPIHandler's TEST_NODE_TOKEN
        cfg["devices"] = [
            {
                "id": "dev_default",
                "name": "Uses Global Token",
                "endpoints": [self.node_url],
            },
            {
                "id": "dev_override",
                "name": "Uses Per-Device Token Override",
                "token": self.TEST_NODE_TOKEN,
                "endpoints": [self.node_url],
            },
        ]
        self._write_hub_config(cfg, bump_mtime_ns=old_mtime_ns + 5_000_000_000)

        _, _, _, cookie = self._hub_login()

        # Device inheriting global token fails auth at node_agent (401)
        code_def, _, _ = _http_request(
            self.hub_port,
            "GET",
            "/api/devices/dev_default/audit",
            headers={"Cookie": cookie},
        )
        self.assertEqual(code_def, 401)

        # Device with per-device token override succeeds at node_agent (200)
        code_ovr, _, raw_ovr = _http_request(
            self.hub_port,
            "GET",
            "/api/devices/dev_override/audit",
            headers={"Cookie": cookie},
        )
        self.assertEqual(code_ovr, 200)
        self.assertIn("entries", json.loads(raw_ovr))


class TestNodeAgentAuthExecApprovals(IsolatedHubNodeMixin, unittest.TestCase):
    def _node_headers(self, token: str | None = None) -> dict[str, str]:
        tok = self.TEST_NODE_TOKEN if token is None else token
        return {"X-Hub-Token": tok}

    def test_node_token_auth_and_require_token_503(self) -> None:
        # Missing token -> 401
        code, hdrs, _ = _http_request(self.node_port, "GET", "/api/audit")
        self.assertEqual(code, 401)
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
        self.assertEqual(hdrs.get("x-frame-options"), "DENY")

        # Wrong token -> 401
        code, _, _ = _http_request(self.node_port, "GET", "/api/audit", headers={"X-Hub-Token": "test-wrong-tok"})
        self.assertEqual(code, 401)

        # Correct token -> 200
        code, _, _ = _http_request(self.node_port, "GET", "/api/audit", headers=self._node_headers())
        self.assertEqual(code, 200)

        # Empty token + AGY_REQUIRE_TOKEN=1 -> 503
        self.token_file.write_text("", encoding="utf-8")
        os.environ["AGY_REQUIRE_TOKEN"] = "1"
        code, _, raw = _http_request(self.node_port, "GET", "/api/audit")
        self.assertEqual(code, 503)
        self.assertIn("required", json.loads(raw)["error"].lower())

        # Empty token without AGY_REQUIRE_TOKEN -> 200 (dev mode)
        os.environ.pop("AGY_REQUIRE_TOKEN", None)
        code, _, _ = _http_request(self.node_port, "GET", "/api/audit")
        self.assertEqual(code, 200)

    def test_exec_allowlist_denylist_and_approval_lifecycle(self) -> None:
        hdrs = self._node_headers()

        # 1. Allowlist immediate 200
        code, _, raw = _http_request(
            self.node_port,
            "POST",
            "/api/exec",
            body={"command": ["pwd"], "cwd": str(self.tmp), "reason": "check cwd"},
            headers=hdrs,
        )
        self.assertEqual(code, 200)
        data = json.loads(raw)
        self.assertTrue(data["ok"])
        self.assertEqual(data["status"], "executed")
        self.assertEqual(data["returncode"], 0)
        self.assertIn(self.tmp.name, data["stdout"])

        # 2. Hard denylist -> 403
        for denied_cmd in (
            ["rm", "-rf", "/"],
            ["sh", "-c", "echo bypass"],
            ["shutdown", "-h", "now"],
            ["cat", "/tmp/node_token.txt"],
            ["cat", "/tmp/hub_config.json"],
        ):
            code, _, raw = _http_request(
                self.node_port,
                "POST",
                "/api/exec",
                body={"command": denied_cmd},
                headers=hdrs,
            )
            self.assertEqual(code, 403, f"Expected 403 for {denied_cmd}")
            self.assertEqual(json.loads(raw)["status"], "blocked")

        # 3. Non-allowlisted -> 202 pending_approval
        code, _, raw = _http_request(
            self.node_port,
            "POST",
            "/api/exec",
            body={"command": ["echo", "approved-output-42"], "cwd": str(self.tmp), "reason": "test approval"},
            headers=hdrs,
        )
        self.assertEqual(code, 202)
        pending = json.loads(raw)
        self.assertEqual(pending["status"], "pending_approval")
        aid = pending["approval_id"]
        self.assertTrue(aid.startswith("apr_"))

        # 4. GET /api/approvals lists pending approval
        code, _, raw = _http_request(self.node_port, "GET", "/api/approvals", headers=hdrs)
        self.assertEqual(code, 200)
        approvals = json.loads(raw)["approvals"]
        self.assertTrue(any(a["approval_id"] == aid and a["status"] == "pending" for a in approvals))

        # 5. POST /api/approvals/{id}/approve -> 200 executes command
        code, _, raw = _http_request(self.node_port, "POST", f"/api/approvals/{aid}/approve", body={}, headers=hdrs)
        self.assertEqual(code, 200)
        approved = json.loads(raw)
        self.assertTrue(approved["ok"])
        self.assertEqual(approved["status"], "executed")
        self.assertEqual(approved["approval_id"], aid)
        self.assertEqual(approved["returncode"], 0)
        self.assertIn("approved-output-42", approved["stdout"])

        # 6. Replay approve -> 409 conflict
        code, _, raw = _http_request(self.node_port, "POST", f"/api/approvals/{aid}/approve", body={}, headers=hdrs)
        self.assertEqual(code, 409)
        self.assertEqual(json.loads(raw)["status"], "approved")

        # 7. Reject a fresh pending approval -> 200, then replay -> 409
        code, _, raw = _http_request(
            self.node_port,
            "POST",
            "/api/exec",
            body={"command": ["echo", "to-be-rejected"]},
            headers=hdrs,
        )
        self.assertEqual(code, 202)
        aid_rej = json.loads(raw)["approval_id"]

        code, _, raw = _http_request(self.node_port, "POST", f"/api/approvals/{aid_rej}/reject", body={}, headers=hdrs)
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["status"], "rejected")

        code, _, _ = _http_request(self.node_port, "POST", f"/api/approvals/{aid_rej}/approve", body={}, headers=hdrs)
        self.assertEqual(code, 409)

        # 8. Unknown approval_id -> 404
        code, _, _ = _http_request(self.node_port, "POST", "/api/approvals/apr_does_not_exist/approve", body={}, headers=hdrs)
        self.assertEqual(code, 404)
        code, _, _ = _http_request(self.node_port, "POST", "/api/approvals/apr_does_not_exist/reject", body={}, headers=hdrs)
        self.assertEqual(code, 404)

        # 9. Expired approval -> 410
        code, _, raw = _http_request(
            self.node_port,
            "POST",
            "/api/exec",
            body={"command": ["echo", "to-expire"]},
            headers=hdrs,
        )
        self.assertEqual(code, 202)
        aid_exp = json.loads(raw)["approval_id"]
        with node_agent._APPROVALS_LOCK:
            node_agent._APPROVALS[aid_exp]["_expires_ts"] = time.monotonic() - 1.0

        code, _, raw = _http_request(self.node_port, "POST", f"/api/approvals/{aid_exp}/approve", body={}, headers=hdrs)
        self.assertEqual(code, 410)
        self.assertEqual(json.loads(raw)["status"], "expired")

        # Expired approval also returns 410 on reject and is hidden from default pending list
        code, _, _ = _http_request(self.node_port, "POST", f"/api/approvals/{aid_exp}/reject", body={}, headers=hdrs)
        self.assertEqual(code, 410)

        code, _, raw = _http_request(self.node_port, "GET", "/api/approvals", headers=hdrs)
        self.assertFalse(any(a["approval_id"] == aid_exp for a in json.loads(raw)["approvals"]))
        code, _, raw = _http_request(self.node_port, "GET", "/api/approvals?all=1", headers=hdrs)
        self.assertTrue(any(a["approval_id"] == aid_exp and a["status"] == "expired" for a in json.loads(raw)["approvals"]))


class TestHubNodeProxyIntegration(IsolatedHubNodeMixin, unittest.TestCase):
    def test_transfer_proxy_json_raw_delete_and_traversal_rejection(self) -> None:
        _, _, _, cookie = self._hub_login()
        auth_hdr = {"Cookie": cookie}

        content = b"Hello cross-device transfer!\n\x00\x01\x02binary-tail"
        expected_sha = hashlib.sha256(content).hexdigest()
        b64 = base64.b64encode(content).decode("ascii")

        # POST upload via Hub -> Node
        code, hdrs, raw = _http_request(
            self.hub_port,
            "POST",
            "/api/devices/node1/transfer",
            body={"name": "bundle_01.bin", "content_b64": b64},
            headers=auth_hdr,
        )
        self.assertEqual(code, 200)
        up = json.loads(raw)
        self.assertTrue(up["ok"])
        self.assertEqual(up["name"], "bundle_01.bin")
        self.assertEqual(up["size"], len(content))
        self.assertEqual(up["sha256"], expected_sha)

        # GET list via Hub -> Node
        code, _, raw = _http_request(self.hub_port, "GET", "/api/devices/node1/transfer", headers=auth_hdr)
        self.assertEqual(code, 200)
        files = json.loads(raw)["files"]
        self.assertTrue(any(f["name"] == "bundle_01.bin" and f["sha256"] == expected_sha for f in files))

        # GET ?format=json via Hub -> Node
        code, _, raw = _http_request(
            self.hub_port,
            "GET",
            "/api/devices/node1/transfer/bundle_01.bin?format=json",
            headers=auth_hdr,
        )
        self.assertEqual(code, 200)
        jdl = json.loads(raw)
        self.assertEqual(jdl["sha256"], expected_sha)
        self.assertEqual(base64.b64decode(jdl["content_b64"]), content)

        # GET raw download via Hub -> Node
        code, hdrs, raw = _http_request(
            self.hub_port,
            "GET",
            "/api/devices/node1/transfer/bundle_01.bin",
            headers=auth_hdr,
        )
        self.assertEqual(code, 200)
        self.assertEqual(raw, content)
        self.assertEqual(hdrs.get("cache-control"), "no-store")
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")

        # Path traversal & hidden file rejection -> 400 (at Hub AND Node)
        for bad_path in (
            "/api/devices/node1/transfer/..escape",
            "/api/devices/node1/transfer/.hidden",
        ):
            code, _, _ = _http_request(self.hub_port, "GET", bad_path, headers=auth_hdr)
            self.assertEqual(code, 400, f"Expected 400 for GET {bad_path}")
            code, _, _ = _http_request(self.hub_port, "DELETE", bad_path, headers=auth_hdr)
            self.assertEqual(code, 400, f"Expected 400 for DELETE {bad_path}")

        code, _, _ = _http_request(
            self.hub_port,
            "POST",
            "/api/devices/node1/transfer",
            body={"name": "../escape.txt", "content_b64": b64},
            headers=auth_hdr,
        )
        self.assertEqual(code, 400)

        # Direct Node traversal check as well
        code, _, _ = _http_request(
            self.node_port,
            "GET",
            "/api/transfer/..escape",
            headers={"X-Hub-Token": self.TEST_NODE_TOKEN},
        )
        self.assertEqual(code, 400)

        # DELETE via Hub -> Node
        code, _, raw = _http_request(
            self.hub_port,
            "DELETE",
            "/api/devices/node1/transfer/bundle_01.bin",
            headers=auth_hdr,
        )
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(raw)["ok"])

        # Subsequent GET -> 404
        code, _, _ = _http_request(
            self.hub_port,
            "GET",
            "/api/devices/node1/transfer/bundle_01.bin",
            headers=auth_hdr,
        )
        self.assertEqual(code, 404)

    def test_audit_proxy_records_actions_and_never_logs_tokens(self) -> None:
        _, _, _, cookie = self._hub_login()
        auth_hdr = {"Cookie": cookie}

        # Trigger a 401 auth failure (via node_bad_tok), allowlisted exec, blocked exec, and transfer upload
        _http_request(self.hub_port, "GET", "/api/devices/node_bad_tok/audit", headers=auth_hdr)
        _http_request(
            self.hub_port,
            "POST",
            "/api/devices/node1/exec",
            body={"command": ["pwd"], "cwd": str(self.tmp)},
            headers=auth_hdr,
        )
        _http_request(
            self.hub_port,
            "POST",
            "/api/devices/node1/exec",
            body={"command": ["sh", "-c", "id"]},
            headers=auth_hdr,
        )
        _http_request(
            self.hub_port,
            "POST",
            "/api/devices/node1/transfer",
            body={"name": "audit_demo.txt", "content_b64": base64.b64encode(b"hi").decode("ascii")},
            headers=auth_hdr,
        )

        code, _, raw = _http_request(self.hub_port, "GET", "/api/devices/node1/audit?limit=50", headers=auth_hdr)
        self.assertEqual(code, 200)
        entries = json.loads(raw)["entries"]
        actions = {e["action"] for e in entries}
        self.assertIn("auth_unauthorized", actions)
        self.assertIn("exec_allowlisted", actions)
        self.assertIn("exec_blocked", actions)
        self.assertIn("transfer_upload", actions)

        # Ensure secrets/tokens are NEVER written to audit.jsonl or returned by /api/audit
        audit_text = self.audit_log.read_text(encoding="utf-8")
        resp_text = raw.decode("utf-8")
        for secret in (
            self.TEST_NODE_TOKEN,
            self.TEST_GLOBAL_TOKEN,
            "test-wrong-override-token",
            self.TEST_SESSION_SECRET,
            self.TEST_PASSWORD,
        ):
            self.assertNotIn(secret, audit_text)
            self.assertNotIn(secret, resp_text)

    def test_quota_low_warning_calculation_via_hub_proxy(self) -> None:
        _, _, _, cookie = self._hub_login()
        auth_hdr = {"Cookie": cookie}

        # Default threshold 20%: Gemini 5h=15% and Claude/GPT weekly=10% both trigger warning
        code, _, raw = _http_request(self.hub_port, "GET", "/api/devices/node1/quota", headers=auth_hdr)
        self.assertEqual(code, 200)
        q20 = json.loads(raw)["quota"]
        self.assertTrue(q20["available"])
        self.assertEqual(q20["threshold_pct"], 20)
        self.assertTrue(q20["low_quota_warning"])
        self.assertEqual(len(q20["low_quota_reasons"]), 2)

        # Threshold 12%: only Claude/GPT weekly=10% triggers warning
        code, _, raw = _http_request(self.hub_port, "GET", "/api/devices/node1/quota?threshold_pct=12", headers=auth_hdr)
        self.assertEqual(code, 200)
        q12 = json.loads(raw)["quota"]
        self.assertEqual(q12["threshold_pct"], 12)
        self.assertTrue(q12["low_quota_warning"])
        self.assertEqual(len(q12["low_quota_reasons"]), 1)
        self.assertIn("10%", q12["low_quota_reasons"][0])

        # Threshold 5%: neither 15% nor 10% triggers warning
        code, _, raw = _http_request(self.hub_port, "GET", "/api/devices/node1/quota?threshold_pct=5", headers=auth_hdr)
        self.assertEqual(code, 200)
        q5 = json.loads(raw)["quota"]
        self.assertEqual(q5["threshold_pct"], 5)
        self.assertFalse(q5["low_quota_warning"])
        self.assertEqual(q5["low_quota_reasons"], [])

        # Also check /api/devices probe surfaces online=True and quota warning
        code, _, raw = _http_request(self.hub_port, "GET", "/api/devices", headers=auth_hdr)
        self.assertEqual(code, 200)
        devs = {d["id"]: d for d in json.loads(raw)["devices"]}
        self.assertTrue(devs["node1"]["online"])
        self.assertTrue(devs["node1"]["quota"]["low_quota_warning"])
        self.assertFalse(devs["node_bad_tok"]["online"])


class TestMCPEndToEndAgainstRealNode(IsolatedHubNodeMixin, unittest.TestCase):
    def test_mcp_exec_approval_transfer_audit_e2e(self) -> None:
        # 1. exec_on_device: allowlisted -> 200 executed
        res_allow = mcp.execute_tool(
            "exec_on_device",
            {"device": "node1", "command": ["pwd"], "cwd": str(self.tmp), "reason": "mcp allowlist e2e"},
        )
        self.assertEqual(res_allow["device"], "node1")
        self.assertEqual(res_allow["http_status"], 200)
        self.assertEqual(res_allow["status"], "executed")
        self.assertEqual(res_allow["returncode"], 0)
        self.assertIn(self.tmp.name, res_allow["stdout"])

        # 2. exec_on_device: non-allowlisted -> 202 pending_approval
        res_pend = mcp.execute_tool(
            "exec_on_device",
            {"device": "node1", "command": ["echo", "mcp-approved-token-ok"], "cwd": str(self.tmp), "reason": "mcp approval e2e"},
        )
        self.assertEqual(res_pend["http_status"], 202)
        self.assertEqual(res_pend["status"], "pending_approval")
        aid = res_pend["approval_id"]
        self.assertTrue(aid.startswith("apr_"))

        # 3. manage_device_approval: list -> sees approval_id
        res_list = mcp.execute_tool("manage_device_approval", {"device": "node1", "action": "list"})
        self.assertTrue(any(a["approval_id"] == aid for a in res_list["approvals"]))

        # 4. manage_device_approval: approve -> executes command
        res_approve = mcp.execute_tool(
            "manage_device_approval",
            {"device": "node1", "action": "approve", "approval_id": aid},
        )
        self.assertTrue(res_approve["ok"])
        self.assertEqual(res_approve["status"], "executed")
        self.assertEqual(res_approve["returncode"], 0)
        self.assertIn("mcp-approved-token-ok", res_approve["stdout"])

        # 5. transfer_file_between_devices: upload_local -> list -> download_local -> delete
        src_file = self.tmp / "local_source.dat"
        payload = b"MCP E2E staged file payload\n\x89PNG\r\n\x1a\n"
        expected_sha = hashlib.sha256(payload).hexdigest()
        src_file.write_bytes(payload)

        res_up = mcp.execute_tool(
            "transfer_file_between_devices",
            {
                "action": "upload_local",
                "device": "node1",
                "local_path": str(src_file),
                "filename": "mcp_staged.dat",
            },
        )
        self.assertTrue(res_up["ok"])
        self.assertTrue(res_up["verified"])
        self.assertEqual(res_up["sha256"], expected_sha)
        self.assertEqual(res_up["size"], len(payload))

        res_tlist = mcp.execute_tool(
            "transfer_file_between_devices",
            {"action": "list", "device": "node1"},
        )
        self.assertEqual(res_tlist["count"], 1)
        self.assertEqual(res_tlist["files"][0]["name"], "mcp_staged.dat")
        self.assertEqual(res_tlist["files"][0]["sha256"], expected_sha)

        dst_file = self.tmp / "downloaded" / "mcp_restored.dat"
        res_dl = mcp.execute_tool(
            "transfer_file_between_devices",
            {
                "action": "download_local",
                "device": "node1",
                "filename": "mcp_staged.dat",
                "local_path": str(dst_file),
            },
        )
        self.assertTrue(res_dl["ok"])
        self.assertTrue(res_dl["verified"])
        self.assertEqual(res_dl["sha256"], expected_sha)
        self.assertEqual(dst_file.read_bytes(), payload)

        res_del = mcp.execute_tool(
            "transfer_file_between_devices",
            {"action": "delete", "device": "node1", "filename": "mcp_staged.dat"},
        )
        self.assertTrue(res_del["ok"])

        res_tlist_after = mcp.execute_tool(
            "transfer_file_between_devices",
            {"action": "list", "device": "node1"},
        )
        self.assertEqual(res_tlist_after["count"], 0)

        # 6. read_device_audit: confirms all actions logged and no token leaked
        res_audit = mcp.execute_tool("read_device_audit", {"device": "node1", "limit": 50})
        self.assertEqual(res_audit["device"], "node1")
        self.assertGreater(res_audit["count"], 0)
        actions = {e["action"] for e in res_audit["entries"]}
        self.assertIn("exec_allowlisted", actions)
        self.assertIn("exec_pending_approval", actions)
        self.assertIn("approval_executed", actions)
        self.assertIn("transfer_upload", actions)
        self.assertIn("transfer_download", actions)
        self.assertIn("transfer_delete", actions)
        self.assertNotIn(self.TEST_NODE_TOKEN, json.dumps(res_audit))

        # 7. check_agy_quotas against real NodeAPIHandler
        res_quota = mcp.execute_tool("check_agy_quotas", {"device": "node1", "threshold_pct": 20})
        self.assertTrue(res_quota["any_low_quota_warning"])
        self.assertEqual(res_quota["recommended_device"], "node1")


if __name__ == "__main__":
    unittest.main()
