#!/usr/bin/env python3
"""
Antigravity Multi-Device Mobile Hub Server.
Aggregates Windows, MacBook Pro, and MacBook Air sidecar node APIs into a single
authenticated PWA interface, completely abstracting away separate Pro accounts.
"""
from __future__ import annotations

import concurrent.futures
import datetime
import hashlib
import hmac
import http.cookies
import json
import math
import mimetypes
import os
import pathlib
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE_DIR = pathlib.Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
USER_CONFIG_PATH = pathlib.Path.home() / ".config" / "agy-mobile-hub" / "hub_config.json"
CONFIG_PATH = BASE_DIR / "hub_config.json"
HOST = os.environ.get("HUB_HOST", "127.0.0.1")
PORT = int(os.environ.get("HUB_PORT", "8890"))
SESSION_COOKIE = "agy_hub_session"
SESSION_TTL = 60 * 60 * 24 * 30  # 30 days

MAX_BODY_LARGE = 20 * 1024 * 1024  # 20 MB for upload/transfer/messages
MAX_BODY_CONTROL = 64 * 1024       # 64 KB for auth/control endpoints

LOGIN_MAX_FAILURES = int(os.environ.get("HUB_LOGIN_MAX_FAILURES", "5"))
LOGIN_WINDOW_SECONDS = int(os.environ.get("HUB_LOGIN_WINDOW_SECONDS", "300"))

_CONFIG_LOCK = threading.Lock()
_CONFIG_CACHE_KEY: tuple[str, int] | None = None
_CONFIG_CACHE_DATA: dict | None = None

_LOGIN_LOCK = threading.Lock()
_LOGIN_FAILURES: dict[str, list[float]] = {}


def resolve_config_path() -> pathlib.Path:
    env_path = os.environ.get("HUB_CONFIG_PATH", "").strip()
    if env_path:
        return pathlib.Path(env_path).expanduser()
    if USER_CONFIG_PATH.is_file():
        return USER_CONFIG_PATH
    return CONFIG_PATH


def load_config() -> dict:
    global _CONFIG_CACHE_KEY, _CONFIG_CACHE_DATA
    cfg_path = resolve_config_path()
    st = cfg_path.stat()
    cache_key = (str(cfg_path), st.st_mtime_ns)
    with _CONFIG_LOCK:
        if _CONFIG_CACHE_KEY == cache_key and _CONFIG_CACHE_DATA is not None:
            return _CONFIG_CACHE_DATA
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    with _CONFIG_LOCK:
        _CONFIG_CACHE_KEY = cache_key
        _CONFIG_CACHE_DATA = data
    return data


def device_token(cfg: dict, dev: dict) -> str:
    return str(dev.get("token") or cfg.get("node_token", ""))


def _extract_origin_parts(url_str: str) -> tuple[str, str, str]:
    """Return (normalized_origin, scheme, normalized_netloc) or ('', '', '') if invalid."""
    try:
        p = urllib.parse.urlparse(url_str.strip())
    except Exception:
        return "", "", ""
    scheme = (p.scheme or "").lower()
    netloc = (p.netloc or "").lower()
    if scheme not in ("http", "https") or not netloc:
        return "", "", ""
    if scheme == "http" and netloc.endswith(":80"):
        netloc = netloc[:-3]
    elif scheme == "https" and netloc.endswith(":443"):
        netloc = netloc[:-4]
    return f"{scheme}://{netloc}", scheme, netloc


def _allowed_origins_set(cfg: dict) -> set[str]:
    allowed: set[str] = set()
    raw_list = cfg.get("allowed_origins") or []
    if isinstance(raw_list, list):
        for item in raw_list:
            if isinstance(item, str) and item.strip():
                norm, _, _ = _extract_origin_parts(item)
                if norm:
                    allowed.add(norm)
    env_origins = os.environ.get("HUB_ALLOWED_ORIGINS", "")
    for item in env_origins.split(","):
        if item.strip():
            norm, _, _ = _extract_origin_parts(item)
            if norm:
                allowed.add(norm)
    return allowed


def _check_login_rate_limit(client_ip: str) -> int:
    """Return retry_after seconds if rate-limited, else 0."""
    now = time.monotonic()
    with _LOGIN_LOCK:
        fails = _LOGIN_FAILURES.get(client_ip)
        if not fails:
            return 0
        cutoff = now - LOGIN_WINDOW_SECONDS
        fails = [t for t in fails if t > cutoff]
        if fails:
            _LOGIN_FAILURES[client_ip] = fails
        else:
            _LOGIN_FAILURES.pop(client_ip, None)
            return 0
        if len(fails) >= LOGIN_MAX_FAILURES:
            retry_after = LOGIN_WINDOW_SECONDS - (now - fails[0])
            return max(1, int(math.ceil(retry_after)))
        return 0


def _record_login_failure(client_ip: str) -> None:
    now = time.monotonic()
    cutoff = now - LOGIN_WINDOW_SECONDS
    with _LOGIN_LOCK:
        fails = [t for t in _LOGIN_FAILURES.get(client_ip, []) if t > cutoff]
        fails.append(now)
        _LOGIN_FAILURES[client_ip] = fails
        if len(_LOGIN_FAILURES) > 1000:
            stale = [ip for ip, ts_list in _LOGIN_FAILURES.items() if not ts_list or ts_list[-1] <= cutoff]
            for ip in stale:
                _LOGIN_FAILURES.pop(ip, None)


def _clear_login_failures(client_ip: str) -> None:
    with _LOGIN_LOCK:
        _LOGIN_FAILURES.pop(client_ip, None)


def sign_session(secret: str, exp: int) -> str:
    payload = f"v1:{exp}"
    sig = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def verify_session(secret: str, token: str) -> bool:
    if not token or token.count(":") != 2:
        return False
    ver, exp_str, sig = token.split(":")
    if ver != "v1":
        return False
    try:
        exp = int(exp_str)
    except ValueError:
        return False
    if exp < int(time.time()):
        return False
    expected = hmac.new(secret.encode("utf-8"), f"{ver}:{exp_str}".encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


def verify_password(cfg: dict, password: str) -> bool:
    salt = cfg["auth"]["salt"]
    expected = cfg["auth"]["password_hash"]
    got = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000).hex()
    return hmac.compare_digest(got, expected)


def proxy_to_device(dev: dict, node_token: str, method: str, path: str, body: dict | None = None, timeout: float = 3.0) -> tuple[int, dict, str]:
    last_err = "unreachable"
    data_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
    headers = {"X-Hub-Token": node_token, "Accept": "application/json"}
    if data_bytes is not None:
        headers["Content-Type"] = "application/json; charset=utf-8"

    for base_url in dev.get("endpoints", []):
        url = base_url.rstrip("/") + path
        req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
        try:
            t0 = time.monotonic()
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                ms = int((time.monotonic() - t0) * 1000)
                parsed = json.loads(raw) if raw else {}
                parsed["_latency_ms"] = ms
                parsed["_via"] = base_url
                return resp.status, parsed, ""
        except urllib.error.HTTPError as e:
            try:
                err_body = json.loads(e.read().decode("utf-8", errors="replace"))
            except Exception:
                err_body = {"error": f"HTTP {e.code}"}
            return e.code, err_body, ""
        except Exception as e:
            last_err = str(e)
            continue
    return 503, {"error": f"Device offline or unreachable ({last_err})"}, last_err


def probe_device(dev: dict, node_token: str) -> dict:
    code, data, _ = proxy_to_device(dev, node_token, "GET", "/api/info", timeout=2.0)
    base = {
        "id": dev["id"],
        "name": dev["name"],
        "subtitle": dev.get("subtitle", ""),
        "icon": dev.get("icon", "laptop"),
        "tag": dev.get("tag", ""),
    }
    if code == 200 and data.get("online"):
        base.update(
            {
                "online": True,
                "latency_ms": data.get("_latency_ms", 0),
                "running_count": data.get("running_count", 0),
                "total_conversations": data.get("total_conversations", 0),
                "workspaces": data.get("workspaces", []),
                "latest_title": data.get("latest_title", ""),
                "latest_time": data.get("latest_time", ""),
                "os": data.get("os", ""),
                "has_claude": bool(data.get("has_claude", False)),
                "quota": data.get("quota") or None,
            }
        )
    else:
        base.update(
            {
                "online": False,
                "latency_ms": None,
                "running_count": 0,
                "total_conversations": 0,
                "workspaces": [],
                "latest_title": "",
                "latest_time": "",
                "has_claude": False,
                "quota": None,
            }
        )
    return base


class HubHandler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def log_message(self, format, *args):
        pass

    def _send_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")

    def _client_ip(self) -> str:
        peer = self.client_address[0] if self.client_address else ""
        if peer in ("127.0.0.1", "::1"):
            cf_ip = (self.headers.get("CF-Connecting-IP") or "").strip()
            if cf_ip:
                return cf_ip
            xff = (self.headers.get("X-Forwarded-For") or "").strip()
            if xff:
                first = xff.split(",")[0].strip()
                if first:
                    return first
        return peer

    def _check_csrf(self, cfg: dict) -> bool:
        sec_fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sec_fetch_site == "cross-site":
            self._send_json(403, {"error": "forbidden origin"})
            return False

        origin = (self.headers.get("Origin") or "").strip()
        referer = (self.headers.get("Referer") or "").strip()
        candidate = origin or referer

        if not candidate:
            if sec_fetch_site in ("", "same-origin", "none"):
                return True
            self._send_json(403, {"error": "forbidden origin"})
            return False

        norm_origin, scheme, netloc = _extract_origin_parts(candidate)
        if not norm_origin:
            self._send_json(403, {"error": "forbidden origin"})
            return False

        if norm_origin in _allowed_origins_set(cfg):
            return True

        req_host = (self.headers.get("Host") or "").strip().lower()
        if scheme == "http" and req_host.endswith(":80"):
            req_host = req_host[:-3]
        elif scheme == "https" and req_host.endswith(":443"):
            req_host = req_host[:-4]

        if req_host and netloc == req_host:
            return True

        self._send_json(403, {"error": "forbidden origin"})
        return False

    def _send_json(self, code: int, obj: dict, extra_headers: dict | None = None) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self._send_security_headers()
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self, max_bytes: int = MAX_BODY_CONTROL) -> dict | None:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except (TypeError, ValueError):
            self._send_json(400, {"error": "invalid content-length"})
            return None
        if length < 0:
            self._send_json(400, {"error": "invalid content-length"})
            return None
        if length > max_bytes:
            self._send_json(413, {"error": "payload too large"})
            return None
        try:
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else ""
            data = json.loads(raw) if raw.strip() else {}
            if not isinstance(data, dict):
                self._send_json(400, {"error": "json object expected"})
                return None
            return data
        except Exception:
            self._send_json(400, {"error": "invalid json"})
            return None

    def _is_authed(self, cfg: dict) -> bool:
        cookie_hdr = self.headers.get("Cookie", "")
        if not cookie_hdr:
            return False
        c = http.cookies.SimpleCookie()
        try:
            c.load(cookie_hdr)
        except Exception:
            return False
        morsel = c.get(SESSION_COOKIE)
        if not morsel:
            return False
        return verify_session(cfg["auth"]["session_secret"], morsel.value)

    def _find_device(self, cfg: dict, dev_id: str) -> dict | None:
        for d in cfg.get("devices", []):
            if d["id"] == dev_id:
                return d
        return None

    def _serve_static(self, rel_path: str) -> None:
        if rel_path in ("", "/"):
            rel_path = "index.html"
        rel_path = rel_path.lstrip("/")
        if ".." in rel_path or rel_path.startswith("/"):
            self._send_json(403, {"error": "forbidden"})
            return
        static_root = STATIC_DIR.resolve()
        file_path = (static_root / rel_path).resolve()
        if static_root not in file_path.parents and file_path != static_root:
            self._send_json(403, {"error": "forbidden"})
            return
        if not file_path.is_file():
            file_path = static_root / "index.html"
        data = file_path.read_bytes()
        ctype, _ = mimetypes.guess_type(str(file_path))
        if file_path.suffix == ".webmanifest" or file_path.name == "manifest.json":
            ctype = "application/manifest+json; charset=utf-8"
        elif file_path.suffix == ".svg":
            ctype = "image/svg+xml"
        elif file_path.suffix in (".html", ".js", ".css"):
            ctype = f"{ctype or 'text/plain'}; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", ctype or "application/octet-stream")
        self.send_header("Cache-Control", "no-cache" if file_path.suffix in (".html", ".js", ".json") else "public, max-age=86400")
        self._send_security_headers()
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _proxy_raw_get(
        self,
        dev: dict,
        node_token: str,
        remote_path: str,
        default_ctype: str = "application/octet-stream",
        cache_control: str = "private, max-age=3600",
        timeout: float = 8.0,
    ) -> None:
        for base_url in dev.get("endpoints", []):
            url = f"{base_url.rstrip('/')}{remote_path}"
            req = urllib.request.Request(url, headers={"X-Hub-Token": node_token}, method="GET")
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    raw = resp.read()
                    ctype = resp.headers.get("Content-Type", default_ctype)
                    eff_cache = "no-store" if "application/json" in ctype.lower() else cache_control
                    self.send_response(resp.status)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Cache-Control", eff_cache)
                    self._send_security_headers()
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
            except urllib.error.HTTPError as e:
                try:
                    err_body = json.loads(e.read().decode("utf-8", errors="replace"))
                except Exception:
                    err_body = {"error": f"HTTP {e.code}"}
                self._send_json(e.code, err_body)
                return
            except Exception:
                continue
        self._send_json(503, {"error": "device unreachable"})

    def do_GET(self):
        cfg = load_config()
        parsed = urllib.parse.urlparse(self.path)
        raw_path = parsed.path

        if not raw_path.startswith("/api/"):
            self._serve_static(raw_path)
            return

        path = raw_path.rstrip("/")
        q = f"?{parsed.query}" if parsed.query else ""

        if path == "/api/auth/me":
            self._send_json(200, {"authenticated": self._is_authed(cfg)})
            return

        if not self._is_authed(cfg):
            self._send_json(401, {"error": "unauthorized"})
            return

        if path == "/api/devices":
            devices = cfg.get("devices", [])
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(devices) or 1) as ex:
                results = list(ex.map(lambda d: probe_device(d, device_token(cfg, d)), devices))
            self._send_json(200, {"devices": results, "server_time": datetime.datetime.now().isoformat(timespec="seconds")})
            return

        m = re.fullmatch(r"/api/devices/([A-Za-z0-9_-]+)/quota", path)
        if m:
            dev = self._find_device(cfg, m.group(1))
            if not dev:
                self._send_json(404, {"error": "unknown device"})
                return
            code, data, _ = proxy_to_device(dev, device_token(cfg, dev), "GET", f"/api/quota{q}", timeout=25.0)
            self._send_json(code, data)
            return

        m = re.fullmatch(r"/api/devices/([A-Za-z0-9_-]+)/conversations", path)
        if m:
            dev = self._find_device(cfg, m.group(1))
            if not dev:
                self._send_json(404, {"error": "unknown device"})
                return
            code, data, _ = proxy_to_device(dev, device_token(cfg, dev), "GET", f"/api/conversations{q}", timeout=4.0)
            self._send_json(code, data)
            return

        m = re.fullmatch(r"/api/devices/([A-Za-z0-9_-]+)/conversations/([A-Za-z0-9_-]+)/messages", path)
        if m:
            dev = self._find_device(cfg, m.group(1))
            if not dev:
                self._send_json(404, {"error": "unknown device"})
                return
            code, data, _ = proxy_to_device(dev, device_token(cfg, dev), "GET", f"/api/conversations/{m.group(2)}/messages{q}", timeout=5.0)
            self._send_json(code, data)
            return

        m = re.fullmatch(r"/api/devices/([A-Za-z0-9_-]+)/conversations/([A-Za-z0-9_-]+)/artifacts", path)
        if m:
            dev = self._find_device(cfg, m.group(1))
            if not dev:
                self._send_json(404, {"error": "unknown device"})
                return
            code, data, _ = proxy_to_device(dev, device_token(cfg, dev), "GET", f"/api/conversations/{m.group(2)}/artifacts{q}", timeout=5.0)
            self._send_json(code, data)
            return

        m = re.fullmatch(r"/api/devices/([A-Za-z0-9_-]+)/conversations/([A-Za-z0-9_-]+)/artifacts/([A-Za-z0-9_.-]+)", path)
        if m:
            dev = self._find_device(cfg, m.group(1))
            if not dev:
                self._send_json(404, {"error": "unknown device"})
                return
            cid, fname = m.group(2), m.group(3)
            self._proxy_raw_get(
                dev,
                device_token(cfg, dev),
                f"/api/conversations/{cid}/artifacts/{fname}{q}",
                default_ctype="application/octet-stream",
                cache_control="private, max-age=3600",
                timeout=8.0,
            )
            return

        m = re.fullmatch(r"/api/devices/([A-Za-z0-9_-]+)/uploads/([A-Za-z0-9_.-]+)", path)
        if m:
            dev = self._find_device(cfg, m.group(1))
            if not dev:
                self._send_json(404, {"error": "unknown device"})
                return
            fname = m.group(2)
            self._proxy_raw_get(
                dev,
                device_token(cfg, dev),
                f"/api/uploads/{fname}",
                default_ctype="image/jpeg",
                cache_control="private, max-age=86400",
                timeout=6.0,
            )
            return

        m = re.fullmatch(r"/api/devices/([A-Za-z0-9_-]+)/claude/conversations", path)
        if m:
            dev = self._find_device(cfg, m.group(1))
            if not dev:
                self._send_json(404, {"error": "unknown device"})
                return
            code, data, _ = proxy_to_device(dev, device_token(cfg, dev), "GET", f"/api/claude/conversations{q}", timeout=8.0)
            self._send_json(code, data)
            return

        m = re.fullmatch(r"/api/devices/([A-Za-z0-9_-]+)/claude/conversations/([A-Za-z0-9_.-]+)/([A-Za-z0-9_-]+)/messages", path)
        if m:
            dev = self._find_device(cfg, m.group(1))
            if not dev:
                self._send_json(404, {"error": "unknown device"})
                return
            proj, sid = m.group(2), m.group(3)
            code, data, _ = proxy_to_device(
                dev,
                device_token(cfg, dev),
                "GET",
                f"/api/claude/conversations/{proj}/{sid}/messages{q}",
                timeout=8.0,
            )
            self._send_json(code, data)
            return

        m = re.fullmatch(r"/api/devices/([A-Za-z0-9_-]+)/approvals", path)
        if m:
            dev = self._find_device(cfg, m.group(1))
            if not dev:
                self._send_json(404, {"error": "unknown device"})
                return
            code, data, _ = proxy_to_device(dev, device_token(cfg, dev), "GET", f"/api/approvals{q}", timeout=5.0)
            self._send_json(code, data)
            return

        m = re.fullmatch(r"/api/devices/([A-Za-z0-9_-]+)/transfer", path)
        if m:
            dev = self._find_device(cfg, m.group(1))
            if not dev:
                self._send_json(404, {"error": "unknown device"})
                return
            code, data, _ = proxy_to_device(dev, device_token(cfg, dev), "GET", f"/api/transfer{q}", timeout=8.0)
            self._send_json(code, data)
            return

        m = re.fullmatch(r"/api/devices/([A-Za-z0-9_-]+)/transfer/([A-Za-z0-9_.-]+)", path)
        if m:
            dev = self._find_device(cfg, m.group(1))
            if not dev:
                self._send_json(404, {"error": "unknown device"})
                return
            fname = m.group(2)
            if ".." in fname or fname.startswith("."):
                self._send_json(400, {"error": "invalid filename"})
                return
            qs = urllib.parse.parse_qs(parsed.query)
            if qs.get("format", [""])[0].lower() == "json":
                code, data, _ = proxy_to_device(dev, device_token(cfg, dev), "GET", f"/api/transfer/{fname}{q}", timeout=30.0)
                self._send_json(code, data)
            else:
                self._proxy_raw_get(
                    dev,
                    device_token(cfg, dev),
                    f"/api/transfer/{fname}{q}",
                    default_ctype="application/octet-stream",
                    cache_control="no-store",
                    timeout=30.0,
                )
            return

        m = re.fullmatch(r"/api/devices/([A-Za-z0-9_-]+)/audit", path)
        if m:
            dev = self._find_device(cfg, m.group(1))
            if not dev:
                self._send_json(404, {"error": "unknown device"})
                return
            code, data, _ = proxy_to_device(dev, device_token(cfg, dev), "GET", f"/api/audit{q}", timeout=5.0)
            self._send_json(code, data)
            return

        self._send_json(404, {"error": "not found"})

    def do_POST(self):
        cfg = load_config()
        if not self._check_csrf(cfg):
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/")

        if path == "/api/auth/login":
            client_ip = self._client_ip()
            retry_after = _check_login_rate_limit(client_ip)
            if retry_after > 0:
                self._send_json(
                    429,
                    {"error": "too many failed attempts", "retry_after": retry_after},
                    {"Retry-After": str(retry_after)},
                )
                return
            body = self._read_json_body(max_bytes=MAX_BODY_CONTROL)
            if body is None:
                return
            pw = str(body.get("password", ""))
            if not verify_password(cfg, pw):
                _record_login_failure(client_ip)
                time.sleep(0.5)
                self._send_json(401, {"error": "密码错误"})
                return
            _clear_login_failures(client_ip)
            exp = int(time.time()) + SESSION_TTL
            token = sign_session(cfg["auth"]["session_secret"], exp)
            is_https = self.headers.get("X-Forwarded-Proto", "") == "https"
            cookie = f"{SESSION_COOKIE}={token}; Path=/; Max-Age={SESSION_TTL}; HttpOnly; SameSite=Lax"
            if is_https:
                cookie += "; Secure"
            self._send_json(200, {"ok": True}, {"Set-Cookie": cookie})
            return

        if path == "/api/auth/logout":
            body = self._read_json_body(max_bytes=MAX_BODY_CONTROL)
            if body is None:
                return
            cookie = f"{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"
            self._send_json(200, {"ok": True}, {"Set-Cookie": cookie})
            return

        if not self._is_authed(cfg):
            self._send_json(401, {"error": "unauthorized"})
            return

        large_body_route = bool(
            re.fullmatch(r"/api/devices/[A-Za-z0-9_-]+/(?:conversations|conversations/[A-Za-z0-9_-]+/messages|claude/conversations|transfer)", path)
        )
        body = self._read_json_body(max_bytes=MAX_BODY_LARGE if large_body_route else MAX_BODY_CONTROL)
        if body is None:
            return

        m = re.fullmatch(r"/api/devices/([A-Za-z0-9_-]+)/conversations", path)
        if m:
            dev = self._find_device(cfg, m.group(1))
            if not dev:
                self._send_json(404, {"error": "unknown device"})
                return
            code, data, _ = proxy_to_device(dev, device_token(cfg, dev), "POST", "/api/conversations", body=body, timeout=20.0)
            self._send_json(code, data)
            return

        m = re.fullmatch(r"/api/devices/([A-Za-z0-9_-]+)/conversations/([A-Za-z0-9_-]+)/messages", path)
        if m:
            dev = self._find_device(cfg, m.group(1))
            if not dev:
                self._send_json(404, {"error": "unknown device"})
                return
            code, data, _ = proxy_to_device(dev, device_token(cfg, dev), "POST", f"/api/conversations/{m.group(2)}/messages", body=body, timeout=20.0)
            self._send_json(code, data)
            return

        m = re.fullmatch(r"/api/devices/([A-Za-z0-9_-]+)/claude/conversations", path)
        if m:
            dev = self._find_device(cfg, m.group(1))
            if not dev:
                self._send_json(404, {"error": "unknown device"})
                return
            code, data, _ = proxy_to_device(dev, device_token(cfg, dev), "POST", "/api/claude/conversations", body=body, timeout=20.0)
            self._send_json(code, data)
            return

        m = re.fullmatch(r"/api/devices/([A-Za-z0-9_-]+)/exec", path)
        if m:
            dev = self._find_device(cfg, m.group(1))
            if not dev:
                self._send_json(404, {"error": "unknown device"})
                return
            code, data, _ = proxy_to_device(dev, device_token(cfg, dev), "POST", "/api/exec", body=body, timeout=65.0)
            self._send_json(code, data)
            return

        m = re.fullmatch(r"/api/devices/([A-Za-z0-9_-]+)/approvals/([A-Za-z0-9_-]+)/approve", path)
        if m:
            dev = self._find_device(cfg, m.group(1))
            if not dev:
                self._send_json(404, {"error": "unknown device"})
                return
            code, data, _ = proxy_to_device(dev, device_token(cfg, dev), "POST", f"/api/approvals/{m.group(2)}/approve", body=body, timeout=65.0)
            self._send_json(code, data)
            return

        m = re.fullmatch(r"/api/devices/([A-Za-z0-9_-]+)/approvals/([A-Za-z0-9_-]+)/reject", path)
        if m:
            dev = self._find_device(cfg, m.group(1))
            if not dev:
                self._send_json(404, {"error": "unknown device"})
                return
            code, data, _ = proxy_to_device(dev, device_token(cfg, dev), "POST", f"/api/approvals/{m.group(2)}/reject", body=body, timeout=5.0)
            self._send_json(code, data)
            return

        m = re.fullmatch(r"/api/devices/([A-Za-z0-9_-]+)/transfer", path)
        if m:
            dev = self._find_device(cfg, m.group(1))
            if not dev:
                self._send_json(404, {"error": "unknown device"})
                return
            code, data, _ = proxy_to_device(dev, device_token(cfg, dev), "POST", "/api/transfer", body=body, timeout=30.0)
            self._send_json(code, data)
            return

        self._send_json(404, {"error": "not found"})

    def do_PATCH(self):
        cfg = load_config()
        if not self._check_csrf(cfg):
            return
        if not self._is_authed(cfg):
            self._send_json(401, {"error": "unauthorized"})
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/")
        body = self._read_json_body(max_bytes=MAX_BODY_CONTROL)
        if body is None:
            return

        m = re.fullmatch(r"/api/devices/([A-Za-z0-9_-]+)/conversations/([A-Za-z0-9_-]+)", path)
        if m:
            dev = self._find_device(cfg, m.group(1))
            if not dev:
                self._send_json(404, {"error": "unknown device"})
                return
            code, data, _ = proxy_to_device(dev, device_token(cfg, dev), "PATCH", f"/api/conversations/{m.group(2)}", body=body, timeout=6.0)
            self._send_json(code, data)
            return

        self._send_json(404, {"error": "not found"})

    def do_DELETE(self):
        cfg = load_config()
        if not self._check_csrf(cfg):
            return
        if not self._is_authed(cfg):
            self._send_json(401, {"error": "unauthorized"})
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/")

        m = re.fullmatch(r"/api/devices/([A-Za-z0-9_-]+)/conversations/([A-Za-z0-9_-]+)", path)
        if m:
            dev = self._find_device(cfg, m.group(1))
            if not dev:
                self._send_json(404, {"error": "unknown device"})
                return
            code, data, _ = proxy_to_device(dev, device_token(cfg, dev), "DELETE", f"/api/conversations/{m.group(2)}", timeout=6.0)
            self._send_json(code, data)
            return

        m = re.fullmatch(r"/api/devices/([A-Za-z0-9_-]+)/transfer/([A-Za-z0-9_.-]+)", path)
        if m:
            dev = self._find_device(cfg, m.group(1))
            if not dev:
                self._send_json(404, {"error": "unknown device"})
                return
            fname = m.group(2)
            if ".." in fname or fname.startswith("."):
                self._send_json(400, {"error": "invalid filename"})
                return
            code, data, _ = proxy_to_device(dev, device_token(cfg, dev), "DELETE", f"/api/transfer/{fname}", timeout=8.0)
            self._send_json(code, data)
            return

        self._send_json(404, {"error": "not found"})


def main() -> None:
    print(f"Antigravity Mobile Hub listening on http://{HOST}:{PORT}", flush=True)
    httpd = ThreadingHTTPServer((HOST, PORT), HubHandler)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
