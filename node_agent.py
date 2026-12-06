#!/usr/bin/env python3
"""
Antigravity Cross-Device Sidecar (Inbox Watcher + Tailscale/LAN HTTP API).
Runs natively inside Antigravity App as a managed sidecar with official `agentapi` on PATH.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import ipaddress
import json
import mimetypes
import os
import pathlib
import platform
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOME = pathlib.Path.home()
AG_DIR = HOME / ".gemini" / "antigravity"
DB_PATH = AG_DIR / "conversation_summaries.db"
BRAIN_DIR = AG_DIR / "brain"
ANNOTATIONS_DIR = AG_DIR / "annotations"
CLAUDE_PROJECTS_DIR = HOME / ".claude" / "projects"

INBOX = HOME / ".agent-inbox"
PENDING = INBOX / "pending"
PROCESSING = INBOX / "processing"
DONE = INBOX / "done"
FAILED = INBOX / "failed"
UPLOADS = INBOX / "uploads"
TRANSFER_DIR = INBOX / "transfer"
AUDIT_LOG = INBOX / "audit.jsonl"
EXEC_POLICY_FILE = INBOX / "exec_policy.json"
DELETED_CONVS_FILE = INBOX / "deleted_convs.json"

BASE_DIR = pathlib.Path(__file__).resolve().parent
TOKEN_FILE = BASE_DIR / "node_token.txt"
PORT = int(os.environ.get("AGY_NODE_PORT", "18765"))

MAX_BODY_BYTES = 20 * 1024 * 1024      # 20 MB max request body
TRANSFER_MAX_BYTES = 10 * 1024 * 1024  # 10 MB max decoded transfer file
AUDIT_MAX_BYTES = 5 * 1024 * 1024      # 5 MB audit log rotation threshold
EXEC_MAX_OUTPUT_BYTES = 64 * 1024      # 64 KB stdout/stderr cap
APPROVAL_TTL_SECONDS = 300             # 5 min approval expiration

ALLOWED_NETS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),  # Tailscale CGNAT
    ipaddress.ip_network("::1/128"),
]

ARTIFACT_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp"}
ARTIFACT_SKIP_DIRS = {
    ".system_generated",
    ".user_uploaded",
    "scratch",
    "browser_evidence",
    "browser_sandbox",
}
CONV_ID_RE = re.compile(r"[A-Za-z0-9_-]{4,80}")
MODEL_ID_RE = re.compile(r"[A-Za-z0-9_.\-\[\]]{1,80}")
SAFE_FILENAME_RE = re.compile(r"[A-Za-z0-9_.-]+")
CLAUDE_PROJ_RE = re.compile(r"[A-Za-z0-9_.-]{1,200}")
CLAUDE_EFFORT_VALUES = {"low", "medium", "high", "xhigh", "max"}
AGY_EFFORT_VALUES = {"low", "medium", "high", "xhigh"}


def _safe_int(val: object) -> int:
    try:
        return int(val)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0


def _est_tokens(text: str) -> int:
    if not text:
        return 0
    cjk = sum(1 for ch in text if "\u4e00" <= ch <= "\u9fff")
    other = len(text) - cjk
    return max(1, int(cjk * 0.8 + other / 4.0))


def _context_limit_for_model(model: str, used_tokens: int, is_claude: bool = False) -> int:
    m = (model or "").lower()
    if is_claude:
        if used_tokens > 200_000 or any(k in m for k in ("1m", "opus-5", "opus-4-6", "sonnet-4-6", "fable")):
            return 1_000_000
        return 200_000
    if used_tokens > 1_000_000:
        return 2_000_000
    return 1_000_000


def resolve_agy_model(model: str, effort: str = "") -> str:
    m = (model or "").strip()
    eff = (effort or "").strip().lower()
    if eff not in AGY_EFFORT_VALUES:
        eff = ""
    if m.endswith(("-low", "-medium", "-high", "-xhigh")):
        return m
    if m == "pro" and eff:
        m = "gemini-4-neon"
    elif m == "flash" and eff:
        m = "gemini-3.8-flash"
    if m == "gemini-4-neon":
        return f"gemini-4-neon-{eff or 'high'}"
    if m == "gemini-4-carbon":
        if eff == "xhigh":
            eff = "high"
        return f"gemini-4-carbon-{eff or 'high'}"
    if m == "gemini-4-hydrogen":
        return f"gemini-4-hydrogen-{eff or 'high'}"
    if m == "gemini-4-argon":
        if eff == "xhigh":
            eff = "high"
        return f"gemini-4-argon-{eff or 'high'}"
    if m == "gemini-3.8-flash":
        if eff == "xhigh":
            eff = "high"
        return f"gemini-3.8-flash-{eff or 'medium'}"
    if not m and eff:
        return f"gemini-4-neon-{eff}"
    return m

_STATE_LOCK = threading.Lock()
ACTIVE_CLAUDE_RUNS: set[str] = set()
ACTIVE_CLAUDE_LOCK = threading.Lock()

_QUOTA_LOCK = threading.Lock()
_QUOTA_CACHE: dict = {"available": False, "updated_at": "", "error": "loading"}
_QUOTA_LAST_TS: float = 0.0
QUOTA_REFRESH_INTERVAL = 180.0  # 3 minutes

_AUDIT_LOCK = threading.Lock()
_APPROVALS_LOCK = threading.Lock()
_APPROVALS: dict[str, dict] = {}


def _get_low_quota_threshold(override: int | None = None) -> int:
    if override is not None:
        return max(0, min(100, int(override)))
    try:
        val = int(os.environ.get("AGY_LOW_QUOTA_PCT", "20"))
    except (TypeError, ValueError):
        val = 20
    return max(0, min(100, val))


def _enrich_quota_alerts(snap: dict, threshold_pct: int | None = None) -> dict:
    out = dict(snap)
    thresh = _get_low_quota_threshold(threshold_pct)
    reasons: list[str] = []
    if out.get("available"):
        groups = out.get("groups") or []
        if groups:
            for g in groups:
                gname = str(g.get("name") or "Quota")
                for label, key in (("5h", "five_hour"), ("weekly", "weekly")):
                    bucket = g.get(key)
                    if isinstance(bucket, dict) and bucket.get("remaining_pct") is not None:
                        pct = _safe_int(bucket.get("remaining_pct"))
                        if pct <= thresh:
                            reasons.append(f"{gname} {label} remaining {pct}% <= {thresh}%")
        else:
            for label, key in (("5h", "five_hour"), ("weekly", "weekly")):
                bucket = out.get(key)
                if isinstance(bucket, dict) and bucket.get("remaining_pct") is not None:
                    pct = _safe_int(bucket.get("remaining_pct"))
                    if pct <= thresh:
                        reasons.append(f"{label} remaining {pct}% <= {thresh}%")
    out["threshold_pct"] = thresh
    out["low_quota_warning"] = bool(reasons)
    out["low_quota_reasons"] = reasons
    return out


def find_local_agy() -> str:
    which = shutil.which("agy")
    if which:
        return which
    candidates = [
        HOME / "AppData" / "Local" / "agy" / "bin" / "agy.EXE",
        HOME / "AppData" / "Local" / "agy" / "bin" / "agy.exe",
        HOME / ".local" / "bin" / "agy",
        pathlib.Path("/usr/local/bin/agy"),
        pathlib.Path("/opt/homebrew/bin/agy"),
    ]
    for p in candidates:
        if p.is_file():
            return str(p)
    return ""


def _parse_agy_usage_json(raw: str) -> dict:
    # Output may have leading non-JSON lines; find the JSON object
    raw = (raw or "").strip()
    idx = raw.find("{")
    if idx > 0:
        raw = raw[idx:]
    obj = json.loads(raw)
    if obj.get("status") != "SUCCESS":
        err = str(obj.get("error") or "usage command failed")
        return _enrich_quota_alerts({"available": False, "updated_at": _iso_utc_now(), "error": err})

    groups_raw = obj.get("command", {}).get("data", {}).get("groups") or []
    groups_out = []
    primary_5h = None
    primary_wk = None

    for g in groups_raw:
        gname = str(g.get("name") or "")
        short_name = "Gemini" if "gemini" in gname.lower() else ("Claude/GPT" if "claude" in gname.lower() or "gpt" in gname.lower() else gname)
        b_5h = None
        b_wk = None
        for b in g.get("buckets") or []:
            win = str(b.get("window") or "").lower()
            frac = float(b.get("remaining_fraction") if b.get("remaining_fraction") is not None else 0.0)
            pct = max(0, min(100, int(round(frac * 100))))
            rt = str(b.get("reset_time") or "")
            if rt.startswith("1970-"):
                rt = ""
            entry = {
                "remaining_pct": pct,
                "remaining_fraction": round(frac, 4),
                "reset_time": rt,
            }
            if win == "5h" or "5h" in str(b.get("id") or "").lower():
                b_5h = entry
            elif win == "weekly" or "weekly" in str(b.get("id") or "").lower():
                b_wk = entry
        g_item = {"name": short_name, "five_hour": b_5h, "weekly": b_wk}
        groups_out.append(g_item)
        if short_name == "Gemini":
            primary_5h = b_5h
            primary_wk = b_wk

    if primary_5h is None and groups_out:
        primary_5h = groups_out[0].get("five_hour")
        primary_wk = groups_out[0].get("weekly")

    return _enrich_quota_alerts(
        {
            "available": bool(primary_5h or primary_wk),
            "updated_at": _iso_utc_now(),
            "five_hour": primary_5h,
            "weekly": primary_wk,
            "groups": groups_out,
        }
    )


def _iso_utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def refresh_quota_now(force: bool = False) -> dict:
    global _QUOTA_CACHE, _QUOTA_LAST_TS
    now = time.monotonic()
    with _QUOTA_LOCK:
        if not force and (now - _QUOTA_LAST_TS) < 25.0 and _QUOTA_CACHE.get("available"):
            return dict(_QUOTA_CACHE)

    agy_bin = find_local_agy()
    if not agy_bin:
        snap = _enrich_quota_alerts({"available": False, "updated_at": _iso_utc_now(), "error": "agy CLI not installed"})
        with _QUOTA_LOCK:
            _QUOTA_CACHE = snap
            _QUOTA_LAST_TS = time.monotonic()
        return dict(snap)

    env = dict(os.environ)
    env.pop("GEMINI_API_KEY", None)
    env.pop("GOOGLE_API_KEY", None)
    env["AGY_CLI_DISABLE_AUTO_UPDATE"] = "true"
    try:
        r = subprocess.run(
            [agy_bin, "--settings", '{"modelProvider":""}', "-p", "/usage", "--output-format", "json"],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        out_txt = (r.stdout or "").strip()
        if out_txt and "{" in out_txt:
            snap = _parse_agy_usage_json(out_txt)
        else:
            err = (r.stderr or out_txt or f"exit {r.returncode}").strip()[:200]
            snap = _enrich_quota_alerts({"available": False, "updated_at": _iso_utc_now(), "error": err})
    except Exception as exc:
        snap = _enrich_quota_alerts({"available": False, "updated_at": _iso_utc_now(), "error": str(exc)[:200]})

    snap = _enrich_quota_alerts(snap)
    with _QUOTA_LOCK:
        _QUOTA_CACHE = snap
        _QUOTA_LAST_TS = time.monotonic()
    return dict(snap)


def get_cached_quota(threshold_pct: int | None = None) -> dict:
    with _QUOTA_LOCK:
        snap = dict(_QUOTA_CACHE)
    return _enrich_quota_alerts(snap, threshold_pct=threshold_pct)


def quota_loop() -> None:
    while True:
        try:
            snap = refresh_quota_now(force=True)
            if snap.get("available"):
                fh = (snap.get("five_hour") or {}).get("remaining_pct")
                wk = (snap.get("weekly") or {}).get("remaining_pct")
                log(f"Quota refreshed: 5h={fh}%, weekly={wk}%")
            else:
                log(f"Quota unavailable: {snap.get('error', 'unknown')}")
        except Exception as exc:
            log(f"Quota loop error: {exc}")
        time.sleep(QUOTA_REFRESH_INTERVAL)

for d in (PENDING, PROCESSING, DONE, FAILED, UPLOADS, TRANSFER_DIR):
    d.mkdir(parents=True, exist_ok=True)


def log(msg: str) -> None:
    ts = datetime.datetime.now().isoformat(timespec="seconds")
    print(f"[{ts}] {msg}", flush=True)


def get_token() -> str:
    env_tok = os.environ.get("AGY_NODE_TOKEN", "").strip()
    if env_tok:
        return env_tok
    if TOKEN_FILE.exists():
        return TOKEN_FILE.read_text(encoding="utf-8").strip()
    return ""


def write_audit(client_ip: str, method: str, path: str, action: str, status: int, summary: str = "") -> None:
    """Append a structured JSONL audit entry (rotated at 5 MB). Never log tokens or full prompt secrets."""
    entry = {
        "ts": _iso_utc_now(),
        "client_ip": str(client_ip or ""),
        "method": str(method or ""),
        "path": str(path or ""),
        "action": str(action or ""),
        "status": int(status),
        "summary": re.sub(r"[\r\n]+", " ", str(summary or ""))[:240],
    }
    line = json.dumps(entry, ensure_ascii=False) + "\n"
    try:
        with _AUDIT_LOCK:
            AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
            if AUDIT_LOG.is_file() and AUDIT_LOG.stat().st_size >= AUDIT_MAX_BYTES:
                rotated = AUDIT_LOG.with_name(f"{AUDIT_LOG.name}.1")
                os.replace(str(AUDIT_LOG), str(rotated))
            with AUDIT_LOG.open("a", encoding="utf-8") as f:
                f.write(line)
    except Exception as exc:
        log(f"Audit write error: {exc}")


def read_audit(limit: int = 50) -> list[dict]:
    limit = max(1, min(500, int(limit)))
    with _AUDIT_LOCK:
        if not AUDIT_LOG.is_file():
            return []
        try:
            lines = AUDIT_LOG.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            return []
    entries: list[dict] = []
    for line in lines[-limit * 2 :]:
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                entries.append(obj)
        except json.JSONDecodeError:
            continue
    return entries[-limit:]


_HARD_DENY_CMDS = {
    "mkfs",
    "dd",
    "shutdown",
    "reboot",
    "halt",
    "poweroff",
    "format",
    "diskpart",
    "fdisk",
    "parted",
    "wipefs",
}

_SHELL_WRAPPER_POSIX = {"sh", "bash", "zsh", "dash", "fish", "csh", "ksh"}
_SECRET_ARG_RE = re.compile(
    r"(?:^|[/\\=:'\"\s])(?:node_token\.txt|hub_config[^/\\]*\.json|mcp_config[^/\\]*\.json|id_rsa|id_ed25519|id_ecdsa|id_dsa)(?:$|['\"\s])",
    re.IGNORECASE,
)

_DEFAULT_SIMPLE_ALLOWLIST = {
    "pwd",
    "whoami",
    "hostname",
    "uname",
    "uptime",
    "date",
    "df",
    "ls",
    "ps",
    "which",
    "where",
    "sw_vers",
    "systeminfo",
}

_GIT_READONLY_SUBCMDS = {"status", "log", "diff", "rev-parse"}
_GIT_BRANCH_SAFE_FLAGS = {
    "-a",
    "--all",
    "-r",
    "--remotes",
    "-v",
    "-vv",
    "--verbose",
    "--list",
    "--show-current",
    "--merged",
    "--no-merged",
    "--color",
    "--no-color",
}


def _normalize_cmd_name(arg0: str) -> str:
    s = str(arg0 or "").strip().replace("\\", "/")
    base = s.rsplit("/", 1)[-1].lower()
    for ext in (".exe", ".cmd", ".bat"):
        if base.endswith(ext):
            base = base[: -len(ext)]
            break
    return base


def _load_exec_policy() -> tuple[list[list[str]], set[str]]:
    allow_prefixes: list[list[str]] = []
    deny_cmds: set[str] = set()
    if not EXEC_POLICY_FILE.is_file():
        return allow_prefixes, deny_cmds
    try:
        data = json.loads(EXEC_POLICY_FILE.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return allow_prefixes, deny_cmds
        for item in data.get("allow_prefixes") or []:
            if isinstance(item, list) and item and all(isinstance(x, str) and x for x in item):
                allow_prefixes.append(item)
        for item in data.get("deny_commands") or []:
            if isinstance(item, str) and item.strip():
                deny_cmds.add(_normalize_cmd_name(item))
    except Exception as exc:
        log(f"exec_policy.json load error: {exc}")
    return allow_prefixes, deny_cmds


def _check_exec_denylist(command: list[str], extra_deny: set[str] | None = None) -> str | None:
    base = _normalize_cmd_name(command[0])
    args = command[1:]
    args_lower = [a.lower() for a in args]

    if base in _HARD_DENY_CMDS or base.startswith("mkfs.") or (extra_deny and base in extra_deny):
        return f"destructive or denied command blocked: {base}"

    # Shell wrappers trying to bypass allowlist
    if base in _SHELL_WRAPPER_POSIX:
        for a in args:
            if a == "-c" or (a.startswith("-") and not a.startswith("--") and "c" in a[1:]):
                return f"shell wrapper blocked: {base} -c"
    elif base == "cmd":
        for a in args_lower:
            if a in ("/c", "/k") or a.startswith("/c") or a.startswith("/k"):
                return "shell wrapper blocked: cmd /c"
    elif base in ("powershell", "pwsh"):
        for a in args_lower:
            if a in ("-c", "-command", "-e", "-ec", "-enc", "-encodedcommand") or a.startswith("-enc") or a.startswith("-command"):
                return f"shell wrapper blocked: {base} {a}"

    # Destructive rm patterns
    if base == "rm":
        has_recursive = False
        has_force = False
        targets: list[str] = []
        for a in args:
            if a == "--no-preserve-root":
                return "destructive rm blocked: --no-preserve-root"
            if a.startswith("--"):
                if a == "--recursive":
                    has_recursive = True
                elif a == "--force":
                    has_force = True
            elif a.startswith("-") and len(a) > 1:
                if "r" in a[1:] or "R" in a[1:]:
                    has_recursive = True
                if "f" in a[1:]:
                    has_force = True
            else:
                targets.append(a)
        for t in targets:
            tn = t.strip().replace("\\", "/")
            if tn in ("/", "/*", "~", "~/", "~/*", "$HOME", "${HOME}", "..", "../") or re.fullmatch(r"[a-zA-Z]:/?\*?", tn):
                return f"destructive rm target blocked: {t}"
            if has_recursive and has_force:
                try:
                    rp = pathlib.Path(t).expanduser().resolve()
                    if rp in (pathlib.Path("/"), HOME.resolve()):
                        return f"destructive rm target blocked: {t}"
                except Exception:
                    pass

    if base in ("rd", "rmdir"):
        has_s = any(a == "/s" for a in args_lower)
        if has_s:
            for a in args:
                tn = a.strip().replace("\\", "/")
                if tn in ("/", "\\") or re.fullmatch(r"[a-zA-Z]:/?", tn):
                    return f"destructive {base} target blocked: {a}"

    # Secret file access check across arguments
    for a in args:
        if _SECRET_ARG_RE.search(a):
            return "access to protected secret file blocked"
        try:
            norm_a = a.strip()
            if norm_a and not norm_a.startswith("-"):
                p = pathlib.Path(norm_a).expanduser()
                if p.name.lower() in ("node_token.txt", "hub_config.json", "id_rsa", "id_ed25519"):
                    return "access to protected secret file blocked"
        except Exception:
            pass

    return None


def _is_du_shallow(args: list[str]) -> bool:
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-s", "--summarize"):
            return True
        if a.startswith("-") and not a.startswith("--") and "s" in a[1:]:
            return True
        if a in ("-d", "--max-depth") and i + 1 < len(args):
            if args[i + 1] in ("0", "1", "2"):
                return True
            return False
        if a.startswith("--max-depth="):
            return a.split("=", 1)[1] in ("0", "1", "2")
        if re.fullmatch(r"-d[0-2]", a):
            return True
        i += 1
    return False


def _is_git_readonly(args: list[str]) -> bool:
    idx = 0
    while idx < len(args):
        a = args[idx]
        if a == "-C":
            idx += 2
            continue
        if a in ("-c", "--config-env", "--exec-path") or a.startswith(("-c=", "--config-env=", "--exec-path=")):
            return False
        if a.startswith("-"):
            return False
        break
    if idx >= len(args):
        return False
    sub = args[idx]
    rest = args[idx + 1 :]
    if sub in _GIT_READONLY_SUBCMDS:
        for r in rest:
            if r in ("--ext-diff", "-c") or r.startswith(("--output=", "--exec-path")):
                return False
        return True
    if sub == "branch":
        return all(r in _GIT_BRANCH_SAFE_FLAGS for r in rest)
    return False


def _is_allowlisted_exec(command: list[str], extra_allow_prefixes: list[list[str]]) -> bool:
    base = _normalize_cmd_name(command[0])
    args = command[1:]

    if base in _DEFAULT_SIMPLE_ALLOWLIST:
        return True
    if base == "du":
        return _is_du_shallow(args)
    if base in ("python", "python3") and args in (["--version"], ["-V"]):
        return True
    if base == "node" and args in (["--version"], ["-v"]):
        return True
    if base == "git":
        return _is_git_readonly(args)

    for prefix in extra_allow_prefixes:
        if (
            len(command) >= len(prefix)
            and _normalize_cmd_name(command[0]) == _normalize_cmd_name(prefix[0])
            and command[1 : len(prefix)] == prefix[1:]
        ):
            return True
    return False


def _truncate_output(text: str, max_bytes: int = EXEC_MAX_OUTPUT_BYTES) -> str:
    raw = (text or "").encode("utf-8", errors="replace")
    if len(raw) <= max_bytes:
        return text or ""
    suffix = "\n...[truncated]"
    keep = max(0, max_bytes - len(suffix.encode("utf-8")))
    return raw[:keep].decode("utf-8", errors="ignore") + suffix


def _run_exec_subprocess(command: list[str], run_cwd: str, timeout: int) -> tuple[int, dict]:
    t0 = time.monotonic()
    try:
        res = subprocess.run(
            command,
            cwd=run_cwd,
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        duration_ms = int((time.monotonic() - t0) * 1000)
        return (
            200,
            {
                "ok": True,
                "status": "executed",
                "command": command,
                "cwd": run_cwd,
                "returncode": res.returncode,
                "stdout": _truncate_output(res.stdout),
                "stderr": _truncate_output(res.stderr),
                "duration_ms": duration_ms,
            },
        )
    except FileNotFoundError:
        return 400, {"ok": False, "error": f"command not found: {command[0]}"}
    except subprocess.TimeoutExpired as exc:
        duration_ms = int((time.monotonic() - t0) * 1000)
        out_s = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err_s = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return (
            504,
            {
                "ok": False,
                "status": "timeout",
                "command": command,
                "cwd": run_cwd,
                "error": f"command timed out after {timeout}s",
                "stdout": _truncate_output(out_s),
                "stderr": _truncate_output(err_s),
                "duration_ms": duration_ms,
            },
        )


def _public_approval(item: dict) -> dict:
    return {
        "approval_id": item["approval_id"],
        "status": item["status"],
        "command": list(item["command"]),
        "cwd": item["cwd"],
        "timeout": item["timeout"],
        "reason": item["reason"],
        "created_at": item["created_at"],
        "expires_at": item["expires_at"],
    }


def _expire_stale_approvals_locked(now: float) -> None:
    for item in _APPROVALS.values():
        if item["status"] == "pending" and now >= item["_expires_ts"]:
            item["status"] = "expired"
    if len(_APPROVALS) > 200:
        stale_ids = [
            aid
            for aid, item in _APPROVALS.items()
            if item["status"] != "pending" and (now - item["_expires_ts"]) > 3600
        ]
        for aid in stale_ids:
            _APPROVALS.pop(aid, None)


def list_approvals(include_all: bool = False) -> list[dict]:
    now = time.monotonic()
    with _APPROVALS_LOCK:
        _expire_stale_approvals_locked(now)
        items = [
            _public_approval(v)
            for v in _APPROVALS.values()
            if include_all or v["status"] == "pending"
        ]
    items.sort(key=lambda x: x["created_at"], reverse=True)
    return items


def resolve_transfer_path(name: str) -> pathlib.Path:
    if (
        not isinstance(name, str)
        or not name
        or len(name) > 180
        or not SAFE_FILENAME_RE.fullmatch(name)
        or name.startswith(".")
        or ".." in name
        or "/" in name
        or "\\" in name
    ):
        raise ValueError("Invalid transfer filename")
    TRANSFER_DIR.mkdir(parents=True, exist_ok=True)
    base = TRANSFER_DIR.resolve()
    target = (base / name).resolve()
    if target.parent != base:
        raise ValueError("Invalid transfer path")
    return target


def _file_sha256(fpath: pathlib.Path) -> str:
    h = hashlib.sha256()
    with fpath.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def list_transfer_files() -> list[dict]:
    TRANSFER_DIR.mkdir(parents=True, exist_ok=True)
    base = TRANSFER_DIR.resolve()
    out: list[dict] = []
    for entry in TRANSFER_DIR.iterdir():
        name = entry.name
        if name.startswith(".") or not SAFE_FILENAME_RE.fullmatch(name):
            continue
        try:
            resolved = entry.resolve()
            if resolved.parent != base or not resolved.is_file():
                continue
            st = resolved.stat()
            out.append(
                {
                    "name": name,
                    "size": st.st_size,
                    "sha256": _file_sha256(resolved),
                    "mtime": _iso_utc_from_mtime(st.st_mtime),
                }
            )
        except OSError:
            continue
    out.sort(key=lambda x: x["mtime"], reverse=True)
    return out


def is_allowed_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        if getattr(addr, "ipv4_mapped", None):
            addr = addr.ipv4_mapped
        return any(addr in net for net in ALLOWED_NETS)
    except ValueError:
        return False


def validate_conv_id(conv_id: str) -> str:
    if not CONV_ID_RE.fullmatch(conv_id):
        raise ValueError("Invalid conversation id")
    return conv_id


def parse_workspace_name(workspace_uris: str) -> str:
    if not workspace_uris:
        return ""
    try:
        arr = json.loads(workspace_uris)
        if isinstance(arr, list) and arr:
            uri = arr[0]
            path = urllib.parse.unquote(urllib.parse.urlparse(uri).path)
            name = pathlib.PurePosixPath(path.rstrip("/")).name
            return name or path
    except Exception:
        pass
    return ""


def _unescape_pbtxt_str(raw: str) -> str:
    def _repl(m: re.Match[str]) -> str:
        seq = m.group(1)
        if seq.startswith("u") and len(seq) == 5:
            try:
                return chr(int(seq[1:], 16))
            except ValueError:
                return m.group(0)
        return {"n": "\n", "r": "\r", "t": "\t", '"': '"', "'": "'", "\\": "\\", "/": "/"}.get(seq, seq)

    return re.sub(r"\\(u[0-9a-fA-F]{4}|.)", _repl, raw)


def _escape_pbtxt_str(val: str) -> str:
    return (
        val.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )


def parse_annotations(conv_id: str) -> dict:
    """Parse ~/.gemini/antigravity/annotations/<cid>.pbtxt for authoritative state."""
    out = {"archived": False, "pinned": False, "starred": False, "custom_title": ""}
    if not CONV_ID_RE.fullmatch(conv_id):
        return out
    pbtxt_path = ANNOTATIONS_DIR / f"{conv_id}.pbtxt"
    if not pbtxt_path.is_file():
        return out
    try:
        text = pbtxt_path.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return out

    for key in ("archived", "pinned", "starred"):
        m = re.search(rf"(?:^|\s){key}\s*:\s*(true|false)\b", text)
        if m:
            out[key] = m.group(1) == "true"

    tm = re.search(r'(?:^|\s)title\s*:\s*"((?:[^"\\]|\\.)*)"', text)
    if tm:
        out["custom_title"] = _unescape_pbtxt_str(tm.group(1)).strip()
    return out


def update_annotations(conv_id: str, updates: dict) -> dict:
    """Update ~/.gemini/antigravity/annotations/<cid>.pbtxt while preserving unknown fields."""
    validate_conv_id(conv_id)
    with _STATE_LOCK:
        ANNOTATIONS_DIR.mkdir(parents=True, exist_ok=True)
        pbtxt_path = ANNOTATIONS_DIR / f"{conv_id}.pbtxt"
        text = pbtxt_path.read_text(encoding="utf-8", errors="replace") if pbtxt_path.is_file() else ""

        for key in ("archived", "pinned", "starred"):
            if key in updates and updates[key] is not None:
                val_str = "true" if bool(updates[key]) else "false"
                pattern = rf"(^|\s){key}\s*:\s*(?:true|false)\b"
                if re.search(pattern, text):
                    text = re.sub(pattern, lambda m, k=key, v=val_str: f"{m.group(1)}{k}:{v}", text)
                else:
                    sep = "  " if text.strip() else ""
                    text = f"{text.rstrip()}{sep}{key}:{val_str}"

        if "title" in updates and updates["title"] is not None:
            clean_title = re.sub(r"[\r\n]+", " ", str(updates["title"])).strip()[:120]
            escaped = _escape_pbtxt_str(clean_title)
            title_pat = r'(^|\s)title\s*:\s*"(?:[^"\\]|\\.)*"'
            if re.search(title_pat, text):
                text = re.sub(title_pat, lambda m, esc=escaped: f'{m.group(1)}title:"{esc}"', text)
            elif clean_title:
                sep = "  " if text.strip() else ""
                text = f"{text.rstrip()}{sep}title:\"{escaped}\""

        pbtxt_path.write_text(text.strip() + ("\n" if text.strip() else ""), encoding="utf-8")

    ann = parse_annotations(conv_id)
    ann["title"] = ann["custom_title"]
    return ann


def load_deleted_convs() -> set[str]:
    if not DELETED_CONVS_FILE.is_file():
        return set()
    try:
        data = json.loads(DELETED_CONVS_FILE.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return {str(x) for x in data if isinstance(x, str) and x}
    except Exception:
        pass
    return set()


def add_deleted_conv(conv_id: str) -> None:
    validate_conv_id(conv_id)
    with _STATE_LOCK:
        cids = load_deleted_convs()
        cids.add(conv_id)
        DELETED_CONVS_FILE.write_text(json.dumps(sorted(cids), ensure_ascii=False, indent=2), encoding="utf-8")


def call_conversation_service(method: str, payload: dict) -> tuple[bool, dict | str]:
    """Call local Antigravity Language Server ConversationService RPC when configured."""
    addr = os.environ.get("ANTIGRAVITY_LS_ADDRESS", "").strip()
    csrf = os.environ.get("ANTIGRAVITY_CSRF_TOKEN", "").strip()
    if not addr or not csrf:
        return False, "ConversationService env not configured"
    base = addr if addr.startswith(("http://", "https://")) else f"http://{addr}"
    url = f"{base.rstrip('/')}/product.v1.ConversationService/{method}"
    headers = {
        "Content-Type": "application/json",
        "Connect-Protocol-Version": "1",
        "x-antigravity-csrf-token": csrf,
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=4.0) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return 200 <= resp.status < 300, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        err_raw = exc.read().decode("utf-8", errors="replace")
        return False, f"HTTP {exc.code}: {err_raw[:200]}"
    except Exception as exc:
        return False, str(exc)


def read_conversations_grouped() -> tuple[list[dict], list[dict]]:
    """Read non-deleted conversations, enriched with .pbtxt annotations and split by archived state."""
    if not DB_PATH.exists():
        return [], []
    deleted = load_deleted_convs()
    con = sqlite3.connect(str(DB_PATH), timeout=5)
    try:
        rows = con.execute(
            """
            SELECT conversation_id, title, preview, step_count, last_modified_time,
                   workspace_uris, status, project_id, parent_conversation_id, nesting_depth
            FROM conversation_summaries
            WHERE (parent_conversation_id = '' OR parent_conversation_id IS NULL)
              AND (nesting_depth = 0 OR nesting_depth IS NULL)
            ORDER BY last_modified_time DESC
            """
        ).fetchall()
    finally:
        con.close()

    active: list[dict] = []
    archived: list[dict] = []
    for r in rows:
        cid, title, preview, step_count, mtime, w_uris, status, pid, _, _ = r
        if cid in deleted:
            continue
        ann = parse_annotations(cid)
        item = {
            "id": cid,
            "title": (ann["custom_title"] or title or preview or "新对话").strip()[:120],
            "step_count": step_count or 0,
            "last_modified_time": mtime or "",
            "workspace": parse_workspace_name(w_uris),
            "project_id": pid or "",
            "status": status or "CASCADE_RUN_STATUS_IDLE",
            "running": status not in ("", "CASCADE_RUN_STATUS_IDLE", None),
            "archived": ann["archived"],
            "pinned": ann["pinned"],
            "starred": ann["starred"],
        }
        if ann["archived"]:
            archived.append(item)
        else:
            active.append(item)

    active.sort(key=lambda c: (1 if c["pinned"] else 0, c["last_modified_time"] or ""), reverse=True)
    return active, archived


def read_conversations(limit: int = 120) -> list[dict]:
    active, _ = read_conversations_grouped()
    return active[:limit]


def get_conv_status(conv_id: str) -> dict:
    ann = parse_annotations(conv_id)
    if not DB_PATH.exists():
        return {
            "status": "UNKNOWN",
            "running": False,
            "title": ann["custom_title"],
            "workspace": "",
            "archived": ann["archived"],
            "pinned": ann["pinned"],
            "starred": ann["starred"],
        }
    con = sqlite3.connect(str(DB_PATH), timeout=5)
    try:
        row = con.execute(
            "SELECT title, status, workspace_uris, last_modified_time, project_id FROM conversation_summaries WHERE conversation_id = ?",
            (conv_id,),
        ).fetchone()
        if not row:
            return {
                "status": "UNKNOWN",
                "running": False,
                "title": ann["custom_title"],
                "workspace": "",
                "archived": ann["archived"],
                "pinned": ann["pinned"],
                "starred": ann["starred"],
            }
        title, status, w_uris, mtime, pid = row
        return {
            "title": (ann["custom_title"] or title or "新对话").strip(),
            "status": status or "CASCADE_RUN_STATUS_IDLE",
            "running": status not in ("", "CASCADE_RUN_STATUS_IDLE", None),
            "workspace": parse_workspace_name(w_uris),
            "last_modified_time": mtime or "",
            "project_id": pid or "",
            "archived": ann["archived"],
            "pinned": ann["pinned"],
            "starred": ann["starred"],
        }
    finally:
        con.close()


USER_REQ_RE = re.compile(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", re.DOTALL)
SYS_MSG_RE = re.compile(
    r"\[Message\]\s+timestamp=[^\s]+\s+sender=system\s+priority=[^\s]+\s+content=(.*?)\s*</SYSTEM_MESSAGE>",
    re.DOTALL,
)


def extract_user_text(raw: str) -> str:
    matches = USER_REQ_RE.findall(raw or "")
    if matches:
        return "\n\n".join(m.strip() for m in matches if m.strip())
    cleaned = re.sub(r"<ADDITIONAL_METADATA>.*?</ADDITIONAL_METADATA>", "", raw or "", flags=re.DOTALL)
    cleaned = re.sub(r"<SYSTEM_MESSAGE>.*?</SYSTEM_MESSAGE>", "", cleaned, flags=re.DOTALL)
    return cleaned.strip()


def extract_agentapi_user_text(raw: str) -> str:
    m = SYS_MSG_RE.search(raw or "")
    if not m:
        return ""
    txt = m.group(1).strip()
    txt = re.sub(r"\n*\[AGY_HUB_ECHO\][\s\S]*$", "", txt).strip()
    return txt


def read_messages_with_context(conv_id: str, limit: int = 120) -> tuple[list[dict], dict | None]:
    validate_conv_id(conv_id)
    log_dir = BRAIN_DIR / conv_id / ".system_generated" / "logs"
    compact_path = log_dir / "transcript.jsonl"
    full_path = log_dir / "transcript_full.jsonl"
    if not compact_path.exists():
        return [], None

    compact_lines = compact_path.read_text(encoding="utf-8", errors="replace").splitlines()
    full_lines = None

    messages = []
    last_model = ""
    last_usage: dict[str, int] | None = None
    total_steps = 0
    user_turns = 0
    assistant_turns = 0
    tool_calls_count = 0
    user_est_tokens = 0
    assistant_est_tokens = 0
    thinking_est_tokens = 0

    for idx, line in enumerate(compact_lines):
        if not line.strip():
            continue
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue

        total_steps += 1
        msg_type = d.get("type", "")
        source = d.get("source", "")
        step_idx = d.get("step_index", idx)
        created_at = d.get("created_at", "")

        # Hydrate truncated fields (content / thinking / tool_calls) from transcript_full.jsonl on demand
        trunc = d.get("truncated_fields") or []
        if any(f in trunc for f in ("content", "thinking", "tool_calls")) and full_path.exists():
            if full_lines is None:
                try:
                    full_lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
                except Exception:
                    full_lines = []
            if idx < len(full_lines):
                try:
                    fd = json.loads(full_lines[idx])
                    for field in ("content", "thinking", "tool_calls"):
                        if field in trunc and field in fd:
                            d[field] = fd[field]
                except Exception:
                    pass

        if msg_type == "USER_INPUT" and source == "USER_EXPLICIT":
            text = extract_user_text(d.get("content", ""))
            if not text:
                continue
            user_turns += 1
            user_est_tokens += _est_tokens(text)
            media = d.get("media") or []
            messages.append(
                {
                    "step": step_idx,
                    "role": "user",
                    "content": text,
                    "media_count": len(media),
                    "created_at": created_at,
                }
            )
        elif msg_type == "SYSTEM_MESSAGE" and source == "SYSTEM":
            text = extract_agentapi_user_text(d.get("content", ""))
            if not text:
                continue
            user_turns += 1
            user_est_tokens += _est_tokens(text)
            messages.append(
                {
                    "step": step_idx,
                    "role": "user",
                    "content": text,
                    "media_count": 0,
                    "created_at": created_at,
                }
            )
        elif msg_type == "PLANNER_RESPONSE":
            model_name = str(d.get("model") or "").strip()
            if model_name:
                last_model = model_name
            inp_tok = _safe_int(d.get("input_tokens"))
            cache_tok = _safe_int(d.get("cache_read_tokens"))
            out_tok = _safe_int(d.get("output_tokens"))
            if inp_tok > 0 or cache_tok > 0 or out_tok > 0:
                last_usage = {
                    "input_tokens": inp_tok,
                    "cache_read_tokens": cache_tok,
                    "output_tokens": out_tok,
                }

            content = (d.get("content") or "").strip()
            thinking = (d.get("thinking") or "").strip()
            tool_calls = d.get("tool_calls") or []
            tools = []
            for tc in tool_calls:
                if isinstance(tc, dict) and tc.get("name"):
                    name = tc["name"]
                    if name in ("update_focus",):
                        continue
                    summary = ""
                    args = tc.get("args")
                    if isinstance(args, dict):
                        summary = str(args.get("toolSummary") or args.get("Path") or args.get("CommandLine") or "")[:90]
                    tools.append({"name": name, "summary": summary})
            if not content and not tools and not thinking:
                continue
            assistant_turns += 1
            tool_calls_count += len(tools)
            if content:
                assistant_est_tokens += _est_tokens(content)
            if thinking:
                thinking_est_tokens += _est_tokens(thinking)
            messages.append(
                {
                    "step": step_idx,
                    "role": "assistant",
                    "content": content,
                    "thinking": thinking,
                    "tools": tools,
                    "model": model_name,
                    "created_at": created_at,
                }
            )

    if len(messages) > limit:
        messages = messages[-limit:]

    context: dict | None = None
    if last_usage is not None:
        inp = last_usage["input_tokens"]
        cache_read = last_usage["cache_read_tokens"]
        out = last_usage["output_tokens"]
        prompt_total = inp + cache_read
        used = prompt_total + out
        max_tok = _context_limit_for_model(last_model, used, is_claude=False)
        pct = round(min(100.0, (used / max_tok) * 100.0), 1) if max_tok else 0.0
        cache_hit_pct = round((cache_read / prompt_total) * 100.0, 1) if prompt_total > 0 else 0.0
        context = {
            "model": last_model,
            "used_tokens": used,
            "max_tokens": max_tok,
            "percent": pct,
            "remaining_tokens": max(0, max_tok - used),
            "breakdown": {
                "cache_read_tokens": cache_read,
                "cache_creation_tokens": 0,
                "input_tokens": inp,
                "output_tokens": out,
                "cache_hit_pct": cache_hit_pct,
                "user_turns": user_turns,
                "assistant_turns": assistant_turns,
                "tool_calls": tool_calls_count,
                "total_steps": total_steps,
                "user_est_tokens": user_est_tokens,
                "assistant_est_tokens": assistant_est_tokens,
                "thinking_est_tokens": thinking_est_tokens,
            },
        }
    elif last_model:
        context = {
            "model": last_model,
            "used_tokens": 0,
            "max_tokens": _context_limit_for_model(last_model, 0, is_claude=False),
            "percent": 0.0,
            "remaining_tokens": _context_limit_for_model(last_model, 0, is_claude=False),
            "breakdown": {
                "cache_read_tokens": 0,
                "cache_creation_tokens": 0,
                "input_tokens": 0,
                "output_tokens": 0,
                "cache_hit_pct": 0.0,
                "user_turns": user_turns,
                "assistant_turns": assistant_turns,
                "tool_calls": tool_calls_count,
                "total_steps": total_steps,
                "user_est_tokens": user_est_tokens,
                "assistant_est_tokens": assistant_est_tokens,
                "thinking_est_tokens": thinking_est_tokens,
            },
        }

    return messages, context


def read_messages(conv_id: str, limit: int = 120) -> list[dict]:
    msgs, _ = read_messages_with_context(conv_id, limit=limit)
    return msgs


def _iso_utc_from_mtime(mtime: float) -> str:
    return datetime.datetime.fromtimestamp(mtime, tz=datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def list_artifacts(conv_id: str) -> list[dict]:
    """List top-level markdown and image artifacts inside brain/<cid>/."""
    validate_conv_id(conv_id)
    conv_dir = BRAIN_DIR / conv_id
    if not conv_dir.is_dir():
        return []

    artifacts: list[dict] = []
    for entry in conv_dir.iterdir():
        name = entry.name
        if name.startswith(".") or name in ARTIFACT_SKIP_DIRS or name.endswith(".metadata.json"):
            continue
        if not entry.is_file():
            continue
        ext = entry.suffix.lower()
        if ext == ".md":
            kind = "markdown"
        elif ext in ARTIFACT_IMAGE_EXTS:
            kind = "image"
        else:
            continue

        try:
            st = entry.stat()
        except OSError:
            continue

        summary = ""
        updated_at = _iso_utc_from_mtime(st.st_mtime)
        user_facing = True
        if kind == "markdown":
            meta_path = conv_dir / f"{name}.metadata.json"
            if meta_path.is_file():
                try:
                    meta_obj = json.loads(meta_path.read_text(encoding="utf-8", errors="replace"))
                    if isinstance(meta_obj, dict):
                        summary = str(meta_obj.get("summary") or "")
                        if meta_obj.get("updatedAt"):
                            updated_at = str(meta_obj["updatedAt"])
                        if "userFacing" in meta_obj:
                            user_facing = bool(meta_obj["userFacing"])
                except Exception:
                    pass

        artifacts.append(
            {
                "name": name,
                "kind": kind,
                "size": st.st_size,
                "summary": summary,
                "updated_at": updated_at,
                "user_facing": user_facing,
            }
        )

    artifacts.sort(key=lambda a: a.get("updated_at") or "", reverse=True)
    return artifacts


def resolve_artifact_path(conv_id: str, filename: str) -> tuple[pathlib.Path, str] | None:
    validate_conv_id(conv_id)
    if (
        not SAFE_FILENAME_RE.fullmatch(filename)
        or filename.startswith(".")
        or ".." in filename
        or filename.endswith(".metadata.json")
    ):
        raise ValueError("Invalid artifact filename")
    ext = pathlib.Path(filename).suffix.lower()
    if ext == ".md":
        kind = "markdown"
    elif ext in ARTIFACT_IMAGE_EXTS:
        kind = "image"
    else:
        return None
    conv_dir = (BRAIN_DIR / conv_id).resolve()
    target = (conv_dir / filename).resolve()
    if target.parent != conv_dir or not target.is_file():
        return None
    return target, kind


def find_local_claude() -> str:
    """Locate local Claude Code CLI binary across Windows, macOS, and Linux installs."""
    which = shutil.which("claude")
    if which:
        return which

    direct_candidates = [
        HOME / ".local" / "bin" / "claude.exe",
        HOME / ".local" / "bin" / "claude",
        pathlib.Path("/usr/local/bin/claude"),
        pathlib.Path("/opt/homebrew/bin/claude"),
        HOME / ".npm-global" / "bin" / "claude",
        pathlib.Path("/Applications/Claude.app/Contents/Helpers/claude"),
    ]
    for p in direct_candidates:
        if p.is_file():
            return str(p)

    # Bundled claude-code in Windows MSIX / Claude Desktop or macOS Claude Desktop
    glob_roots: list[tuple[pathlib.Path, str]] = [
        (HOME / "AppData" / "Roaming" / "Claude" / "claude-code", "*/*/claude.exe"),
        (HOME / "AppData" / "Roaming" / "Claude" / "claude-code", "*/claude.exe"),
        (HOME / "AppData" / "Local" / "Packages", "Claude_*/LocalCache/Roaming/Claude/claude-code/*/*/claude.exe"),
        (HOME / "AppData" / "Local" / "Packages", "Claude_*/LocalCache/Roaming/Claude/claude-code/*/claude.exe"),
        (HOME / "AppData" / "Local" / "AnthropicClaude", "app-*/**/claude.exe"),
        (HOME / "Library" / "Application Support" / "Claude" / "claude-code", "*/*/claude"),
        (HOME / "Library" / "Application Support" / "Claude" / "claude-code", "*/claude"),
        (pathlib.Path("/Applications/Claude.app/Contents/Resources/claude-code"), "*/claude"),
    ]
    for root, pattern in glob_roots:
        if root.is_dir():
            matches = sorted((m for m in root.glob(pattern) if m.is_file()), reverse=True)
            if matches:
                return str(matches[0])

    npm_cmd = HOME / "AppData" / "Roaming" / "npm" / "claude.cmd"
    if npm_cmd.is_file():
        return str(npm_cmd)
    return ""


def _workspace_from_cwd(cwd: str, project_dir: str) -> str:
    if cwd:
        if "\\" in cwd or (len(cwd) >= 2 and cwd[1] == ":"):
            return pathlib.PureWindowsPath(cwd.rstrip("\\/")).name or cwd
        return pathlib.PurePosixPath(cwd.rstrip("/")).name or cwd
    parts = [p for p in project_dir.split("-") if p]
    return parts[-1] if parts else project_dir


def _extract_claude_user_text(msg: dict) -> str:
    content = msg.get("content")
    if isinstance(content, str):
        return content.strip()
    return ""


def _parse_claude_session_meta(jsonl_path: pathlib.Path, active_runs: set[str]) -> dict:
    session_id = jsonl_path.stem
    project_dir = jsonl_path.parent.name
    st = jsonl_path.stat()

    cwd = ""
    custom_title = ""
    last_prompt = ""
    first_user = ""

    try:
        with jsonl_path.open("r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if not line.strip():
                    continue
                need_cwd = not cwd and '"cwd"' in line
                has_title = '"custom-title"' in line or '"customTitle"' in line
                has_last = '"last-prompt"' in line or '"lastPrompt"' in line
                need_user = not first_user and '"user"' in line
                if not (need_cwd or has_title or has_last or need_user):
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not cwd and isinstance(obj.get("cwd"), str) and obj["cwd"].strip():
                    cwd = obj["cwd"].strip()
                if obj.get("type") == "custom-title" or obj.get("customTitle"):
                    ct = str(obj.get("customTitle") or "").strip()
                    if ct:
                        custom_title = ct
                if obj.get("type") == "last-prompt" or obj.get("lastPrompt"):
                    lp = str(obj.get("lastPrompt") or "").strip()
                    if lp:
                        last_prompt = lp
                if not first_user and obj.get("type") == "user":
                    msg = obj.get("message")
                    if isinstance(msg, dict):
                        txt = _extract_claude_user_text(msg)
                        if txt:
                            first_user = re.sub(r"\s+", " ", txt).strip()[:100]
    except Exception:
        pass

    title = custom_title or last_prompt or first_user or session_id[:12]
    title = re.sub(r"\s+", " ", title).strip()[:120]
    return {
        "id": session_id,
        "project_dir": project_dir,
        "workspace": _workspace_from_cwd(cwd, project_dir),
        "cwd": cwd,
        "title": title,
        "last_modified_time": _iso_utc_from_mtime(st.st_mtime),
        "running": session_id in active_runs,
    }


def list_claude_conversations(limit: int = 60) -> list[dict]:
    if not CLAUDE_PROJECTS_DIR.is_dir():
        return []
    files: list[tuple[float, pathlib.Path]] = []
    for p in CLAUDE_PROJECTS_DIR.glob("*/*.jsonl"):
        if p.parent.parent != CLAUDE_PROJECTS_DIR or not p.is_file():
            continue
        try:
            files.append((p.stat().st_mtime, p))
        except OSError:
            continue
    files.sort(key=lambda item: item[0], reverse=True)
    with ACTIVE_CLAUDE_LOCK:
        active_runs = set(ACTIVE_CLAUDE_RUNS)
    return [_parse_claude_session_meta(p, active_runs) for _, p in files[:limit]]


def _summarize_claude_tool_input(tinput: object) -> str:
    if not isinstance(tinput, dict):
        return ""
    for key in ("command", "file_path", "path", "pattern", "query", "url", "description"):
        val = tinput.get(key)
        if val:
            return str(val).strip()[:90]
    try:
        return json.dumps(tinput, ensure_ascii=False)[:90]
    except Exception:
        return ""


def read_claude_messages(project_dir: str, session_id: str, limit: int = 120) -> tuple[dict, list[dict], dict | None]:
    if not CLAUDE_PROJ_RE.fullmatch(project_dir) or project_dir in (".", "..") or ".." in project_dir:
        raise ValueError("Invalid project_dir")
    validate_conv_id(session_id)

    jsonl_path = (CLAUDE_PROJECTS_DIR / project_dir / f"{session_id}.jsonl").resolve()
    base_dir = CLAUDE_PROJECTS_DIR.resolve()
    if not jsonl_path.is_file() or jsonl_path.parent.parent != base_dir:
        raise FileNotFoundError("Claude session not found")

    cwd = ""
    custom_title = ""
    last_prompt = ""
    first_user = ""
    last_model = ""
    last_usage: dict[str, int] | None = None
    total_steps = 0
    user_turns = 0
    assistant_turns = 0
    tool_calls_count = 0
    user_est_tokens = 0
    assistant_est_tokens = 0
    thinking_est_tokens = 0
    messages: list[dict] = []

    with jsonl_path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue

            total_steps += 1
            if not cwd and isinstance(obj.get("cwd"), str) and obj["cwd"].strip():
                cwd = obj["cwd"].strip()

            otype = obj.get("type", "")
            if otype == "custom-title" or obj.get("customTitle"):
                ct = str(obj.get("customTitle") or "").strip()
                if ct:
                    custom_title = ct
                continue
            if otype == "last-prompt" or obj.get("lastPrompt"):
                lp = str(obj.get("lastPrompt") or "").strip()
                if lp:
                    last_prompt = lp
                continue

            created_at = str(obj.get("timestamp") or "")
            msg = obj.get("message")
            if not isinstance(msg, dict):
                continue

            if otype == "user":
                text = _extract_claude_user_text(msg)
                if not text:
                    continue
                if not first_user:
                    first_user = re.sub(r"\s+", " ", text).strip()[:100]
                user_turns += 1
                user_est_tokens += _est_tokens(text)
                messages.append(
                    {
                        "role": "user",
                        "content": text,
                        "created_at": created_at,
                    }
                )
            elif otype == "assistant":
                model = str(msg.get("model") or "").strip()
                if model:
                    last_model = model
                usage = msg.get("usage")
                if isinstance(usage, dict):
                    inp_tok = _safe_int(usage.get("input_tokens"))
                    cache_create_tok = _safe_int(usage.get("cache_creation_input_tokens"))
                    cache_read_tok = _safe_int(usage.get("cache_read_input_tokens"))
                    out_tok = _safe_int(usage.get("output_tokens"))
                    if inp_tok > 0 or cache_create_tok > 0 or cache_read_tok > 0 or out_tok > 0:
                        last_usage = {
                            "input_tokens": inp_tok,
                            "cache_creation_tokens": cache_create_tok,
                            "cache_read_tokens": cache_read_tok,
                            "output_tokens": out_tok,
                        }

                blocks = msg.get("content")
                text_parts: list[str] = []
                thinking_parts: list[str] = []
                tools: list[dict] = []

                if isinstance(blocks, str):
                    if blocks.strip():
                        text_parts.append(blocks.strip())
                elif isinstance(blocks, list):
                    for blk in blocks:
                        if not isinstance(blk, dict):
                            continue
                        btype = blk.get("type")
                        if btype == "text" and blk.get("text"):
                            text_parts.append(str(blk["text"]).strip())
                        elif btype == "thinking" and blk.get("thinking"):
                            thinking_parts.append(str(blk["thinking"]).strip())
                        elif btype == "tool_use" and blk.get("name"):
                            tools.append(
                                {
                                    "name": str(blk["name"]),
                                    "summary": _summarize_claude_tool_input(blk.get("input")),
                                }
                            )

                content = "\n\n".join(p for p in text_parts if p).strip()
                thinking = "\n\n".join(p for p in thinking_parts if p).strip()
                if not content and not thinking and not tools:
                    continue

                tool_calls_count += len(tools)
                if content:
                    assistant_est_tokens += _est_tokens(content)
                if thinking:
                    thinking_est_tokens += _est_tokens(thinking)

                msg_id = str(msg.get("id") or "")
                # Merge consecutive assistant records emitted for the same Claude message.id
                if msg_id and messages and messages[-1].get("_msg_id") == msg_id:
                    prev = messages[-1]
                    if content:
                        prev["content"] = f"{prev['content']}\n\n{content}".strip() if prev["content"] else content
                    if thinking:
                        prev["thinking"] = f"{prev['thinking']}\n\n{thinking}".strip() if prev["thinking"] else thinking
                    if tools:
                        prev["tools"].extend(tools)
                    if model and not prev["model"]:
                        prev["model"] = model
                    if created_at:
                        prev["created_at"] = created_at
                else:
                    assistant_turns += 1
                    messages.append(
                        {
                            "_msg_id": msg_id,
                            "role": "assistant",
                            "content": content,
                            "thinking": thinking,
                            "tools": tools,
                            "model": model,
                            "created_at": created_at,
                        }
                    )

    for m in messages:
        m.pop("_msg_id", None)
    if len(messages) > limit:
        messages = messages[-limit:]

    with ACTIVE_CLAUDE_LOCK:
        running = session_id in ACTIVE_CLAUDE_RUNS

    context: dict | None = None
    if last_usage is not None:
        inp = last_usage["input_tokens"]
        cache_create = last_usage["cache_creation_tokens"]
        cache_read = last_usage["cache_read_tokens"]
        out = last_usage["output_tokens"]
        prompt_total = inp + cache_create + cache_read
        used = prompt_total + out
        max_tok = _context_limit_for_model(last_model, used, is_claude=True)
        pct = round(min(100.0, (used / max_tok) * 100.0), 1) if max_tok else 0.0
        cache_hit_pct = round((cache_read / prompt_total) * 100.0, 1) if prompt_total > 0 else 0.0
        context = {
            "model": last_model,
            "used_tokens": used,
            "max_tokens": max_tok,
            "percent": pct,
            "remaining_tokens": max(0, max_tok - used),
            "breakdown": {
                "cache_read_tokens": cache_read,
                "cache_creation_tokens": cache_create,
                "input_tokens": inp,
                "output_tokens": out,
                "cache_hit_pct": cache_hit_pct,
                "user_turns": user_turns,
                "assistant_turns": assistant_turns,
                "tool_calls": tool_calls_count,
                "total_steps": total_steps,
                "user_est_tokens": user_est_tokens,
                "assistant_est_tokens": assistant_est_tokens,
                "thinking_est_tokens": thinking_est_tokens,
            },
        }

    title = custom_title or last_prompt or first_user or session_id[:12]
    title = re.sub(r"\s+", " ", title).strip()[:120]
    meta = {
        "id": session_id,
        "title": title,
        "workspace": _workspace_from_cwd(cwd, project_dir),
        "cwd": cwd,
        "model": last_model,
        "running": running,
    }
    return meta, messages, context


def _find_claude_session_cwd(session_id: str) -> str:
    if not CLAUDE_PROJECTS_DIR.is_dir():
        return ""
    for p in CLAUDE_PROJECTS_DIR.glob(f"*/{session_id}.jsonl"):
        if not p.is_file():
            continue
        try:
            with p.open("r", encoding="utf-8", errors="replace") as f:
                for idx, line in enumerate(f):
                    if idx > 50:
                        break
                    if '"cwd"' in line:
                        obj = json.loads(line)
                        c = str(obj.get("cwd") or "").strip()
                        if c and pathlib.Path(c).is_dir():
                            return c
        except Exception:
            pass
    return ""


def _run_claude_bg(run_id: str, cmd: list[str], run_cwd: str) -> None:
    try:
        res = subprocess.run(
            cmd,
            cwd=run_cwd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=1800,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        log(f"Claude run {run_id} finished: rc={res.returncode}")
    except Exception as exc:
        log(f"Claude run {run_id} error: {exc}")
    finally:
        with ACTIVE_CLAUDE_LOCK:
            ACTIVE_CLAUDE_RUNS.discard(run_id)


def resolve_agentapi_cmd() -> list[str]:
    """Resolve agentapi directly to its underlying executable on Windows to avoid cmd.exe .BAT newline truncation."""
    found = shutil.which("agentapi") or "agentapi"
    if platform.system() == "Windows" and found.lower().endswith((".bat", ".cmd")):
        try:
            bat_text = pathlib.Path(found).read_text(encoding="utf-8", errors="ignore")
            m = re.search(r'"([^"]+language_server\.exe)"\s+agentapi', bat_text, re.IGNORECASE)
            if m and pathlib.Path(m.group(1)).is_file():
                return [m.group(1), "agentapi"]
        except Exception:
            pass
    return [found]


def call_agentapi(mode: str, prompt: str, conv_id: str = "", model: str = "", title: str = "") -> dict:
    base_cmd = resolve_agentapi_cmd()
    if mode == "send-message":
        if not conv_id:
            raise ValueError("conversation_id required for send-message")
        cmd = [*base_cmd, "send-message"]
        if title:
            cmd.append(f"--title={title}")
        cmd.extend([conv_id, prompt])
    else:
        cmd = [*base_cmd, "new-conversation"]
        if model:
            if not MODEL_ID_RE.fullmatch(model):
                raise ValueError("Invalid model")
            cmd.append(f"--model={model}")
        if title:
            cmd.append(f"--title={title}")
        cmd.append(prompt)
    res = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    out_data = {"returncode": res.returncode, "stdout": res.stdout, "stderr": res.stderr}
    if res.returncode == 0 and res.stdout.strip().startswith("{"):
        try:
            parsed = json.loads(res.stdout)
            cid = parsed.get("response", {}).get("newConversation", {}).get("conversationId")
            if cid:
                out_data["conversation_id"] = cid
        except Exception:
            pass
    return out_data


def dispatch_file(task_path: pathlib.Path) -> None:
    proc_path = PROCESSING / task_path.name
    try:
        shutil.move(str(task_path), str(proc_path))
    except FileNotFoundError:
        return
    try:
        payload = json.loads(proc_path.read_text(encoding="utf-8"))
        mode = payload.get("mode", "new-conversation")
        prompt = payload.get("prompt", "").strip()
        conv_id = payload.get("conversation_id", "").strip()
        model = str(payload.get("model") or "").strip()
        title = re.sub(r"[\r\n]+", " ", str(payload.get("title") or "")).strip()[:120]
        if not prompt:
            raise ValueError("Missing non-empty 'prompt'")
        log(f"Inbox dispatching {proc_path.name} via {mode}")
        res = call_agentapi(mode, prompt, conv_id, model=model, title=title)
        record = {
            "task": payload,
            "returncode": res["returncode"],
            "stdout": res["stdout"],
            "stderr": res["stderr"],
            "dispatched_at": datetime.datetime.now().isoformat(timespec="seconds"),
        }
        target_dir = DONE if res["returncode"] == 0 else FAILED
        (target_dir / proc_path.name).write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
        proc_path.unlink(missing_ok=True)
        log(f"Inbox finished {proc_path.name}: rc={res['returncode']}")
    except Exception as exc:
        log(f"Inbox error {proc_path.name}: {exc}")
        (FAILED / f"{proc_path.stem}.error.txt").write_text(str(exc), encoding="utf-8")
        if proc_path.exists():
            shutil.move(str(proc_path), str(FAILED / proc_path.name))


def inbox_loop() -> None:
    while True:
        try:
            for f in sorted(PENDING.glob("*.json")):
                dispatch_file(f)
        except Exception as exc:
            log(f"Inbox loop error: {exc}")
        time.sleep(1.0)


def save_uploaded_images(images: list[dict]) -> list[tuple[str, str]]:
    """Save base64-encoded images into ~/.agent-inbox/uploads and return [(filename, abs_path)]."""
    saved = []
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    for img in (images or [])[:20]:
        if not isinstance(img, dict):
            continue
        b64 = str(img.get("data_b64") or "").strip()
        if not b64:
            continue
        if "," in b64 and b64.startswith("data:"):
            b64 = b64.split(",", 1)[1]
        raw = base64.b64decode(b64)
        if len(raw) > 12 * 1024 * 1024:
            raise ValueError("Image exceeds 12MB limit")
        orig = str(img.get("name") or "photo.jpg")
        ext = pathlib.Path(orig).suffix.lower()
        if ext not in (".jpg", ".jpeg", ".png", ".webp", ".gif"):
            mime = str(img.get("mime") or "")
            ext = ".png" if "png" in mime else (".webp" if "webp" in mime else ".jpg")
        fname = f"{ts}_{secrets.token_hex(4)}{ext}"
        fpath = UPLOADS / fname
        fpath.write_bytes(raw)
        saved.append((fname, str(fpath)))
    return saved


def build_prompt_with_images(prompt: str, saved_images: list[tuple[str, str]], for_claude: bool = False) -> str:
    if not saved_images:
        return prompt
    base = prompt.strip() or "请查看我上传的图片并回复。"
    lines = [base, "", "[AGY_HUB_IMAGES]"]
    for fname, abs_path in saved_images:
        lines.append(f"- {abs_path} (file={fname})")
    if for_claude:
        lines.append("(Please inspect the local image file paths above with Read before answering.)")
    else:
        lines.append("（请先使用 read_file 读取上述本地图片文件再回答用户）")
    return "\n".join(lines)


class NodeAPIHandler(BaseHTTPRequestHandler):
    server_version = "agy-node"
    sys_version = ""

    def log_message(self, format, *args):
        pass

    def _send_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")

    def _send_json(self, code: int, obj: dict) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self._send_security_headers()
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_bytes(self, code: int, raw: bytes, ctype: str, cache_control: str = "private, max-age=3600") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", cache_control)
        self._send_security_headers()
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self, max_bytes: int = MAX_BODY_BYTES) -> dict | None:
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

    def _check_auth(self) -> bool:
        client_ip = self.client_address[0]
        req_path = urllib.parse.urlparse(self.path).path
        if not is_allowed_ip(client_ip):
            write_audit(client_ip, self.command, req_path, "auth_reject_ip", 403, "forbidden ip")
            self._send_json(403, {"error": "forbidden ip"})
            return False
        expected = get_token()
        if not expected and os.environ.get("AGY_REQUIRE_TOKEN", "").strip() == "1":
            write_audit(client_ip, self.command, req_path, "auth_missing_token", 503, "AGY_REQUIRE_TOKEN=1 with empty token")
            self._send_json(503, {"error": "node token required"})
            return False
        if expected:
            got = self.headers.get("X-Hub-Token", "")
            if not hmac.compare_digest(got, expected):
                write_audit(client_ip, self.command, req_path, "auth_unauthorized", 401, "invalid or missing X-Hub-Token")
                self._send_json(401, {"error": "unauthorized"})
                return False
        return True

    def do_GET(self):
        if not self._check_auth():
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/")
        qs = urllib.parse.parse_qs(parsed.query)

        try:
            if path == "/api/info":
                active_convs, _ = read_conversations_grouped()
                running = sum(1 for c in active_convs if c["running"])
                workspaces = []
                seen = set()
                for c in active_convs:
                    w = c["workspace"]
                    if w and w not in seen:
                        seen.add(w)
                        workspaces.append(w)
                latest = max(active_convs, key=lambda c: c["last_modified_time"] or "") if active_convs else None
                self._send_json(
                    200,
                    {
                        "online": True,
                        "hostname": socket.gethostname(),
                        "os": platform.system(),
                        "running_count": running,
                        "total_conversations": len(active_convs),
                        "workspaces": workspaces[:8],
                        "latest_title": latest["title"] if latest else "",
                        "latest_time": latest["last_modified_time"] if latest else "",
                        "has_claude": bool(find_local_claude()),
                        "quota": get_cached_quota(),
                    },
                )
                return

            if path == "/api/quota":
                force = qs.get("refresh", ["0"])[0].lower() in ("1", "true", "yes")
                thresh_override: int | None = None
                if "threshold_pct" in qs and qs["threshold_pct"]:
                    thresh_override = int(qs["threshold_pct"][0])
                snap = refresh_quota_now(force=force) if force else get_cached_quota()
                if not snap.get("available") and snap.get("error") == "loading":
                    snap = refresh_quota_now(force=True)
                snap = _enrich_quota_alerts(snap, threshold_pct=thresh_override)
                self._send_json(200, {"quota": snap})
                return

            if path == "/api/audit":
                limit = int(qs.get("limit", ["50"])[0])
                self._send_json(200, {"entries": read_audit(limit=limit)})
                return

            if path == "/api/approvals":
                include_all = qs.get("all", ["0"])[0].lower() in ("1", "true", "yes")
                self._send_json(200, {"approvals": list_approvals(include_all=include_all)})
                return

            if path == "/api/transfer":
                self._send_json(200, {"files": list_transfer_files()})
                return

            m = re.fullmatch(r"/api/transfer/([A-Za-z0-9_.-]+)", path)
            if m:
                fname = m.group(1)
                target = resolve_transfer_path(fname)
                if not target.is_file():
                    self._send_json(404, {"error": "file not found"})
                    return
                raw = target.read_bytes()
                sha = hashlib.sha256(raw).hexdigest()
                write_audit(self.client_address[0], "GET", path, "transfer_download", 200, f"name={fname} size={len(raw)} sha256={sha[:12]}")
                if qs.get("format", [""])[0].lower() == "json":
                    self._send_json(
                        200,
                        {
                            "name": fname,
                            "size": len(raw),
                            "sha256": sha,
                            "content_b64": base64.b64encode(raw).decode("ascii"),
                        },
                    )
                    return
                ctype, _ = mimetypes.guess_type(fname)
                self._send_bytes(200, raw, ctype or "application/octet-stream", cache_control="no-store")
                return

            if path == "/api/conversations":
                limit = min(int(qs.get("limit", ["120"])[0]), 500)
                include_archived = qs.get("include_archived", ["0"])[0].lower() in ("1", "true", "yes")
                active, archived = read_conversations_grouped()
                if include_archived:
                    combined = sorted(
                        active + archived,
                        key=lambda c: (not c["archived"], bool(c["pinned"]), c["last_modified_time"] or ""),
                        reverse=True,
                    )
                    main_list = combined[:limit]
                else:
                    main_list = active[:limit]
                self._send_json(
                    200,
                    {
                        "conversations": main_list,
                        "archived_conversations": archived[:60],
                        "archived_count": len(archived),
                    },
                )
                return

            m = re.fullmatch(r"/api/conversations/([A-Za-z0-9_-]+)/messages", path)
            if m:
                cid = m.group(1)
                limit = min(int(qs.get("limit", ["150"])[0]), 400)
                meta = get_conv_status(cid)
                msgs, ctx = read_messages_with_context(cid, limit=limit)
                meta["artifact_count"] = len(list_artifacts(cid))
                if ctx and ctx.get("model"):
                    meta["model"] = ctx["model"]
                self._send_json(200, {"conversation": meta, "messages": msgs, "context": ctx})
                return

            m = re.fullmatch(r"/api/conversations/([A-Za-z0-9_-]+)/artifacts", path)
            if m:
                cid = m.group(1)
                self._send_json(200, {"artifacts": list_artifacts(cid)})
                return

            m = re.fullmatch(r"/api/conversations/([A-Za-z0-9_-]+)/artifacts/([A-Za-z0-9_.-]+)", path)
            if m:
                cid, fname = m.group(1), m.group(2)
                resolved = resolve_artifact_path(cid, fname)
                if not resolved:
                    self._send_json(404, {"error": "artifact not found"})
                    return
                fpath, kind = resolved
                raw_mode = qs.get("raw", ["0"])[0].lower() in ("1", "true", "yes")
                if kind == "markdown" and not raw_mode:
                    content = fpath.read_text(encoding="utf-8", errors="replace")
                    self._send_json(200, {"name": fname, "kind": "markdown", "content": content})
                    return
                raw = fpath.read_bytes()
                ctype, _ = mimetypes.guess_type(fname)
                if kind == "markdown":
                    ctype = "text/markdown; charset=utf-8"
                elif not ctype:
                    ctype = "application/octet-stream"
                self._send_bytes(200, raw, ctype, cache_control="private, max-age=3600")
                return

            m = re.fullmatch(r"/api/uploads/([A-Za-z0-9_.-]+)", path)
            if m:
                fname = m.group(1)
                if not SAFE_FILENAME_RE.fullmatch(fname) or ".." in fname:
                    self._send_json(400, {"error": "invalid filename"})
                    return
                fpath = UPLOADS / fname
                if not fpath.is_file():
                    self._send_json(404, {"error": "file not found"})
                    return
                raw = fpath.read_bytes()
                ctype, _ = mimetypes.guess_type(fname)
                self._send_bytes(200, raw, ctype or "image/jpeg", cache_control="private, max-age=86400")
                return

            if path == "/api/claude/conversations":
                limit = min(int(qs.get("limit", ["60"])[0]), 200)
                convs = list_claude_conversations(limit=limit)
                self._send_json(200, {"available": bool(find_local_claude()), "conversations": convs})
                return

            m = re.fullmatch(r"/api/claude/conversations/([A-Za-z0-9_.-]+)/([A-Za-z0-9_-]+)/messages", path)
            if m:
                proj, sid = m.group(1), m.group(2)
                limit = min(int(qs.get("limit", ["120"])[0]), 400)
                try:
                    meta, msgs, ctx = read_claude_messages(proj, sid, limit=limit)
                except FileNotFoundError:
                    self._send_json(404, {"error": "claude session not found"})
                    return
                self._send_json(200, {"conversation": meta, "messages": msgs, "context": ctx})
                return

            self._send_json(404, {"error": "not found"})
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
        except Exception as exc:
            log(f"GET {path} error: {exc}")
            self._send_json(500, {"error": str(exc)})

    def do_POST(self):
        if not self._check_auth():
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/")
        client_ip = self.client_address[0]
        try:
            body = self._read_json_body()
            if body is None:
                return

            if path == "/api/exec":
                raw_cmd = body.get("command")
                if (
                    not isinstance(raw_cmd, list)
                    or not raw_cmd
                    or not all(isinstance(x, str) and x and "\x00" not in x for x in raw_cmd)
                ):
                    self._send_json(400, {"ok": False, "error": "command must be a non-empty list of strings"})
                    return
                command = [str(x) for x in raw_cmd]
                cwd_arg = str(body.get("cwd") or "").strip()
                if cwd_arg:
                    cwd_path = pathlib.Path(cwd_arg).expanduser()
                    if not cwd_path.is_dir():
                        self._send_json(400, {"ok": False, "error": "cwd directory does not exist"})
                        return
                    run_cwd = str(cwd_path.resolve())
                else:
                    run_cwd = str(HOME)
                raw_timeout = body.get("timeout")
                if raw_timeout is None:
                    timeout = 15
                else:
                    try:
                        timeout = int(raw_timeout)
                    except (TypeError, ValueError):
                        self._send_json(400, {"ok": False, "error": "invalid timeout"})
                        return
                    timeout = max(1, min(60, timeout))
                reason = re.sub(r"[\r\n]+", " ", str(body.get("reason") or "")).strip()[:300]

                extra_allow, extra_deny = _load_exec_policy()
                blocked_reason = _check_exec_denylist(command, extra_deny=extra_deny)
                cmd_summary = " ".join(command)[:160]
                if blocked_reason:
                    write_audit(client_ip, "POST", path, "exec_blocked", 403, f"{blocked_reason}; cmd={cmd_summary}")
                    self._send_json(403, {"ok": False, "status": "blocked", "error": blocked_reason})
                    return

                if _is_allowlisted_exec(command, extra_allow):
                    code, resp_obj = _run_exec_subprocess(command, run_cwd, timeout)
                    write_audit(
                        client_ip,
                        "POST",
                        path,
                        "exec_allowlisted",
                        code,
                        f"rc={resp_obj.get('returncode')} cmd={cmd_summary}",
                    )
                    self._send_json(code, resp_obj)
                    return

                aid = f"apr_{secrets.token_hex(8)}"
                now_mono = time.monotonic()
                now_utc = datetime.datetime.now(datetime.timezone.utc)
                created_at = now_utc.isoformat(timespec="seconds").replace("+00:00", "Z")
                expires_at = (now_utc + datetime.timedelta(seconds=APPROVAL_TTL_SECONDS)).isoformat(timespec="seconds").replace("+00:00", "Z")
                entry = {
                    "approval_id": aid,
                    "status": "pending",
                    "command": command,
                    "cwd": run_cwd,
                    "timeout": timeout,
                    "reason": reason,
                    "created_at": created_at,
                    "expires_at": expires_at,
                    "_expires_ts": now_mono + APPROVAL_TTL_SECONDS,
                }
                with _APPROVALS_LOCK:
                    _expire_stale_approvals_locked(now_mono)
                    _APPROVALS[aid] = entry
                write_audit(client_ip, "POST", path, "exec_pending_approval", 202, f"aid={aid} cmd={cmd_summary}")
                self._send_json(
                    202,
                    {
                        "ok": True,
                        "status": "pending_approval",
                        "approval_id": aid,
                        "command": command,
                        "cwd": run_cwd,
                        "reason": reason,
                        "expires_at": expires_at,
                    },
                )
                return

            m = re.fullmatch(r"/api/approvals/([A-Za-z0-9_-]+)/approve", path)
            if m:
                aid = m.group(1)
                now_mono = time.monotonic()
                with _APPROVALS_LOCK:
                    _expire_stale_approvals_locked(now_mono)
                    item = _APPROVALS.get(aid)
                    if not item:
                        write_audit(client_ip, "POST", path, "approval_not_found", 404, f"aid={aid}")
                        self._send_json(404, {"ok": False, "error": "approval not found"})
                        return
                    if item["status"] == "expired":
                        write_audit(client_ip, "POST", path, "approval_expired", 410, f"aid={aid}")
                        self._send_json(410, {"ok": False, "status": "expired", "approval_id": aid, "error": "approval expired"})
                        return
                    if item["status"] != "pending":
                        st = item["status"]
                        write_audit(client_ip, "POST", path, "approval_conflict", 409, f"aid={aid} status={st}")
                        self._send_json(409, {"ok": False, "status": st, "approval_id": aid, "error": f"approval already {st}"})
                        return
                    item["status"] = "executing"
                    cmd = list(item["command"])
                    run_cwd = item["cwd"]
                    timeout = item["timeout"]

                _, extra_deny = _load_exec_policy()
                blocked_reason = _check_exec_denylist(cmd, extra_deny=extra_deny)
                if blocked_reason:
                    with _APPROVALS_LOCK:
                        item["status"] = "rejected"
                    write_audit(client_ip, "POST", path, "approval_blocked", 403, f"aid={aid} {blocked_reason}")
                    self._send_json(403, {"ok": False, "status": "blocked", "approval_id": aid, "error": blocked_reason})
                    return

                code, resp_obj = _run_exec_subprocess(cmd, run_cwd, timeout)
                with _APPROVALS_LOCK:
                    item["status"] = "approved"
                    item["resolved_at"] = _iso_utc_now()
                resp_obj["approval_id"] = aid
                write_audit(
                    client_ip,
                    "POST",
                    path,
                    "approval_executed",
                    code,
                    f"aid={aid} rc={resp_obj.get('returncode')} cmd={' '.join(cmd)[:120]}",
                )
                self._send_json(code, resp_obj)
                return

            m = re.fullmatch(r"/api/approvals/([A-Za-z0-9_-]+)/reject", path)
            if m:
                aid = m.group(1)
                now_mono = time.monotonic()
                with _APPROVALS_LOCK:
                    _expire_stale_approvals_locked(now_mono)
                    item = _APPROVALS.get(aid)
                    if not item:
                        write_audit(client_ip, "POST", path, "approval_not_found", 404, f"aid={aid}")
                        self._send_json(404, {"ok": False, "error": "approval not found"})
                        return
                    if item["status"] == "expired":
                        write_audit(client_ip, "POST", path, "approval_expired", 410, f"aid={aid}")
                        self._send_json(410, {"ok": False, "status": "expired", "approval_id": aid, "error": "approval expired"})
                        return
                    if item["status"] != "pending":
                        st = item["status"]
                        write_audit(client_ip, "POST", path, "approval_conflict", 409, f"aid={aid} status={st}")
                        self._send_json(409, {"ok": False, "status": st, "approval_id": aid, "error": f"approval already {st}"})
                        return
                    item["status"] = "rejected"
                    item["resolved_at"] = _iso_utc_now()
                    cmd_summary = " ".join(item["command"])[:120]
                write_audit(client_ip, "POST", path, "approval_rejected", 200, f"aid={aid} cmd={cmd_summary}")
                self._send_json(200, {"ok": True, "status": "rejected", "approval_id": aid})
                return

            if path == "/api/transfer":
                fname = str(body.get("name") or "").strip()
                target = resolve_transfer_path(fname)
                b64 = body.get("content_b64")
                if not isinstance(b64, str):
                    self._send_json(400, {"error": "content_b64 string required"})
                    return
                try:
                    raw = base64.b64decode("".join(b64.split()), validate=True)
                except Exception:
                    self._send_json(400, {"error": "invalid base64"})
                    return
                if len(raw) > TRANSFER_MAX_BYTES:
                    self._send_json(413, {"error": "file exceeds 10MB transfer limit"})
                    return
                sha = hashlib.sha256(raw).hexdigest()
                tmp_path = target.parent / f".tmp_{secrets.token_hex(6)}_{fname}"
                try:
                    tmp_path.write_bytes(raw)
                    os.replace(str(tmp_path), str(target))
                finally:
                    if tmp_path.exists():
                        tmp_path.unlink(missing_ok=True)
                write_audit(client_ip, "POST", path, "transfer_upload", 200, f"name={fname} size={len(raw)} sha256={sha[:12]}")
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "name": fname,
                        "size": len(raw),
                        "sha256": sha,
                        "path": str(target),
                    },
                )
                return

            prompt = str(body.get("prompt") or "").strip()
            images = body.get("images") or []
            if not prompt and not images:
                self._send_json(400, {"error": "prompt or images required"})
                return

            saved_images = save_uploaded_images(images) if images else []

            if path == "/api/conversations":
                raw_model = str(body.get("model") or "").strip()
                raw_effort = str(body.get("effort") or "").strip().lower()
                model = resolve_agy_model(raw_model, raw_effort)
                title = re.sub(r"[\r\n]+", " ", str(body.get("title") or "")).strip()[:120]
                if model and not MODEL_ID_RE.fullmatch(model):
                    self._send_json(400, {"error": "invalid model"})
                    return
                final_prompt = build_prompt_with_images(prompt, saved_images, for_claude=False)
                log(f"HTTP API new-conversation (len={len(final_prompt)}, imgs={len(saved_images)}, model={model or 'default'})")
                res = call_agentapi("new-conversation", final_prompt, model=model, title=title)
                if res["returncode"] == 0:
                    cid = res.get("conversation_id", "")
                    write_audit(client_ip, "POST", path, "new_conversation", 200, f"cid={cid} model={model or 'default'} imgs={len(saved_images)}")
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "conversation_id": cid,
                            "model": model,
                            "uploaded": [f for f, _ in saved_images],
                        },
                    )
                else:
                    write_audit(client_ip, "POST", path, "new_conversation_failed", 500, f"rc={res['returncode']}")
                    self._send_json(500, {"ok": False, "error": res.get("stderr") or res.get("stdout")})
                return

            m = re.fullmatch(r"/api/conversations/([A-Za-z0-9_-]+)/messages", path)
            if m:
                cid = validate_conv_id(m.group(1))
                final_prompt = build_prompt_with_images(prompt, saved_images, for_claude=False)
                img_hint = f"（附带 {len(saved_images)} 张图片）" if saved_images else ""
                echo_note = (
                    "\n\n[AGY_HUB_ECHO]\n"
                    f"此消息来自用户手机端{img_hint}。由于桌面端会折叠系统消息，请在回复的第一行用单行引用块回显用户原文（格式：> 📱 原文，换行改空格"
                    + (f"，末尾注明 [附{len(saved_images)}图]" if saved_images else "")
                    + "），空一行后再正常回答。"
                )
                send_title = re.sub(r"[\r\n]+", " ", prompt or f"附带 {len(saved_images)} 张图片").strip()[:60]
                send_title = f"📱 {send_title}" if send_title else "📱 手机消息"
                log(f"HTTP API send-message -> {cid} (len={len(final_prompt)}, imgs={len(saved_images)})")
                res = call_agentapi("send-message", final_prompt + echo_note, cid, title=send_title)
                if res["returncode"] == 0:
                    write_audit(client_ip, "POST", path, "send_message", 200, f"cid={cid} imgs={len(saved_images)}")
                    self._send_json(200, {"ok": True, "conversation_id": cid, "uploaded": [f for f, _ in saved_images]})
                else:
                    write_audit(client_ip, "POST", path, "send_message_failed", 500, f"cid={cid} rc={res['returncode']}")
                    self._send_json(500, {"ok": False, "error": res.get("stderr") or res.get("stdout")})
                return

            if path == "/api/claude/conversations":
                claude_bin = find_local_claude()
                if not claude_bin:
                    self._send_json(400, {"ok": False, "error": "Claude CLI not found"})
                    return
                session_id = str(body.get("session_id") or "").strip()
                cwd_arg = str(body.get("cwd") or "").strip()
                claude_model = str(body.get("model") or "").strip()
                claude_effort = str(body.get("effort") or "").strip().lower()
                if claude_model and not MODEL_ID_RE.fullmatch(claude_model):
                    self._send_json(400, {"ok": False, "error": "invalid model"})
                    return
                if claude_effort and claude_effort not in CLAUDE_EFFORT_VALUES:
                    self._send_json(400, {"ok": False, "error": "invalid effort"})
                    return
                final_prompt = build_prompt_with_images(prompt, saved_images, for_claude=True)

                extra_flags: list[str] = []
                if claude_model:
                    extra_flags.extend(["--model", claude_model])
                if claude_effort:
                    extra_flags.extend(["--effort", claude_effort])

                if session_id:
                    validate_conv_id(session_id)
                    run_id = session_id
                    cmd = [claude_bin, "--resume", session_id, *extra_flags, "-p", final_prompt]
                else:
                    run_id = str(uuid.uuid4())
                    cmd = [claude_bin, "--session-id", run_id, *extra_flags, "-p", final_prompt]

                if cwd_arg:
                    if not pathlib.Path(cwd_arg).is_dir():
                        self._send_json(400, {"ok": False, "error": "cwd directory does not exist"})
                        return
                    run_cwd = cwd_arg
                elif session_id:
                    run_cwd = _find_claude_session_cwd(session_id) or str(HOME)
                else:
                    run_cwd = str(HOME)

                with ACTIVE_CLAUDE_LOCK:
                    ACTIVE_CLAUDE_RUNS.add(run_id)
                log(f"HTTP API claude spawn -> {run_id} (resume={bool(session_id)}, cwd={run_cwd})")
                threading.Thread(target=_run_claude_bg, args=(run_id, cmd, run_cwd), daemon=True).start()
                write_audit(client_ip, "POST", path, "claude_spawn", 200, f"session_id={run_id} resume={bool(session_id)} imgs={len(saved_images)}")
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "started": True,
                        "session_id": run_id,
                        "uploaded": [f for f, _ in saved_images],
                    },
                )
                return

            self._send_json(404, {"error": "not found"})
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
        except Exception as exc:
            log(f"POST {path} error: {exc}")
            self._send_json(500, {"error": str(exc)})

    def do_PATCH(self):
        if not self._check_auth():
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/")
        try:
            m = re.fullmatch(r"/api/conversations/([A-Za-z0-9_-]+)", path)
            if not m:
                self._send_json(404, {"error": "not found"})
                return
            cid = validate_conv_id(m.group(1))
            body = self._read_json_body()
            if body is None:
                return

            prev_ann = parse_annotations(cid)
            updates: dict = {}
            for key in ("archived", "pinned", "starred"):
                if key in body and body[key] is not None:
                    updates[key] = bool(body[key])
            if "title" in body and body["title"] is not None:
                updates["title"] = re.sub(r"[\r\n]+", " ", str(body["title"])).strip()[:120]

            rpc_ann: dict = {
                "archived": updates["archived"] if "archived" in updates else prev_ann["archived"],
                "pinned": updates["pinned"] if "pinned" in updates else prev_ann["pinned"],
                "starred": updates["starred"] if "starred" in updates else prev_ann["starred"],
            }
            eff_title = updates["title"] if "title" in updates else prev_ann["custom_title"]
            if eff_title or "title" in updates:
                rpc_ann["title"] = eff_title

            if os.environ.get("ANTIGRAVITY_LS_ADDRESS") and os.environ.get("ANTIGRAVITY_CSRF_TOKEN"):
                ok_rpc, err_rpc = call_conversation_service(
                    "UpdateConversation",
                    {"conversationId": cid, "annotations": rpc_ann},
                )
                if not ok_rpc:
                    log(f"UpdateConversation RPC fallback for {cid}: {err_rpc}")

            if "title" not in updates and prev_ann["custom_title"]:
                updates["title"] = prev_ann["custom_title"]
            ann = update_annotations(cid, updates)
            write_audit(self.client_address[0], "PATCH", path, "update_conversation", 200, f"cid={cid} keys={sorted(updates.keys())}")
            self._send_json(200, {"ok": True, "id": cid, "annotations": ann})
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
        except Exception as exc:
            log(f"PATCH {path} error: {exc}")
            self._send_json(500, {"error": str(exc)})

    def do_DELETE(self):
        if not self._check_auth():
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/")
        client_ip = self.client_address[0]
        try:
            m = re.fullmatch(r"/api/transfer/([A-Za-z0-9_.-]+)", path)
            if m:
                fname = m.group(1)
                target = resolve_transfer_path(fname)
                if not target.is_file():
                    self._send_json(404, {"error": "file not found"})
                    return
                target.unlink()
                write_audit(client_ip, "DELETE", path, "transfer_delete", 200, f"name={fname}")
                self._send_json(200, {"ok": True, "name": fname})
                return

            m = re.fullmatch(r"/api/conversations/([A-Za-z0-9_-]+)", path)
            if not m:
                self._send_json(404, {"error": "not found"})
                return
            cid = validate_conv_id(m.group(1))
            deleted_via_service = False
            if os.environ.get("ANTIGRAVITY_LS_ADDRESS") and os.environ.get("ANTIGRAVITY_CSRF_TOKEN"):
                deleted_via_service, err_rpc = call_conversation_service("DeleteConversation", {"conversationId": cid})
                if not deleted_via_service:
                    log(f"DeleteConversation RPC fallback for {cid}: {err_rpc}")

            if not deleted_via_service:
                update_annotations(cid, {"archived": True})
                add_deleted_conv(cid)

            write_audit(client_ip, "DELETE", path, "delete_conversation", 200, f"cid={cid}")
            self._send_json(200, {"ok": True, "id": cid})
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
        except Exception as exc:
            log(f"DELETE {path} error: {exc}")
            self._send_json(500, {"error": str(exc)})


def main() -> None:
    log(f"Antigravity Node Agent starting on 0.0.0.0:{PORT} (agentapi={shutil.which('agentapi')}, agy={find_local_agy() or 'none'}, claude={find_local_claude() or 'none'})")
    threading.Thread(target=inbox_loop, daemon=True).start()
    threading.Thread(target=quota_loop, daemon=True).start()
    httpd = ThreadingHTTPServer(("0.0.0.0", PORT), NodeAPIHandler)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
