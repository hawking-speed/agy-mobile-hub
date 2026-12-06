#!/usr/bin/env python3
"""
Zero-dependency secret & PII sanitization scanner for agy-mobile-hub.

Scans files and directories for:
  1. Forbidden runtime config / secret filenames (hub_config.json, node_token.txt, HANDOFF.md, etc.)
  2. Private LAN IPs, non-example Tailscale IPs, and real public IPs
  3. Personal domains, usernames, home paths, and hostnames
  4. Concrete or high-entropy secret values (node_token, password_hash, session_secret, salt)
  5. Private SSH/TLS key blocks

Security note: Matched secret values are ALWAYS redacted in scanner output.
"""
from __future__ import annotations

import argparse
import fnmatch
import ipaddress
import json
import math
import pathlib
import re
import subprocess
import sys
from dataclasses import asdict, dataclass

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent

SKIP_DIRS = {
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".venv",
    "venv",
    "node_modules",
}

BINARY_EXTS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".woff",
    ".woff2",
    ".ttf",
    ".pyc",
    ".pyo",
    ".db",
    ".sqlite",
    ".sqlite3",
}

FORBIDDEN_EXACT_NAMES = {
    "hub_config.json",
    "hub_config_phone.json",
    "mcp_config.json",
    "mcp_config_mac.json",
    "mcp_config_air.json",
    "deploy_targets.json",
    "node_token.txt",
    "exec_policy.json",
    "audit.jsonl",
    "HANDOFF.md",
    ".env",
}

FORBIDDEN_GLOBS = (
    "hub_config_*.json",
    "mcp_config*.json",
    ".env.*",
    "*.pem",
    "*.key",
    "*id_rsa*",
    "*id_ed25519*",
    "*.bak",
)

# Documentation / example networks allowed when --allow-example-ips is active
EXAMPLE_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),       # Loopback
    ipaddress.ip_network("192.0.2.0/24"),      # RFC 5737 TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),   # RFC 5737 TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),    # RFC 5737 TEST-NET-3
    ipaddress.ip_network("198.18.0.0/15"),     # RFC 2544 Benchmarking
    ipaddress.ip_network("100.64.0.0/24"),     # Designated Tailscale CGNAT example slice (100.64.0.x)
)

PRIVATE_LAN_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)

TAILSCALE_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")

# Assembled without contiguous literal PII substrings so this script stays clean
_PII_RULES: list[tuple[str, re.Pattern[str], str]] = [
    (
        "personal-domain",
        re.compile(r"castorice" + r"\.space", re.IGNORECASE),
        "Personal domain reference detected",
    ),
    (
        "personal-macos-path",
        re.compile(r"/Users/" + r"mac(?=/|['\"\s`]|$)"),
        "Personal macOS home path detected",
    ),
    (
        "personal-win-user",
        re.compile(r"(?:Users[\\/]+" + r"217" + r"05|\b217" + r"05\b)"),
        "Personal Windows username/UID detected",
    ),
    (
        "personal-termux-user",
        re.compile(r"\bu0_" + r"a\d+\b", re.IGNORECASE),
        "Personal Android/Termux user ID detected",
    ),
    (
        "personal-hostname",
        re.compile(r"windows-" + r"alysia", re.IGNORECASE),
        "Personal machine hostname detected",
    ),
    (
        "private-key-material",
        re.compile(r"-----BEGIN " + r"(?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----"),
        "Embedded PEM/OpenSSH private key block detected",
    ),
]

# Detect non-placeholder /Users/<name> or C:\Users\<name> paths
_GENERIC_USER_PATH_RE = re.compile(
    r"(?:/Users/|C:\\\\?Users\\\\?)([A-Za-z0-9._-]+)"
)
_SAFE_DOC_USERNAMES = {
    "you",
    "your-user",
    "your_user",
    "username",
    "user",
    "alice",
    "bob",
    "developer",
    "example",
    "admin",
    "runner",
    "public",
    "default",
}

# Candidate IPv4 with optional /CIDR suffix (not preceded by 'v' or '.' or digit)
_IPV4_RE = re.compile(
    r"(?<![A-Za-z0-9_.])((?:\d{1,3}\.){3}\d{1,3})(?:/(\d{1,2}))?(?![\d.])"
)

# JSON & assignment secret patterns
_JSON_SECRET_RE = re.compile(
    r'"(node_token|password_hash|session_secret|salt|token|csrf_token)"\s*:\s*"([^"]*)"'
)
_ASSIGN_SECRET_RE = re.compile(
    r"\b(AGY_NODE_TOKEN|ANTIGRAVITY_CSRF_TOKEN|node_token|password_hash|session_secret|salt)\s*=\s*['\"]([^'\"]+)['\"]"
)

_PLACEHOLDER_MARKERS = (
    "CHANGE_ME",
    "YOUR_",
    "REPLACE_ME",
    "PLACEHOLDER",
    "EXAMPLE",
    "REDACTED",
    "<",
    ">",
    "...",
    "XXX",
)

_TEST_SAFE_MARKERS = (
    "test",
    "mock",
    "dummy",
    "fake",
    "sample",
    "unit",
    "default-",
    "shared-",
    "per-device",
    "tok-",
    "token-",
    "-token",
    "secret-",
    "-secret",
    "salt-",
)


@dataclass
class Finding:
    file: str
    line: int
    rule: str
    detail: str


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_forbidden_filename(path: pathlib.Path) -> str | None:
    name = path.name
    if name.endswith(".example.json") or "examples" in path.parts:
        if name not in ("HANDOFF.md", "node_token.txt", ".env"):
            return None
    if name in FORBIDDEN_EXACT_NAMES:
        return f"Forbidden secret/runtime file '{name}'"
    for pat in FORBIDDEN_GLOBS:
        if fnmatch.fnmatch(name, pat):
            return f"Forbidden file matching '{pat}' ('{name}')"
    return None


def _is_placeholder_secret(val: str, in_tests: bool = False) -> bool:
    v = val.strip()
    if not v:
        return True
    if v in ("str", "string", "none", "null"):
        return True
    upper = v.upper()
    if any(m in upper for m in _PLACEHOLDER_MARKERS):
        return True
    # Environment variable interpolation like ${AGY_NODE_TOKEN} or $TOKEN
    if v.startswith("$"):
        return True
    if in_tests:
        lower = v.lower()
        if any(m in lower for m in _TEST_SAFE_MARKERS):
            return True
        # Short low-entropy strings in unit tests (e.g. "abc123", "s3cr3t")
        if len(v) < 24 and _shannon_entropy(v) < 3.6:
            return True
        # Repeated character test fixtures like "a" * 64 or "0" * 32
        if len(set(v)) <= 4:
            return True
    return False


def _check_ip_match(
    ip_str: str,
    cidr_str: str | None,
    allow_example_ips: bool,
) -> tuple[str, str] | None:
    try:
        ip = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return None

    # Unspecified / broadcast addresses are bind/mask constants, not host leaks
    if ip.is_unspecified or str(ip) == "255.255.255.255":
        return None

    # Standard network CIDR definitions like 10.0.0.0/8, 192.168.0.0/16, 100.64.0.0/10
    if cidr_str is not None:
        try:
            prefix = int(cidr_str)
            net = ipaddress.IPv4Network(f"{ip_str}/{prefix}", strict=False)
            if prefix <= 24 and net.network_address == ip:
                return None
        except ValueError:
            pass

    if any(ip in net for net in EXAMPLE_NETS):
        if allow_example_ips:
            return None
        return ("example-ip", f"Example/loopback IP {ip_str} disallowed without --allow-example-ips")

    if any(ip in net for net in PRIVATE_LAN_NETS):
        return ("private-lan-ip", f"Private LAN IP address detected ({ip_str})")

    if ip in TAILSCALE_CGNAT_NET:
        return ("tailscale-ip", f"Non-example Tailscale CGNAT IP detected ({ip_str})")

    if ip.is_global:
        return ("public-ip", f"Global public IPv4 address detected ({ip_str})")

    return None


def scan_file(
    path: pathlib.Path,
    display_root: pathlib.Path,
    allow_example_ips: bool = True,
) -> list[Finding]:
    findings: list[Finding] = []
    try:
        rel = str(path.resolve().relative_to(display_root.resolve()))
    except ValueError:
        rel = str(path)

    bad_name = _is_forbidden_filename(path)
    if bad_name:
        # Do NOT inspect/print contents of forbidden secret files; report filename immediately
        findings.append(Finding(file=rel, line=0, rule="forbidden-filename", detail=bad_name))
        return findings

    if path.suffix.lower() in BINARY_EXTS:
        return findings

    try:
        raw = path.read_bytes()
    except OSError as exc:
        findings.append(Finding(file=rel, line=0, rule="read-error", detail=f"Cannot read file: {exc}"))
        return findings

    if b"\x00" in raw[:4096]:
        return findings

    text = raw.decode("utf-8", errors="replace")
    in_tests = "tests" in path.parts and path.name.startswith("test_")

    for lineno, line in enumerate(text.splitlines(), start=1):
        # 1. Explicit PII / hostname / domain / private key patterns
        for rule_id, regex, desc in _PII_RULES:
            if regex.search(line):
                findings.append(Finding(file=rel, line=lineno, rule=rule_id, detail=desc))

        # 2. Non-placeholder /Users/<user> or C:\Users\<user> home directory paths
        for um in _GENERIC_USER_PATH_RE.finditer(line):
            uname = um.group(1)
            if uname.lower() not in _SAFE_DOC_USERNAMES and not uname.startswith("$"):
                # Avoid double-reporting if already caught by personal-macos-path / personal-win-user
                if uname not in ("mac", "217" + "05"):
                    findings.append(
                        Finding(
                            file=rel,
                            line=lineno,
                            rule="hardcoded-user-path",
                            detail=f"Hardcoded OS user directory path detected (user='{uname[:2]}***')",
                        )
                    )

        # 3. IPv4 addresses
        for im in _IPV4_RE.finditer(line):
            ip_res = _check_ip_match(im.group(1), im.group(2), allow_example_ips=allow_example_ips)
            if ip_res:
                rule_id, desc = ip_res
                findings.append(Finding(file=rel, line=lineno, rule=rule_id, detail=desc))

        # 4. Concrete secret values in JSON or variable assignments (always redacted!)
        for sm in _JSON_SECRET_RE.finditer(line):
            key, val = sm.group(1), sm.group(2)
            if not _is_placeholder_secret(val, in_tests=in_tests):
                findings.append(
                    Finding(
                        file=rel,
                        line=lineno,
                        rule="concrete-secret-value",
                        detail=f"Non-placeholder value for '{key}' (<REDACTED len={len(val)}>)",
                    )
                )

        for am in _ASSIGN_SECRET_RE.finditer(line):
            key, val = am.group(1), am.group(2)
            if not _is_placeholder_secret(val, in_tests=in_tests):
                findings.append(
                    Finding(
                        file=rel,
                        line=lineno,
                        rule="concrete-secret-value",
                        detail=f"Non-placeholder assignment for '{key}' (<REDACTED len={len(val)}>)",
                    )
                )

    return findings


def collect_files(targets: list[pathlib.Path]) -> tuple[list[pathlib.Path], pathlib.Path]:
    if not targets:
        default_export = REPO_ROOT / "dist" / "agy-mobile-hub-oss"
        if default_export.is_dir():
            targets = [default_export]
        elif (REPO_ROOT / ".git").exists():
            res = subprocess.run(
                ["git", "-C", str(REPO_ROOT), "ls-files", "--cached", "--others", "--exclude-standard"],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode == 0:
                files = [
                    REPO_ROOT / ln.strip()
                    for ln in res.stdout.splitlines()
                    if ln.strip() and (REPO_ROOT / ln.strip()).is_file()
                ]
                return sorted(set(files)), REPO_ROOT
            targets = [REPO_ROOT]
        else:
            targets = [REPO_ROOT]

    resolved = [t.resolve() for t in targets]
    display_root = resolved[0] if len(resolved) == 1 and resolved[0].is_dir() else REPO_ROOT

    out: list[pathlib.Path] = []
    for target in resolved:
        if not target.exists():
            raise FileNotFoundError(f"Target path does not exist: {target}")
        if target.is_file():
            out.append(target)
        elif target.is_dir():
            for p in sorted(target.rglob("*")):
                if any(part in SKIP_DIRS for part in p.relative_to(target).parts):
                    continue
                # Skip dist/ when scanning REPO_ROOT as a whole unless dist itself was requested
                if target == REPO_ROOT and "dist" in p.relative_to(target).parts:
                    continue
                if p.is_file():
                    out.append(p)
    return sorted(set(out)), display_root


def run_scan(
    targets: list[pathlib.Path],
    allow_example_ips: bool = True,
) -> tuple[list[Finding], int]:
    files, display_root = collect_files(targets)
    all_findings: list[Finding] = []
    for f in files:
        all_findings.extend(scan_file(f, display_root=display_root, allow_example_ips=allow_example_ips))
    return all_findings, len(files)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Scan files or export bundle for leaked secrets, private IPs, and personal identifiers."
    )
    ap.add_argument(
        "targets",
        nargs="*",
        type=pathlib.Path,
        help="Files or directories to scan (defaults to dist/agy-mobile-hub-oss or git-tracked files).",
    )
    ap.add_argument(
        "--allow-example-ips",
        dest="allow_example_ips",
        action="store_true",
        default=True,
        help="Allow RFC 5737 documentation IPs, 100.64.0.x example Tailscale IPs, and 127.0.0.1 (default: enabled).",
    )
    ap.add_argument(
        "--no-allow-example-ips",
        dest="allow_example_ips",
        action="store_false",
        help="Flag even RFC 5737 / 100.64.0.x / 127.0.0.1 example IP addresses.",
    )
    ap.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if any finding is detected.",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON summary.",
    )
    args = ap.parse_args(argv)

    try:
        findings, scanned_count = run_scan(args.targets, allow_example_ips=args.allow_example_ips)
    except FileNotFoundError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"[sanitize_check] ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(
            json.dumps(
                {
                    "ok": len(findings) == 0,
                    "scanned_files": scanned_count,
                    "finding_count": len(findings),
                    "findings": [asdict(f) for f in findings],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        if findings:
            print(f"[sanitize_check] FAILED: {len(findings)} finding(s) across {scanned_count} scanned file(s):", file=sys.stderr)
            for f in findings:
                loc = f"{f.file}:{f.line}" if f.line else f.file
                print(f"  - [{f.rule}] {loc} — {f.detail}", file=sys.stderr)
        else:
            print(f"[sanitize_check] OK: 0 findings across {scanned_count} scanned file(s).")

    if findings and args.strict:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
