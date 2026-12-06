#!/usr/bin/env python3
"""
Open-Source Release Exporter for agy-mobile-hub.

Builds a clean, GitHub-ready distribution directory (default: dist/agy-mobile-hub-oss/)
containing ONLY curated open-source files, automatically excluding all live runtime
configs, tokens, private handoff notes, caches, and backups, and then runs
`scripts/sanitize_check.py --allow-example-ips --strict` against the exported tree.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
DEFAULT_OUT = REPO_ROOT / "dist" / "agy-mobile-hub-oss"

# Curated files and directories included in the open-source release
CURATED_FILES = (
    "node_agent.py",
    "hub_server.py",
    "agy_hub_mcp.py",
    "ask_claude.py",
    "deploy.py",
    "deploy_targets.example.json",
    ".gitignore",
    "LICENSE",
    "README.md",
)

CURATED_DIRS = (
    "agent-bus",
    "static",
    "examples",
    "docs",
    "scripts",
    "tests",
)

EXCLUDED_NAMES = {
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
    ".DS_Store",
    "Thumbs.db",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
}

EXCLUDED_GLOBS = (
    "hub_config*.json",
    "mcp_config*.json",
    ".env",
    ".env.*",
    "*.pyc",
    "*.pyo",
    "*.bak",
    "*.tmp",
    "*.log",
    "*.pem",
    "*.key",
)


def should_skip(rel_path: pathlib.Path) -> bool:
    name = rel_path.name
    for part in rel_path.parts:
        if part in EXCLUDED_NAMES:
            return True
    # Always allow explicit *.example.json templates
    if name.endswith(".example.json"):
        return False
    for pat in EXCLUDED_GLOBS:
        if fnmatch.fnmatch(name, pat):
            return True
    return False


def _validate_out_dir(out_dir: pathlib.Path) -> pathlib.Path:
    resolved = out_dir.resolve()
    if resolved == pathlib.Path("/") or resolved == REPO_ROOT.resolve() or resolved == pathlib.Path.home().resolve():
        raise ValueError(f"Refusing to overwrite unsafe output directory: {resolved}")
    if REPO_ROOT.resolve() in resolved.parents and resolved.parent == REPO_ROOT.resolve():
        # Direct subdirectory like REPO_ROOT/static is forbidden unless under dist/ or custom non-source dir
        if resolved.name in set(CURATED_DIRS) | {".git"}:
            raise ValueError(f"Refusing to export over repository directory: {resolved}")
    return resolved


def _copy_file(src: pathlib.Path, dst: pathlib.Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    if src.suffix == ".py" and src.read_bytes()[:2] == b"#!":
        mode = dst.stat().st_mode
        dst.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def export_bundle(
    out_dir: pathlib.Path,
    allow_missing_optional: bool = False,
) -> tuple[list[str], list[str]]:
    target = _validate_out_dir(out_dir)
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True, exist_ok=True)

    copied: list[str] = []
    missing: list[str] = []

    for fname in CURATED_FILES:
        src = REPO_ROOT / fname
        rel = pathlib.Path(fname)
        if should_skip(rel):
            continue
        if not src.is_file():
            missing.append(fname)
            continue
        _copy_file(src, target / fname)
        copied.append(fname)

    for dname in CURATED_DIRS:
        src_dir = REPO_ROOT / dname
        if not src_dir.is_dir():
            missing.append(f"{dname}/")
            continue
        for item in sorted(src_dir.rglob("*")):
            rel = item.relative_to(REPO_ROOT)
            if should_skip(rel):
                continue
            if item.is_file():
                _copy_file(item, target / rel)
                copied.append(str(rel))

    if missing and not allow_missing_optional:
        raise FileNotFoundError(
            f"Missing curated release item(s): {', '.join(missing)} "
            "(pass --allow-missing if exporting a partial worktree)"
        )

    return copied, missing


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Export a sanitized, GitHub-ready open-source bundle of agy-mobile-hub."
    )
    ap.add_argument(
        "--out",
        type=pathlib.Path,
        default=DEFAULT_OUT,
        help=f"Destination directory for the OSS bundle (default: {DEFAULT_OUT}).",
    )
    ap.add_argument(
        "--allow-missing",
        action="store_true",
        help="Proceed even if optional curated items (e.g. deploy.py or tests/) are not present yet.",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="Print JSON summary.",
    )
    args = ap.parse_args(argv)

    try:
        copied, missing = export_bundle(args.out, allow_missing_optional=args.allow_missing)
    except Exception as exc:
        if args.json:
            print(json.dumps({"ok": False, "stage": "export", "error": str(exc)}, indent=2))
        else:
            print(f"[export_oss] ERROR during export: {exc}", file=sys.stderr)
        return 1

    target = args.out.resolve()
    checker = SCRIPT_DIR / "sanitize_check.py"
    cmd = [sys.executable, str(checker), "--allow-example-ips", "--strict"]
    if args.json:
        cmd.append("--json")
    cmd.append(str(target))

    res = subprocess.run(cmd, capture_output=True, text=True, check=False)

    if res.returncode != 0:
        if args.json:
            try:
                scan_report = json.loads(res.stdout)
            except Exception:
                scan_report = {"raw": (res.stdout + res.stderr).strip()}
            print(
                json.dumps(
                    {
                        "ok": False,
                        "stage": "sanitize_check",
                        "out_dir": str(target),
                        "copied_count": len(copied),
                        "missing": missing,
                        "scan": scan_report,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            print(
                f"\n[export_oss] ABORTED: Sanitization check detected leaks in exported bundle ({target})!",
                file=sys.stderr,
            )
            if res.stderr:
                sys.stderr.write(res.stderr)
            if res.stdout:
                sys.stderr.write(res.stdout)
            print(
                "[export_oss] Do NOT publish this bundle until all flagged items are resolved.",
                file=sys.stderr,
            )
        return 1

    if args.json:
        print(
            json.dumps(
                {
                    "ok": True,
                    "out_dir": str(target),
                    "copied_count": len(copied),
                    "missing": missing,
                    "files": copied,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(f"[export_oss] Exported {len(copied)} curated file(s) -> {target}")
        if missing:
            print(f"[export_oss] Note: skipped missing item(s): {', '.join(missing)}")
        if res.stdout.strip():
            print(res.stdout.strip())
        print("[export_oss] SUCCESS: Bundle passed strict sanitization check and is GitHub-ready.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
