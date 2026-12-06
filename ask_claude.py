#!/usr/bin/env python3
"""
Call Claude Code CLI locally or remotely on win / mac / air from Antigravity or any shell.
Usage:
  python3 ask_claude.py <local|win|mac|air> "<prompt>" [--cwd <dir>]
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import pathlib
import platform
import shutil
import subprocess
import sys


def find_local_claude() -> str:
    found = shutil.which("claude")
    if found:
        return found
    home = pathlib.Path.home()
    candidates = [
        home / ".local" / "bin" / ("claude.exe" if platform.system() == "Windows" else "claude"),
        pathlib.Path("/usr/local/bin/claude"),
        pathlib.Path("/opt/homebrew/bin/claude"),
    ]
    for c in candidates:
        if c.exists():
            return str(c)
    # Search Claude Desktop bundled claude-code binary
    if platform.system() == "Darwin":
        base = home / "Library" / "Application Support" / "Claude" / "claude-code"
        if base.exists():
            bins = sorted(base.rglob("claude"), reverse=True)
            for b in bins:
                if b.is_file() and os.access(b, os.X_OK):
                    return str(b)
    elif platform.system() == "Windows":
        local_app = pathlib.Path(os.environ.get("LOCALAPPDATA", ""))
        for pkg in local_app.glob("Packages/Claude_*"):
            bins = sorted((pkg / "LocalCache/Roaming/Claude/claude-code").rglob("claude.exe"), reverse=True)
            if bins:
                return str(bins[0])
        share = home / ".local" / "share" / "claude"
        if share.exists():
            bins = sorted(share.rglob("claude.exe"), reverse=True)
            if bins:
                return str(bins[0])
    raise FileNotFoundError("Claude CLI binary not found on this machine.")


def run_local(prompt: str, cwd: str | None) -> int:
    claude_bin = find_local_claude()
    cmd = [claude_bin, "-p", prompt]
    res = subprocess.run(cmd, cwd=cwd or None, stdin=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace")
    return res.returncode


def run_remote_unix(aliases: list[str], prompt: str, cwd: str | None) -> int:
    b64_prompt = base64.b64encode(prompt.encode("utf-8")).decode("ascii")
    cd_line = f"cd {json.dumps(cwd)}" if cwd else ""
    sh_script = f"""set -e
PROMPT=$(printf '%s' '{b64_prompt}' | base64 -d)
CLAUDE_BIN=""
for p in "$HOME/.local/bin/claude" /usr/local/bin/claude /opt/homebrew/bin/claude; do
  [ -x "$p" ] && CLAUDE_BIN="$p" && break
done
if [ -z "$CLAUDE_BIN" ]; then
  CLAUDE_BIN=$(find "$HOME/Library/Application Support/Claude/claude-code" -name claude -type f -perm +111 2>/dev/null | sort -r | head -n 1)
fi
if [ -z "$CLAUDE_BIN" ]; then
  echo "ERROR: claude CLI not found on remote Mac" >&2
  exit 127
fi
{cd_line}
"$CLAUDE_BIN" -p "$PROMPT" < /dev/null
"""
    for alias in aliases:
        res = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", alias, "tr -d '\\r' | sh -s"],
            input=sh_script,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if res.returncode != 255:
            return res.returncode
    print(f"ERROR: Could not reach {aliases}", file=sys.stderr)
    return 1


def run_remote_windows(aliases: list[str], prompt: str, cwd: str | None) -> int:
    b64_prompt = base64.b64encode(prompt.encode("utf-8")).decode("ascii")
    cd_line = f"Set-Location '{cwd.replace(chr(39), chr(39) * 2)}'; " if cwd else ""
    ps = (
        f"$p = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64_prompt}')); "
        f"$bin = (Get-Command claude -ErrorAction SilentlyContinue).Source; "
        f"if (-not $bin) {{ $bin = (Get-ChildItem \"$env:USERPROFILE\\.local\\bin\\claude.exe\",\"$env:LOCALAPPDATA\\Packages\\Claude_*\\LocalCache\\Roaming\\Claude\\claude-code\\*\\claude.exe\" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1).FullName }}; "
        f"if (-not $bin) {{ Write-Error 'claude CLI not found on Windows'; exit 127 }}; "
        f"{cd_line}& $bin -p $p"
    )
    enc = base64.b64encode(ps.encode("utf-16le")).decode("ascii")
    for alias in aliases:
        res = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", alias, f"powershell -NoProfile -EncodedCommand {enc}"],
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if res.returncode != 255:
            return res.returncode
    print(f"ERROR: Could not reach {aliases}", file=sys.stderr)
    return 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Call Claude Code CLI locally or on win/mac/air.")
    ap.add_argument("target", choices=["local", "win", "mac", "air"])
    ap.add_argument("prompt", help="Prompt text for Claude")
    ap.add_argument("--cwd", default=None, help="Optional working directory")
    args = ap.parse_args()

    if args.target == "local":
        return run_local(args.prompt, args.cwd)
    if args.target == "win":
        return run_local(args.prompt, args.cwd) if platform.system() == "Windows" else run_remote_windows(["win", "win-ts"], args.prompt, args.cwd)
    if args.target == "mac":
        return run_remote_unix(["mac", "mac-ts"], args.prompt, args.cwd)
    if args.target == "air":
        return run_remote_unix(["air", "air-ts"], args.prompt, args.cwd)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
