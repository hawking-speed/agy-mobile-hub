#!/usr/bin/env python3
"""
Unified cross-device Antigravity Agent Bus dispatcher.
Usage:
  python3 send.py <win|mac|air> "<prompt>"
  python3 send.py <win|mac|air> --conv <conversation_id> "<prompt>"
"""
import argparse
import base64
import datetime
import json
import os
import socket
import subprocess
import sys
import time

TARGETS = {
    "win": {
        "aliases": ["win", "win-ts"],
        "os": "windows",
        "inbox_base": r"$env:USERPROFILE\.agent-inbox",
    },
    "mac": {
        "aliases": ["mac", "mac-ts"],
        "os": "unix",
        "inbox_base": "~/.agent-inbox",
    },
    "air": {
        "aliases": ["air", "air-ts"],
        "os": "unix",
        "inbox_base": "~/.agent-inbox",
    },
}


def dispatch_unix(alias: str, name: str, b64: str) -> tuple[bool, str]:
    remote_sh = f"""set -e
mkdir -p ~/.agent-inbox/pending ~/.agent-inbox/done ~/.agent-inbox/failed
echo '{b64}' | base64 -d > ~/.agent-inbox/{name}.tmp
mv ~/.agent-inbox/{name}.tmp ~/.agent-inbox/pending/{name}
sleep 2
cat ~/.agent-inbox/done/{name} 2>/dev/null || cat ~/.agent-inbox/failed/{name} 2>/dev/null || echo "QUEUED:{name}"
"""
    res = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", alias, "tr -d '\\r' | sh -s"],
        input=remote_sh,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    return res.returncode == 0, (res.stdout + res.stderr).strip()


def dispatch_windows(alias: str, name: str, b64: str) -> tuple[bool, str]:
    ps = (
        f"$base = Join-Path $env:USERPROFILE '.agent-inbox'; "
        f"New-Item -ItemType Directory -Force -Path \"$base\\pending\",\"$base\\done\",\"$base\\failed\" | Out-Null; "
        f"$bytes = [Convert]::FromBase64String('{b64}'); "
        f"[IO.File]::WriteAllBytes(\"$base\\{name}.tmp\", $bytes); "
        f"Move-Item -Force \"$base\\{name}.tmp\" \"$base\\pending\\{name}\"; "
        f"Start-Sleep -Seconds 2; "
        f"if (Test-Path \"$base\\done\\{name}\") {{ Get-Content -Raw \"$base\\done\\{name}\" }} "
        f"elseif (Test-Path \"$base\\failed\\{name}\") {{ Get-Content -Raw \"$base\\failed\\{name}\" }} "
        f"else {{ 'QUEUED:{name}' }}"
    )
    enc = base64.b64encode(ps.encode("utf-16le")).decode("ascii")
    res = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", alias, f"powershell -NoProfile -EncodedCommand {enc}"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    return res.returncode == 0, (res.stdout + res.stderr).strip()


def main() -> int:
    ap = argparse.ArgumentParser(description="Send a task into another device's Antigravity App inbox.")
    ap.add_argument("target", choices=["win", "mac", "air"], help="Target machine alias")
    ap.add_argument("prompt", help="Prompt text to send")
    ap.add_argument("--conv", default="", help="Existing conversation ID (uses send-message instead of new-conversation)")
    args = ap.parse_args()

    payload = {
        "mode": "send-message" if args.conv else "new-conversation",
        "source": socket.gethostname(),
        "prompt": args.prompt,
    }
    if args.conv:
        payload["conversation_id"] = args.conv

    b64 = base64.b64encode(json.dumps(payload, ensure_ascii=False).encode("utf-8")).decode("ascii")
    name = f"{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}-{os.getpid()}.json"
    info = TARGETS[args.target]

    last_err = ""
    for alias in info["aliases"]:
        ok, out = dispatch_windows(alias, name, b64) if info["os"] == "windows" else dispatch_unix(alias, name, b64)
        if ok:
            print(f"[via {alias}]")
            print(out)
            return 0
        last_err = f"{alias}: {out}"
    print(f"ERROR: Could not reach {args.target} ({last_err})", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
