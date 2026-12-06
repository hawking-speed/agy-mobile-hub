#!/usr/bin/env python3
"""Idempotent, zero-dependency multi-device deploy & drift-check CLI.

  deploy.py --check [--target mac,win,phone,air|all]
  deploy.py --dry-run
  deploy.py --deploy [--restart] [--sync-config]

Secrets (hub_config.json, mcp_config.json, node_token.txt ...) are only touched
with --sync-config. Reachability uses SSH host aliases only.
"""
import argparse, ast, copy, hashlib, json, os, shlex, subprocess, sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
HOME = os.path.expanduser("~")
ALL_TARGETS = ["mac", "win", "phone", "air"]
PY_FILES = ["node_agent.py", "hub_server.py", "agy_hub_mcp.py", "ask_claude.py", "agent-bus/send.py"]
STATIC_REQUIRED = ["static/index.html", "static/sw.js", "static/icon.svg"]
SECRET_NAMES = {"hub_config.json", "mcp_config.json", "node_token.txt"}

SIDECAR = "~/.gemini/config/sidecars/cross-device-inbox/watcher.py"
BUS_FILES = [["agy_hub_mcp.py", "~/.agent-bus/agy_hub_mcp.py"],
             ["ask_claude.py", "~/.agent-bus/ask_claude.py"],
             ["agent-bus/send.py", "~/.agent-bus/send.py"]]

DEFAULT_CONFIG = {
    "ssh_timeout": 6,
    "targets": {
        "mac": {"kind": "local", "files": [["node_agent.py", SIDECAR]] + BUS_FILES, "dirs": [],
                "config_files": [], "restart": "", "health_url": "http://127.0.0.1:18765/api/info"},
        "win": {"kind": "ssh", "os": "windows", "hosts": ["win", "win-ts"],
                "files": [["node_agent.py", "C:/Users/<USER>/.gemini/antigravity/scratch/agy-mobile-hub/node_agent.py"],
                          ["agy_hub_mcp.py", "C:/Users/<USER>/.agent-bus/agy_hub_mcp.py"],
                          ["ask_claude.py", "C:/Users/<USER>/.agent-bus/ask_claude.py"],
                          ["agent-bus/send.py", "C:/Users/<USER>/.agent-bus/send.py"],
                          ["agent-bus/send-to-mac.ps1", "C:/Users/<USER>/.agent-bus/send-to-mac.ps1"]],
                "dirs": [], "config_files": [], "restart": "", "health_url": "http://127.0.0.1:18765/api/info"},
        "phone": {"kind": "ssh", "os": "posix", "hosts": ["phone", "phone-bak", "phone-ts"],
                  "files": [["hub_server.py", "~/agy-mobile-hub/hub_server.py"]],
                  "dirs": [["static", "~/agy-mobile-hub/static"]],
                  "config_files": [["hub_config_phone.json", "~/agy-mobile-hub/hub_config.json"]],
                  "restart": "", "health_url": "http://127.0.0.1:8890/api/auth/me"},
        "air": {"kind": "ssh", "os": "posix", "hosts": ["air", "air-ts"],
                "files": [["node_agent.py", SIDECAR]] + BUS_FILES, "dirs": [],
                "config_files": [], "restart": "", "health_url": "http://127.0.0.1:18765/api/info"},
    },
}


# ---------- helpers ----------
def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def sha256_file(path):
    try:
        with open(path, "rb") as f:
            return sha256_bytes(f.read())
    except OSError:
        return None


def short(h):
    return h[:12] if h else "(absent)"


def load_config(path=None):
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    path = path or os.path.join(BASE_DIR, "deploy_targets.json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            user = json.load(f)
        cfg["ssh_timeout"] = user.get("ssh_timeout", cfg["ssh_timeout"])
        for name, t in (user.get("targets") or {}).items():
            cfg["targets"].setdefault(name, {}).update(t)
    return cfg


def expand_local(p):
    return os.path.expanduser(p)


def preflight(base):
    errors = []
    for rel in PY_FILES:
        p = os.path.join(base, rel)
        try:
            with open(p, encoding="utf-8") as f:
                ast.parse(f.read(), filename=rel)
        except FileNotFoundError:
            errors.append(f"{rel}: missing")
        except SyntaxError as e:
            errors.append(f"{rel}: syntax error line {e.lineno}: {e.msg}")
    mp = os.path.join(base, "static", "manifest.json")
    try:
        with open(mp, encoding="utf-8") as f:
            json.loads(f.read())
    except FileNotFoundError:
        errors.append("static/manifest.json: missing")
    except ValueError as e:
        errors.append(f"static/manifest.json: invalid JSON: {e}")
    for rel in STATIC_REQUIRED:
        p = os.path.join(base, rel)
        if not os.path.isfile(p) or os.path.getsize(p) == 0:
            errors.append(f"{rel}: missing or empty")
    return errors


def plan_files(base, tcfg, sync_config):
    """Return list of (src_abs, dst, is_secret)."""
    items = []
    for src, dst in tcfg.get("files", []):
        items.append((os.path.join(base, src), dst, False))
    for src, dst in tcfg.get("dirs", []):
        d = os.path.join(base, src)
        if os.path.isdir(d):
            for fn in sorted(os.listdir(d)):
                if os.path.isfile(os.path.join(d, fn)):
                    items.append((os.path.join(d, fn), dst.rstrip("/") + "/" + fn, False))
    if sync_config:
        for src, dst in tcfg.get("config_files", []):
            items.append((os.path.join(base, src), dst, True))
    return items


def is_secret_dst(dst):
    return os.path.basename(dst) in SECRET_NAMES


# ---------- remote transport ----------
def ssh_cmd(host, remote, timeout):
    return ["ssh", "-o", "BatchMode=yes", "-o", f"ConnectTimeout={timeout}", host, remote]


def run(cmd, timeout, input_bytes=None):
    return subprocess.run(cmd, capture_output=True, timeout=timeout + 20, input=input_bytes)


def pick_host(hosts, timeout):
    errs = []
    for h in hosts:
        try:
            r = run(ssh_cmd(h, "echo ok", timeout), timeout)
            if r.returncode == 0:
                return h, errs
            errs.append(f"{h}: rc={r.returncode}")
        except (subprocess.TimeoutExpired, OSError) as e:
            errs.append(f"{h}: {type(e).__name__}")
    return None, errs


def posix_path(p):
    return '"$HOME/' + p[2:] + '"' if p.startswith("~/") else shlex.quote(p)


def remote_hash(host, osname, path, timeout):
    if osname == "windows":
        ps = f"if(Test-Path '{path}'){{(Get-FileHash -Algorithm SHA256 '{path}').Hash.ToLower()}}"
        cmd = f'powershell -NoProfile -Command "{ps}"'
    else:
        q = posix_path(path)
        cmd = f"f={q}; [ -f \"$f\" ] && {{ sha256sum \"$f\" 2>/dev/null || shasum -a 256 \"$f\"; }} | cut -d' ' -f1"
    r = run(ssh_cmd(host, cmd, timeout), timeout)
    out = r.stdout.decode(errors="replace").strip().split()
    return out[0] if out and len(out[0]) == 64 else None


def remote_put(host, osname, src, dst, timeout, secret):
    with open(src, "rb") as f:
        data = f.read()
    tmp = dst + ".tmp"
    if osname == "windows":
        d = dst.rsplit("/", 1)[0]
        ps = (f"New-Item -ItemType Directory -Force -Path '{d}' | Out-Null; "
              f"if(Test-Path '{dst}'){{Copy-Item -Force '{dst}' '{dst}.bak'}}")
        run(ssh_cmd(host, f'powershell -NoProfile -Command "{ps}"', timeout), timeout)
        r = run(["scp", "-o", "BatchMode=yes", "-o", f"ConnectTimeout={timeout}", src,
                 f"{host}:/{tmp}"], timeout)
        if r.returncode != 0:
            return False, "scp failed"
        r = run(ssh_cmd(host, f"powershell -NoProfile -Command \"Move-Item -Force '{tmp}' '{dst}'\"", timeout), timeout)
        return r.returncode == 0, "ok" if r.returncode == 0 else "move failed"
    mode = "600" if secret else "644"
    q, qt = posix_path(dst), posix_path(tmp)
    cmd = (f"d={q}; mkdir -p \"$(dirname \"$d\")\"; [ -f \"$d\" ] && cp -p \"$d\" \"$d.bak\"; "
           f"cat > {qt} && chmod {mode} {qt} && mv -f {qt} \"$d\"")
    r = run(ssh_cmd(host, cmd, timeout), timeout, input_bytes=data)
    return r.returncode == 0, "ok" if r.returncode == 0 else "write failed"


def remote_health(host, url, timeout):
    cmd = f"curl -s -o /dev/null -m 4 -w '%{{http_code}}' {shlex.quote(url)}"
    try:
        r = run(ssh_cmd(host, cmd, timeout), timeout)
        code = r.stdout.decode(errors="replace").strip().strip("'\"")
        return code if code and code != "000" else "unreachable"
    except (subprocess.TimeoutExpired, OSError):
        return "unreachable"


def local_health(url):
    import urllib.request, urllib.error
    try:
        with urllib.request.urlopen(url, timeout=3) as r:
            return str(r.status)
    except urllib.error.HTTPError as e:
        return str(e.code)  # 401 still means the service is alive
    except Exception:
        return "unreachable"


# ---------- per-target ----------
def local_put(src, dst, secret):
    dst = expand_local(dst)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    if os.path.exists(dst):
        with open(dst, "rb") as f, open(dst + ".bak", "wb") as b:
            b.write(f.read())
        try:
            os.chmod(dst + ".bak", os.stat(dst).st_mode & 0o777)
        except OSError:
            pass
    tmp = dst + ".tmp"
    with open(src, "rb") as f, open(tmp, "wb") as o:
        o.write(f.read())
    os.chmod(tmp, 0o600 if secret else 0o644)
    os.replace(tmp, dst)
    return True, "ok"


def process_target(name, tcfg, base, mode, restart, sync_config, timeout):
    """mode: check | dry-run | deploy"""
    res = {"target": name, "status": "OK", "host": None, "files": [], "restart": None, "health": None}
    local = tcfg.get("kind") == "local"
    osname = tcfg.get("os", "posix")
    host = None
    if not local:
        host, errs = pick_host(tcfg.get("hosts", [name]), timeout)
        if host is None:
            res["status"] = "SKIPPED/OFFLINE"
            res["detail"] = "; ".join(errs)
            return res
        res["host"] = host
    for src, dst, secret in plan_files(base, tcfg, sync_config):
        new = sha256_file(src)
        if is_secret_dst(dst) and not sync_config:
            continue  # defensive: never touch secrets implicitly
        old = sha256_file(expand_local(dst)) if local else remote_hash(host, osname, dst, timeout)
        entry = {"src": os.path.relpath(src, base), "dst": dst, "old": old, "new": new,
                 "drift": old != new, "backup": dst + ".bak" if old else None, "action": "none"}
        if new is None:
            entry["action"] = "error: source missing"
            res["status"] = "FAILED"
        elif old != new:
            if mode == "dry-run":
                entry["action"] = "would-sync"
            elif mode == "deploy":
                try:
                    ok, msg = local_put(src, dst, secret) if local else remote_put(host, osname, src, dst, timeout, secret)
                except (subprocess.TimeoutExpired, OSError) as e:
                    ok, msg = False, type(e).__name__
                entry["action"] = "synced" if ok else f"error: {msg}"
                if not ok:
                    res["status"] = "FAILED"
            else:
                entry["action"] = "drift"
        res["files"].append(entry)
    drift = any(f["drift"] for f in res["files"])
    if mode == "check" and drift and res["status"] == "OK":
        res["status"] = "DRIFT"
    cmd = tcfg.get("restart") or ""
    if restart and mode != "check":
        if not cmd:
            res["restart"] = "no restart command configured"
        elif mode == "dry-run":
            res["restart"] = f"would run: {cmd}"
        elif res["status"] == "FAILED":
            res["restart"] = "skipped (deploy failed)"
        else:
            if local:
                r = subprocess.run(cmd, shell=True, capture_output=True, timeout=60)
            else:
                r = run(ssh_cmd(host, cmd, timeout), timeout)
            res["restart"] = "restarted" if r.returncode == 0 else f"failed rc={r.returncode}"
    url = tcfg.get("health_url")
    if url and mode != "dry-run":
        res["health"] = local_health(url) if local else remote_health(host, url, timeout)
    elif url:
        res["health"] = f"would probe {url}"
    return res


def parse_targets(values):
    names = []
    for v in values or ["all"]:
        names += [x.strip() for x in v.split(",") if x.strip()]
    if "all" in names:
        return list(ALL_TARGETS)
    return list(dict.fromkeys(names))


def main(argv=None):
    ap = argparse.ArgumentParser(description="Multi-device deploy & drift check")
    ap.add_argument("--target", action="append", help="mac|win|phone|air|all (comma-separated or repeated)")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--check", action="store_true", help="read-only drift & health check")
    g.add_argument("--dry-run", action="store_true", help="print plan, change nothing")
    g.add_argument("--deploy", action="store_true", help="perform deployment")
    rg = ap.add_mutually_exclusive_group()
    rg.add_argument("--restart", action="store_true")
    rg.add_argument("--no-restart", action="store_true")
    ap.add_argument("--sync-config", action="store_true", help="also sync secret config files")
    ap.add_argument("--config", help="path to deploy_targets.json")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--base-dir", default=BASE_DIR, help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    mode = "deploy" if a.deploy else "dry-run" if a.dry_run else "check"
    cfg = load_config(a.config)
    names = parse_targets(a.target)
    bad = [n for n in names if n not in cfg["targets"]]
    if bad:
        ap.error(f"unknown target(s): {', '.join(bad)}")
    out = {"mode": mode, "ok": True, "preflight": [], "targets": []}
    if mode in ("deploy", "dry-run"):
        out["preflight"] = preflight(a.base_dir)
        if out["preflight"]:
            out["ok"] = False
            emit(out, a.json)
            return 2
    for n in names:
        r = process_target(n, cfg["targets"][n], a.base_dir, mode, a.restart and not a.no_restart,
                           a.sync_config, cfg["ssh_timeout"])
        out["targets"].append(r)
        if r["status"] == "FAILED":
            out["ok"] = False
    emit(out, a.json)
    return 0 if out["ok"] else 1


def emit(out, as_json):
    if as_json:
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return
    print(f"== mode: {out['mode']} ==")
    for e in out["preflight"]:
        print(f"PREFLIGHT FAIL: {e}")
    if out["preflight"]:
        print("Aborted.")
    for t in out["targets"]:
        print(f"[{t['target']}] {t['status']}" + (f" via {t['host']}" if t["host"] else "")
              + (f" ({t['detail']})" if t.get("detail") else ""))
        for f in t["files"]:
            print(f"  {f['action']:<12} {f['src']} -> {f['dst']}  {short(f['old'])} -> {short(f['new'])}"
                  + (f"  backup={f['backup']}" if f["backup"] and f["drift"] else ""))
        if t["restart"]:
            print(f"  restart: {t['restart']}")
        if t["health"]:
            print(f"  health: {t['health']}")


if __name__ == "__main__":
    sys.exit(main())
