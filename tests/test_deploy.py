import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import deploy


def _write_text(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def _read_text(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def make_project(root, bad_syntax=False):
    for rel in deploy.PY_FILES:
        _write_text(os.path.join(root, rel), "x = 1\n")
    if bad_syntax:
        _write_text(os.path.join(root, "node_agent.py"), "def (:\n")
    for f in ("index.html", "sw.js", "icon.svg"):
        _write_text(os.path.join(root, "static", f), "x")
    _write_text(os.path.join(root, "static", "manifest.json"), "{}")
    _write_text(os.path.join(root, "hub_config_phone.json"), '{"token":"s"}')


def write_cfg(path, home):
    cfg = {
        "targets": {
            "mac": {
                "kind": "local",
                "health_url": "",
                "files": [["node_agent.py", home + "/sidecar/watcher.py"]],
                "config_files": [["hub_config_phone.json", home + "/hub_config.json"]],
            }
        }
    }
    _write_text(path, json.dumps(cfg))


def run_main(args):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = deploy.main(args)
    return rc, buf.getvalue()


class TestDeploy(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.td.name, "proj")
        self.home = os.path.join(self.td.name, "home")
        os.makedirs(self.root)
        os.makedirs(self.home)
        make_project(self.root)
        self.cfg = os.path.join(self.td.name, "t.json")
        write_cfg(self.cfg, self.home)
        self.common = ["--base-dir", self.root, "--config", self.cfg, "--target", "mac"]

    def tearDown(self):
        self.td.cleanup()

    def test_preflight_abort(self):
        make_project(self.root, bad_syntax=True)
        rc, out = run_main(self.common + ["--deploy"])
        self.assertEqual(rc, 2)
        self.assertIn("PREFLIGHT FAIL", out)
        self.assertFalse(os.path.exists(self.home + "/sidecar/watcher.py"))

    def test_dry_run_no_mutation(self):
        dst = self.home + "/sidecar/watcher.py"
        _write_text(dst, "old")
        rc, out = run_main(self.common + ["--dry-run", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(_read_text(dst), "old")
        self.assertFalse(os.path.exists(dst + ".bak"))
        self.assertEqual(json.loads(out)["targets"][0]["files"][0]["action"], "would-sync")

    def test_local_deploy_backup_and_secrets(self):
        dst = self.home + "/sidecar/watcher.py"
        _write_text(dst, "old")
        secret = self.home + "/hub_config.json"
        _write_text(secret, "keep")
        rc, _ = run_main(self.common + ["--deploy"])
        self.assertEqual(rc, 0)
        self.assertEqual(_read_text(dst), "x = 1\n")
        self.assertEqual(_read_text(dst + ".bak"), "old")
        self.assertEqual(_read_text(secret), "keep")
        rc, _ = run_main(self.common + ["--deploy", "--sync-config"])
        self.assertEqual(rc, 0)
        self.assertEqual(_read_text(secret), '{"token":"s"}')
        self.assertEqual(os.stat(secret).st_mode & 0o777, 0o600)

    def test_idempotent_check(self):
        run_main(self.common + ["--deploy"])
        rc, out = run_main(self.common + ["--check", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["targets"][0]["status"], "OK")

    def test_ssh_fallback_chain(self):
        calls = []

        def fake(cmd, timeout, input_bytes=None):
            calls.append(cmd[-2])
            return mock.Mock(returncode=255 if cmd[-2] == "win" else 0, stdout=b"")

        with mock.patch.object(deploy, "run", fake):
            host, _ = deploy.pick_host(["win", "win-ts"], 1)
        self.assertEqual(host, "win-ts")
        self.assertEqual(calls, ["win", "win-ts"])

    def test_offline_skipped(self):
        cfg = {"targets": {"air": {"kind": "ssh", "hosts": ["air", "air-ts"]}}}
        _write_text(self.cfg, json.dumps(cfg))
        with mock.patch("subprocess.run", side_effect=OSError("down")):
            rc, out = run_main(["--base-dir", self.root, "--config", self.cfg,
                                "--target", "air", "--check", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["targets"][0]["status"], "SKIPPED/OFFLINE")

    def test_json_format(self):
        rc, out = run_main(self.common + ["--check", "--json"])
        self.assertEqual(rc, 0)
        d = json.loads(out)
        self.assertEqual(set(d), {"mode", "ok", "preflight", "targets"})
        self.assertEqual(d["targets"][0]["status"], "DRIFT")

    def test_remote_deploy_via_mock(self):
        cfg = {
            "targets": {
                "phone": {
                    "kind": "ssh",
                    "os": "posix",
                    "hosts": ["phone"],
                    "files": [["hub_server.py", "~/h/hub_server.py"]],
                    "dirs": [],
                }
            }
        }
        _write_text(self.cfg, json.dumps(cfg))
        seen = []

        def fake(cmd, timeout, input_bytes=None):
            seen.append((cmd[-1], input_bytes))
            return mock.Mock(returncode=0, stdout=b"")

        with mock.patch.object(deploy, "run", fake):
            rc, out = run_main(["--base-dir", self.root, "--config", self.cfg,
                                "--target", "phone", "--deploy", "--json"])
        self.assertEqual(rc, 0)
        self.assertTrue(any(c and ".bak" in c and i == b"x = 1\n" for c, i in seen))


if __name__ == "__main__":
    unittest.main()
