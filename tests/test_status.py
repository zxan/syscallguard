#!/usr/bin/env python3
"""`up.sh status` scope checks, driven against a fixture instead of a live guard.

The regression these exist for: the watcher re-captured a recreated agent cgroup
correctly, and status still reported SCOPE STALE and exited 1, because it compared
the live inode against the one in the guard's STARTUP log line. It now compares
against scope.json, which the guard republishes on every re-capture.

Unprivileged: SG_LOG points at a temp dir, pgrep and sudo are stubbed on PATH, and
the "cgroup" is an ordinary directory. No BPF, no root.
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UP_SH = os.path.join(REPO, "demo", "up.sh")

spec = importlib.util.spec_from_file_location("watch", os.path.join(REPO, "guard", "watch.py"))
watch = importlib.util.module_from_spec(spec)
sys.modules["watch"] = watch
spec.loader.exec_module(watch)


class StatusScopeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.log = os.path.join(self.tmp, "log")
        self.bin = os.path.join(self.tmp, "bin")
        self.cgroup = os.path.join(self.tmp, "sg-agent.slice")
        os.makedirs(self.log)
        os.makedirs(self.bin)
        os.makedirs(self.cgroup)
        # status treats a ready guard as the authority on the hooks being live. The
        # `scoped:` line is what status USED to parse, and is written here on purpose:
        # without it these tests would pass vacuously against the buggy version.
        with open(os.path.join(self.log, "guard.err"), "w") as f:
            f.write(f"guard: INFO scoped: cgroup={self.cgroup} "
                    f"ino={os.stat(self.cgroup).st_ino}\n")
            f.write("guard: INFO ready\n")
        # pgrep: every watched process is up. sudo: would prompt, so the bpftool
        # second opinion is skipped rather than counted wrong.
        self._stub("pgrep", "exit 0")
        self._stub("sudo", "exit 1")

    def _stub(self, name, body):
        path = os.path.join(self.bin, name)
        with open(path, "w") as f:
            f.write(f"#!/bin/sh\n{body}\n")
        os.chmod(path, 0o755)

    def _state(self, ino, watch_interval=2.0):
        watch.write_scope_state(os.path.join(self.log, "scope.json"),
                                self.cgroup, ino, watch_interval)

    def _status(self):
        env = dict(os.environ, SG_LOG=self.log, PATH=self.bin + os.pathsep + os.environ["PATH"])
        p = subprocess.run(["bash", UP_SH, "status"], capture_output=True, text=True,
                           env=env, cwd=REPO, timeout=60)
        return p.returncode, p.stdout + p.stderr

    def _recreate_cgroup(self):
        """Replace the cgroup directory at the same path, as a slice restart would."""
        old = os.stat(self.cgroup).st_ino
        os.rmdir(self.cgroup)
        os.makedirs(self.cgroup)
        new = os.stat(self.cgroup).st_ino
        if new == old:
            self.skipTest("filesystem reused the inode, so there is no staleness to detect")
        return old, new

    # --- the regression -------------------------------------------------

    def test_status_is_clean_after_a_real_recapture(self):
        """Re-capture through the real Watcher, then status must exit 0."""
        old = os.stat(self.cgroup).st_ino
        self._state(old)
        captured = []

        def on_cgroup(path, _old, new_ino):
            captured.append(new_ino)
            self._state(new_ino)          # what guard.py's recapture_cgroup does

        w = watch.Watcher(protected={}, cgroup=(self.cgroup, old),
                          on_file=lambda *a: None, on_cgroup=on_cgroup,
                          log=lambda m: None, interval=0, use_inotify=False)
        _, new = self._recreate_cgroup()
        self.assertEqual(w.tick(), 1, "the watcher did not notice the recreated cgroup")
        self.assertEqual(captured, [new])

        rc, out = self._status()
        self.assertEqual(rc, 0, f"status should be clean after a re-capture:\n{out}")
        self.assertIn("matches the guard's", out)
        self.assertNotIn("STALE", out)

    def test_stale_is_still_caught_when_nothing_recaptured(self):
        self._state(os.stat(self.cgroup).st_ino)
        old, new = self._recreate_cgroup()
        rc, out = self._status()
        self.assertEqual(rc, 1)
        self.assertIn("SCOPE STALE", out)
        self.assertIn(f"guard holds inode {old}", out)
        self.assertIn(f"live is {new}", out)

    # --- wording --------------------------------------------------------

    def test_stale_does_not_claim_enforcement_stopped(self):
        """Hooks B and C keep enforcing for already-tagged processes; tagging is what stops."""
        self._state(os.stat(self.cgroup).st_ino)
        self._recreate_cgroup()
        _, out = self._status()
        self.assertNotIn("enforcing NOTHING", out)
        self.assertIn("NOT being tagged", out)
        self.assertIn("still enforce", out)

    def test_restart_advice_only_when_the_watcher_is_off(self):
        self._state(os.stat(self.cgroup).st_ino, watch_interval=0)
        self._recreate_cgroup()
        _, off = self._status()
        self.assertIn("watcher is off: restart the guard", off)

        self._state(os.stat(self.cgroup).st_ino + 1, watch_interval=2.0)
        _, on = self._status()
        self.assertIn("has not re-captured", on)
        self.assertNotIn("watcher is off", on)

    # --- the other branches ---------------------------------------------

    def test_scope_gone(self):
        self._state(os.stat(self.cgroup).st_ino)
        os.rmdir(self.cgroup)
        rc, out = self._status()
        self.assertEqual(rc, 1)
        self.assertIn("SCOPE GONE", out)
        self.assertIn("already tagged are still", out)

    def test_malformed_state_is_reported_not_ignored(self):
        with open(os.path.join(self.log, "scope.json"), "w") as f:
            f.write("{not json")
        rc, out = self._status()
        self.assertEqual(rc, 1)
        self.assertIn("SCOPE UNKNOWN", out)

    def test_no_scope_state_means_no_scope_verdict(self):
        """guard.py removes the file when unscoped, so status must stay silent on scope."""
        rc, out = self._status()
        self.assertEqual(rc, 0, out)
        self.assertNotIn("SCOPE", out)
        self.assertNotIn("  scope ", out)

    def test_published_state_round_trips(self):
        ino = os.stat(self.cgroup).st_ino
        self._state(ino, watch_interval=1.5)
        with open(os.path.join(self.log, "scope.json")) as f:
            self.assertEqual(json.load(f),
                             {"cgroup": self.cgroup, "ino": ino, "watch_interval": 1.5})


if __name__ == "__main__":
    unittest.main()
