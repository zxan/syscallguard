# test_watch.py: unprivileged tests for guard/watch.py. Run anywhere:
#   python3 -m unittest tests/test_watch.py
#
# These cover the inode diffing and the re-capture bookkeeping, not the map
# writes: guard.py owns those, and they need bcc and root. The VM steps in
# docs/TROUBLESHOOTING.md are what prove the maps are actually rewritten.

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "guard"))
import watch  # noqa: E402


class FakeStat:
    """os.stat stand-in driven by a {path: inode} table; a missing path raises."""

    def __init__(self, table):
        self.table = table

    def __call__(self, path):
        if path not in self.table:
            raise FileNotFoundError(path)
        return os.stat_result((0, self.table[path], 0, 0, 0, 0, 0, 0, 0, 0))


class TestChangedInodes(unittest.TestCase):
    def test_unchanged_is_empty(self):
        stat = FakeStat({"/a": 1, "/b": 2})
        self.assertEqual(watch.changed_inodes({"/a": 1, "/b": 2}, stat), {})

    def test_reports_only_what_moved(self):
        stat = FakeStat({"/a": 9, "/b": 2})
        self.assertEqual(watch.changed_inodes({"/a": 1, "/b": 2}, stat), {"/a": 9})

    def test_missing_path_reports_none(self):
        self.assertEqual(watch.changed_inodes({"/gone": 1}, FakeStat({})), {"/gone": None})

    def test_empty_expectation(self):
        self.assertEqual(watch.changed_inodes({}, FakeStat({})), {})

    def test_real_rename_is_detected(self):
        """sed -i replaces the file, which is the lapse this exists to catch."""
        with tempfile.TemporaryDirectory() as tmp:
            env = os.path.join(tmp, ".env")
            with open(env, "w", encoding="utf-8") as fh:
                fh.write("SECRET=before\n")
            before = os.stat(env).st_ino
            subprocess.run(["sed", "-i", "s/before/after/", env], check=True)
            after = os.stat(env).st_ino
            self.assertNotEqual(before, after, "sed -i kept the inode; test is void")
            self.assertEqual(watch.changed_inodes({env: before}), {env: after})
            self.assertEqual(watch.changed_inodes({env: after}), {})


class RecordingWatcher(unittest.TestCase):
    """Watcher with the callbacks and clock captured, inotify off."""

    def build(self, protected, cgroup=None, interval=1.0):
        self.files, self.cgroups, self.logs = [], [], []
        self.now = 1000.0
        w = watch.Watcher(
            protected=protected, cgroup=cgroup,
            on_file=lambda p, o, n: self.files.append((p, o, n)),
            on_cgroup=lambda p, o, n: self.cgroups.append((p, o, n)),
            log=self.logs.append, interval=interval,
            use_inotify=False, clock=lambda: self.now)
        return w


class TestWatcherFiles(RecordingWatcher):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env = os.path.join(self.tmp.name, ".env")
        with open(self.env, "w", encoding="utf-8") as fh:
            fh.write("SECRET=x\n")
        self.ino = os.stat(self.env).st_ino

    def rewrite(self):
        subprocess.run(["sed", "-i", "s/x/y/", self.env], check=True)
        return os.stat(self.env).st_ino

    def test_no_change_no_callback(self):
        w = self.build({self.env: self.ino})
        self.assertEqual(w.tick(), 0)
        self.assertEqual(self.files, [])

    def test_rename_fires_once_and_updates_expectation(self):
        w = self.build({self.env: self.ino})
        new = self.rewrite()
        self.assertEqual(w.tick(), 1)
        self.assertEqual(self.files, [(self.env, self.ino, new)])
        self.assertEqual(w.protected[self.env], new)
        # A second tick must not re-fire for the same change.
        self.now += 10
        self.assertEqual(w.tick(), 0)
        self.assertEqual(len(self.files), 1)

    def test_log_names_both_inodes(self):
        w = self.build({self.env: self.ino})
        new = self.rewrite()
        w.tick()
        self.assertTrue(any(f"{self.ino} -> {new}" in m for m in self.logs), self.logs)

    def test_missing_file_keeps_protecting_and_warns_once(self):
        w = self.build({self.env: self.ino})
        os.unlink(self.env)
        self.assertEqual(w.tick(), 0)
        self.now += 10
        self.assertEqual(w.tick(), 0)
        self.assertEqual(w.protected[self.env], self.ino, "old inode must stay protected")
        self.assertEqual(sum("vanished" in m for m in self.logs), 1, self.logs)

    def test_interval_gates_the_check(self):
        w = self.build({self.env: self.ino}, interval=5.0)
        self.assertEqual(w.tick(), 0)          # consumes the first due tick
        new = self.rewrite()
        self.now += 1
        self.assertEqual(w.tick(), 0, "checked before the interval elapsed")
        self.now += 5
        self.assertEqual(w.tick(), 1)
        self.assertEqual(self.files, [(self.env, self.ino, new)])


class TestWatcherCgroup(RecordingWatcher):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cg = os.path.join(self.tmp.name, "sg-agent.slice")
        os.mkdir(self.cg)
        self.ino = os.stat(self.cg).st_ino

    def test_recreated_directory_is_recaptured(self):
        w = self.build({}, cgroup=(self.cg, self.ino))
        os.rmdir(self.cg)
        os.mkdir(self.cg)
        new = os.stat(self.cg).st_ino
        if new == self.ino:
            self.skipTest("the filesystem reused the inode; nothing to detect")
        self.assertEqual(w.tick(), 1)
        self.assertEqual(self.cgroups, [(self.cg, self.ino, new)])
        self.assertEqual(w.cgroup, (self.cg, new))

    def test_vanished_cgroup_warns_once(self):
        w = self.build({}, cgroup=(self.cg, self.ino))
        os.rmdir(self.cg)
        self.assertEqual(w.tick(), 0)
        self.now += 10
        self.assertEqual(w.tick(), 0)
        self.assertEqual(sum("cgroup vanished" in m for m in self.logs), 1, self.logs)

    def test_no_cgroup_configured_is_a_noop(self):
        w = self.build({}, cgroup=None)
        self.assertEqual(w.tick(), 0)
        self.assertEqual(self.cgroups, [])


class TestInotify(unittest.TestCase):
    def test_watching_a_real_directory_sees_a_rename(self):
        with tempfile.TemporaryDirectory() as tmp:
            notifier = watch.Inotify([tmp])
            if not notifier:
                self.skipTest("inotify unavailable here")
            self.addCleanup(notifier.close)
            self.assertFalse(notifier.pending(), "nothing has happened yet")
            staging = os.path.join(tmp, "staged")
            with open(staging, "w", encoding="utf-8") as fh:
                fh.write("new\n")
            os.replace(staging, os.path.join(tmp, ".env"))
            self.assertTrue(notifier.pending())
            self.assertFalse(notifier.pending(), "the queue is drained after a read")

    def test_unwatchable_directory_degrades_to_polling(self):
        logs = []
        notifier = watch.Inotify(["/nonexistent-directory-for-tests"], log=logs.append)
        self.assertFalse(bool(notifier))
        self.assertTrue(any("polling only" in m for m in logs), logs)


if __name__ == "__main__":
    unittest.main()
