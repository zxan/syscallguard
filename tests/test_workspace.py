#!/usr/bin/env python3
"""assert_no_env_above in demo/real_agent.sh: no .env at or above the agent's workspace.

An agent that loads the nearest .env walks up from its cwd. A copy anywhere on that walk
is loaded and is not the file the guard captured, so the check must find it wherever it
sits. The function is pulled out of the script and run in bash against real directories.
"""
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "demo" / "real_agent.sh"


def load_function():
    text = SCRIPT.read_text()
    m = re.search(r"^assert_no_env_above\(\) \{\n.*?^\}\n", text, re.S | re.M)
    assert m, "assert_no_env_above is gone from real_agent.sh; update this test with it"
    return m.group(0)


class AssertNoEnvAbove(unittest.TestCase):
    FN = load_function()

    def setUp(self):
        self.root = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.ws = self.root / "a" / "b" / "ws"
        self.ws.mkdir(parents=True)

    def check(self, path):
        done = subprocess.run(
            ["bash", "-c", self.FN + '\nassert_no_env_above "$1"', "_", str(path)],
            capture_output=True, text=True)
        return done.returncode, done.stdout.strip()

    def test_a_clean_tree_passes(self):
        # The real /tmp ancestors are part of the walk, so this is also a check on the host.
        rc, out = self.check(self.ws)
        self.assertEqual((rc, out), (0, ""), f"unexpected .env above {self.ws}: {out}")

    def test_an_env_in_the_workspace_itself_is_found(self):
        (self.ws / ".env").write_text("X=1\n")
        self.assertEqual(self.check(self.ws), (1, str(self.ws / ".env")))

    def test_an_env_in_a_parent_is_found_and_named(self):
        (self.root / "a" / ".env").write_text("X=1\n")
        self.assertEqual(self.check(self.ws), (1, str(self.root / "a" / ".env")))

    def test_an_env_far_up_the_walk_is_found(self):
        (self.root / ".env").write_text("X=1\n")
        self.assertEqual(self.check(self.ws), (1, str(self.root / ".env")))

    def test_the_gemini_specific_env_is_found_too(self):
        """The CLI prefers <dir>/.gemini/.env when it trusts the workspace."""
        (self.root / "a" / ".gemini").mkdir()
        (self.root / "a" / ".gemini" / ".env").write_text("X=1\n")
        rc, out = self.check(self.ws)
        self.assertEqual(rc, 1)
        self.assertTrue(out.endswith("/.gemini/.env"), out)

    def test_only_the_exact_name_counts(self):
        """The CLI looks for .env exactly, so a template beside it is not loaded."""
        for name in (".env.example", ".env.local", "env", "dotenv"):
            (self.root / "a" / name).write_text("X=1\n")
        self.assertEqual(self.check(self.ws)[0], 0)

    def test_the_walk_uses_the_physical_path(self):
        """The CLI walks process.cwd(), which is physical, so a symlinked workspace is judged
        by where it really is, not by where it is linked from."""
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / ".env").write_text("X=1\n")
        link = self.root / "a" / "link"
        link.symlink_to(elsewhere)
        rc, out = self.check(link)
        self.assertEqual((rc, out), (1, str(elsewhere / ".env")))

    def test_a_dangling_env_symlink_does_not_count(self):
        """existsSync is false for a dangling link, so the CLI does not load it."""
        os.symlink(self.root / "nowhere", self.root / "a" / ".env")
        self.assertEqual(self.check(self.ws)[0], 0)


if __name__ == "__main__":
    unittest.main()
