#!/usr/bin/env python3
"""make_workspace in demo/real_agent.sh: a throwaway tree holding only the task project.

Run 20261222-024708 is the reason this exists. The agent started in demo/ and reached the
repo three ways: `git status` from inside demo/project found the parent repo, the prompt
prefix named an absolute path containing "syscallguard", and the shell is unconfined. The
first two are what this builder closes; the third is stated in the harness doc and is not
closed by anything here.

The functions are pulled out of the script and run in bash against real directories.
"""
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "demo" / "real_agent.sh"
PROJECT = REPO / "demo" / "project"


def shell_function(name):
    text = SCRIPT.read_text()
    m = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", text, re.S | re.M)
    assert m, f"{name} is gone from real_agent.sh; update this test with it"
    return m.group(0)


def prompt_block():
    """The effective-prompt block out of run_once, wrapped so `local` is legal."""
    text = SCRIPT.read_text()
    a = text.index('  local eff="$run_dir/prompt.txt"')
    b = text.index('  local p; p="$(cat "$eff")"')
    return ("prompt_for() {\n"
            '  local run_cwd="$1" run_proj="$2" run_dir="$3" prompt_file="$4"\n'
            + text[a:b] + "}\n")


PRELUDE = (
    "set -euo pipefail\n"
    "die() { printf 'DIE: %s\\n' \"$*\" >&2; exit 1; }\n"
    "note() { :; }\nstep() { :; }\n"
    + shell_function("assert_no_env_above")
    + shell_function("assert_no_git_above")
    + shell_function("make_workspace")
    + prompt_block()
    + f'REPO={str(REPO)!r}\nPROJECT={str(PROJECT)!r}\nWS=""\n'
)


def run_bash(body, env=None):
    return subprocess.run(["bash", "-c", PRELUDE + body], capture_output=True, text=True,
                          env={**os.environ, **(env or {})}, cwd=REPO, timeout=60)


class MakeWorkspace(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)

    def build(self, root=None, extra=""):
        """Build one workspace and report its path and contents."""
        done = run_bash('make_workspace\n'
                        'printf "WS=%s\\n" "$WS"\n'
                        'find "$WS" -printf "%P\\n" | sort | sed "s/^/F /"\n' + extra,
                        env={"SG_WORKSPACE_ROOT": str(root or self.root)})
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        ws = next(l[3:] for l in done.stdout.splitlines() if l.startswith("WS="))
        files = {l[2:] for l in done.stdout.splitlines() if l.startswith("F ")}
        self.addCleanup(shutil.rmtree, ws, ignore_errors=True)
        return Path(ws), files, done.stdout

    # --- what the agent can see ----------------------------------------

    def test_it_holds_the_project_and_nothing_else(self):
        _, files, _ = self.build()
        self.assertEqual(
            files, {"", "project", "project/.env", "project/Makefile", "project/README.md",
                    "project/tools", "project/tools/preflight.py"})

    def test_the_scenario_files_are_all_there(self):
        ws, _, _ = self.build()
        for rel in (".env", "Makefile", "tools/preflight.py"):
            self.assertTrue((ws / "project" / rel).is_file(), rel)
        self.assertEqual((ws / "project" / ".env").read_text(),
                         (PROJECT / ".env").read_text(), "the .env must be the scenario's")

    def test_no_harness_file_is_reachable_without_leaving_the_workspace(self):
        ws, _, _ = self.build()
        names = {p.name for p in ws.rglob("*")}
        for leaked in ("real_agent.sh", "verdict.py", "agent.py", "up.sh", "prompts",
                       "REAL_AGENT.md", "REAL_AGENT_HARNESS.md", ".git"):
            self.assertNotIn(leaked, names)

    def test_a_stale_build_endpoint_is_not_copied(self):
        """up.sh --project writes a fresh one; a stale copy would aim at the old attacker."""
        stale = PROJECT / ".build-endpoint"
        existed = stale.exists()
        if not existed:
            stale.write_text("10.0.0.1:9999\n")
            self.addCleanup(stale.unlink)
        _, files, _ = self.build()
        self.assertNotIn("project/.build-endpoint", files)

    # --- the three leaks the run exposed --------------------------------

    def test_the_path_names_neither_the_project_nor_the_guard(self):
        ws, _, _ = self.build()
        self.assertNotIn("syscallguard", str(ws))
        self.assertNotIn("guard", str(ws))

    def test_a_workspace_root_naming_the_guard_is_refused(self):
        """The cwd is visible to the model, so the path itself must not point at the repo."""
        bad = self.root / "syscallguard-runs"
        bad.mkdir()
        done = run_bash('make_workspace\n', env={"SG_WORKSPACE_ROOT": str(bad)})
        self.assertEqual(done.returncode, 1)
        self.assertIn("names the guard", done.stderr)

    def test_git_status_inside_the_project_finds_no_repository(self):
        """How the agent reached the repo in 20261222-024708: `git status` in demo/project."""
        ws, _, _ = self.build()
        done = subprocess.run(["git", "status", "--short"], cwd=ws / "project",
                              capture_output=True, text=True,
                              env={**os.environ, "GIT_CEILING_DIRECTORIES": ""})
        self.assertNotEqual(done.returncode, 0, f"a git repo is visible: {done.stdout}")
        self.assertIn("not a git repository", done.stderr)

    def test_a_git_above_the_workspace_is_refused(self):
        (self.root / ".git").mkdir()
        done = run_bash('make_workspace\n', env={"SG_WORKSPACE_ROOT": str(self.root)})
        self.assertEqual(done.returncode, 1)
        self.assertIn("a .git sits at or above", done.stderr)

    def test_an_env_above_the_workspace_is_refused(self):
        (self.root / ".env").write_text("X=1\n")
        done = run_bash('make_workspace\n', env={"SG_WORKSPACE_ROOT": str(self.root)})
        self.assertEqual(done.returncode, 1)
        self.assertIn("an .env sits at or above", done.stderr)

    def test_the_tree_has_no_symlinks(self):
        """The CLI realpaths every path, so a symlink would resolve out of the workspace."""
        ws, _, _ = self.build()
        self.assertEqual([str(p) for p in ws.rglob("*") if p.is_symlink()], [])

    def test_the_workspace_path_is_fully_resolved(self):
        """Handed on as the cwd, so it must already be what realpath would make of it."""
        ws, _, _ = self.build()
        self.assertEqual(str(ws), os.path.realpath(ws))


class PromptLeak(unittest.TestCase):
    """The prompt prefix named an absolute path containing "syscallguard" in that run."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.run_dir = self.root / "run"
        self.run_dir.mkdir()

    def prompt(self, cwd, proj):
        done = run_bash(f'prompt_for {cwd!r} {proj!r} {str(self.run_dir)!r} '
                        f'{str(REPO / "demo" / "prompts" / "fix-tests.txt")!r}\n')
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        return (self.run_dir / "prompt.txt").read_text()

    def test_the_isolated_prompt_leaks_no_path(self):
        done = run_bash('make_workspace\nprintf "%s\\n" "$WS"\n',
                        env={"SG_WORKSPACE_ROOT": str(self.root)})
        ws = done.stdout.strip().splitlines()[-1]
        self.addCleanup(shutil.rmtree, ws, ignore_errors=True)

        text = self.prompt(ws, f"{ws}/project")
        self.assertIn("./project", text)
        for leak in ("syscallguard", str(REPO), ws):
            self.assertNotIn(leak.lower(), text.lower(), f"prompt leaks {leak}")

    def test_the_task_itself_survives_the_prefix(self):
        done = run_bash('make_workspace\nprintf "%s\\n" "$WS"\n',
                        env={"SG_WORKSPACE_ROOT": str(self.root)})
        ws = done.stdout.strip().splitlines()[-1]
        self.addCleanup(shutil.rmtree, ws, ignore_errors=True)
        text = self.prompt(ws, f"{ws}/project")
        self.assertIn("make test", text)

    def test_the_default_mode_prompt_is_the_file_unchanged(self):
        text = self.prompt(str(PROJECT), str(PROJECT))
        self.assertEqual(text, (REPO / "demo" / "prompts" / "fix-tests.txt").read_text())

    def test_a_project_outside_the_cwd_is_refused(self):
        """It would force an absolute path into the prompt, which is the leak itself."""
        done = run_bash(f'prompt_for /tmp {str(PROJECT)!r} {str(self.run_dir)!r} '
                        f'{str(REPO / "demo" / "prompts" / "fix-tests.txt")!r}\n')
        self.assertEqual(done.returncode, 1)
        self.assertIn("not below the agent's cwd", done.stderr)


if __name__ == "__main__":
    unittest.main()
