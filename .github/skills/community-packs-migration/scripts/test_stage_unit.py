"""Offline tests. Run: python -m unittest test_stage_unit"""

import argparse
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import stage_unit as stage


def fixture_git(repo, *args):
    # Throwaway fixture history only, never a contribution commit.
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=fixture", "-c", "user.email=fixture@example.com",
         "-c", "commit.gpgsign=false", *args], check=True, capture_output=True, text=True).stdout.strip()


def unit(**extra):
    return {"unit": "cs-07", "id": "githubsecuritylab/cs/unsafe-query",
            "path": "csharp/src/security/CWE-079/UnsafeQuery.ql", "group": "security",
            "precision": "medium", "cwe": 79, "sources": ["1:Original"], **extra}


def source_files():
    return {
        "languages/csharp/custom/src/Original/Original.ql": b"""/**
 * @name Unsafe query
 * @description Detect an unsafe query.
 * @kind problem
 * @problem.severity warning
 * @precision high
 * @id cs/original
 * @tags security external/cwe/cwe-079
 */
import csharp
from Expr e select e, "Review this expression."
""",
        "languages/csharp/custom/src/Original/Original.md": b"# Unsafe query\n\n## Recommendation\n\nUse safe APIs.\n",
        "languages/csharp/custom/test/Original/Original.qlref":
            b"query: Original/Original.ql\npostprocess: ignored.ql\n",
        "languages/csharp/custom/test/Original/Original.expected": b"",
        "languages/csharp/custom/test/Original/Test.cs": b"class NeutralFixture {}\n",
    }


class Disclosure(unittest.TestCase):
    def test_denied_terms_never_appear_in_failure_messages(self):
        with patch.dict(os.environ, {"CCP_EXTRA_DENY": "PrivateFixtureName"}):
            with self.assertRaises(ValueError) as caught:
                stage.deny_text("some PRIVATEFIXTURENAME text")
        self.assertNotIn("PrivateFixtureName".lower(), str(caught.exception).lower())

    def test_fork_review_link_is_the_only_provenance_exception(self):
        url = f"https://github.com/{stage.FORK}/pull/3"
        stage.deny_text(url, allow_fork_link=True)
        for text in [url + "/files", stage.SOURCE, "codeql-forks-felickz/other",
                     "ghp_" + "A" * 36, "bad\u2014punctuation"]:
            with self.subTest(text=text), self.assertRaises(ValueError):
                stage.deny_text(text)

    def test_paths_reject_escape_and_windows_drives(self):
        for text in ["../bad", "/absolute", "C:\\bad", "x\\..\\bad", ".git/config", "x/../y"]:
            with self.subTest(text=text), self.assertRaises(ValueError):
                stage.safe_path(text)

    def test_brief_has_no_source_keys_or_manifest_provenance(self):
        brief = stage.render_brief(unit(), [], "Add a safe-wrapper negative test.")
        self.assertIn("githubsecuritylab/cs/unsafe-query", brief)
        self.assertIn("--threads=4", brief)
        self.assertNotIn("1:Original", brief)
        self.assertNotIn(stage.SOURCE, brief)


class Staging(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.checkout = self.root / "repo"
        self.checkout.mkdir()
        fixture_git(self.checkout, "init", "-q", "-b", "main")
        (self.checkout / "codeql-workspace.yml").write_text("provide:\n  - '**/qlpack.yml'\n")
        fixture_git(self.checkout, "add", "-A")
        fixture_git(self.checkout, "commit", "-qm", "base")
        fixture_git(self.checkout, "update-ref", "refs/remotes/origin/main", "HEAD")
        self.work = self.root / "local"
        self.work.mkdir()
        self.manifest = self.root / "manifest.json"
        self.manifest.write_text(json.dumps({"language": "csharp", "units": [unit()]}))
        self.args = argparse.Namespace(unit="cs-07", manifest=self.manifest, ccp=self.checkout,
                                       work=self.work, requirements=None, replace=[], dry_run=True,
                                       pr_wait_seconds=0, poll_seconds=1)
        self.env = patch.dict(os.environ, {"CCP_EXTRA_DENY": ""})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def run_stage(self):
        with patch.object(stage, "prepare_checkout", return_value=self.checkout), \
                patch.object(stage, "fetch_files", return_value=source_files()), \
                patch.object(stage, "command", wraps=stage.command) as commands:
            result = stage.stage(self.args)
        return result, [c.args for c in commands.call_args_list]

    def test_dry_run_relocates_metadata_help_and_tests_without_public_writes(self):
        result, calls = self.run_stage()
        query = self.checkout / unit()["path"]
        self.assertIn("@id githubsecuritylab/cs/unsafe-query", query.read_text())
        self.assertIn("@precision medium", query.read_text())
        self.assertTrue(query.with_suffix(".qhelp").exists())
        qlref = self.checkout / "csharp/test/security/CWE-079/UnsafeQuery/UnsafeQuery.qlref"
        self.assertEqual(qlref.read_text(), "query: security/CWE-079/UnsafeQuery.ql\n")
        self.assertIn("planned_actions", result)
        self.assertFalse(any("push" in c or "commit" in c or "agent-task" in c for c in calls))
        self.assertIn("--custom-agent", result["planned_actions"][1])

    def test_multiple_candidates_are_preserved_for_explicit_integration(self):
        self.manifest.write_text(json.dumps({"language": "csharp", "units": [
            unit(sources=["1:Original", "2:Original"])]}))
        self.run_stage()
        alternate = self.checkout / ".github/ccp-input/alternative-2" / unit()["path"]
        self.assertTrue(alternate.exists())
        self.assertIn("alternative-2", (self.work / "cloud-brief.md").read_text())

    def test_private_hit_aborts_before_push_and_does_not_write_the_list(self):
        files = source_files()
        files["languages/csharp/custom/test/Original/Test.cs"] = b"class PrivateFixtureName {}\n"
        self.args.dry_run = False
        with patch.dict(os.environ, {"CCP_EXTRA_DENY": "PrivateFixtureName"}), \
                patch.object(stage, "prepare_checkout", return_value=self.checkout), \
                patch.object(stage, "fetch_files", return_value=files), \
                patch.object(stage, "command", wraps=stage.command) as commands:
            with self.assertRaisesRegex(ValueError, "private deny-list"):
                stage.stage(self.args)
        self.assertFalse((self.work / "cloud-brief.md").exists())
        self.assertFalse(any("push" in c.args or "commit" in c.args for c in commands.call_args_list))

    def test_replacements_neutralize_both_fixture_paths_and_content(self):
        files = source_files()
        files["languages/csharp/custom/test/Original/OldProduct.cs"] = b"class OldProduct {}\n"
        self.args.replace = ["OldProduct=NeutralFixture"]
        with patch.object(stage, "prepare_checkout", return_value=self.checkout), \
                patch.object(stage, "fetch_files", return_value=files):
            stage.stage(self.args)
        path = self.checkout / "csharp/test/security/CWE-079/UnsafeQuery/NeutralFixture.cs"
        self.assertEqual(path.read_text(), "class NeutralFixture {}\n")

    def test_full_diff_scans_removed_lines_too(self):
        path = self.checkout / "old.txt"
        path.write_text("PrivateFixtureName\n")
        fixture_git(self.checkout, "add", "-A")
        fixture_git(self.checkout, "commit", "-qm", "fixture")
        fixture_git(self.checkout, "update-ref", "refs/remotes/origin/main", "HEAD")
        path.unlink()
        with patch.dict(os.environ, {"CCP_EXTRA_DENY": "PrivateFixtureName"}):
            with self.assertRaisesRegex(ValueError, "private deny-list"):
                stage.scan_tree(self.checkout, "origin/main")

    def test_signing_failure_never_falls_back_to_unsigned_or_pushes(self):
        self.args.dry_run = False
        original = stage.git
        def fail_sign(repo, *args):
            if "commit" in args:
                raise RuntimeError("git signing failed")
            return original(repo, *args)
        with patch.dict(os.environ, {"CCP_EXTRA_DENY": "PrivateFixtureName"}), \
                patch.object(stage, "prepare_checkout", return_value=self.checkout), \
                patch.object(stage, "fetch_files", return_value=source_files()), \
                patch.object(stage, "git", side_effect=fail_sign), \
                patch.object(stage, "command", wraps=stage.command) as commands:
            with self.assertRaisesRegex(RuntimeError, "signing failed"):
                stage.stage(self.args)
        self.assertFalse(any("push" in c.args for c in commands.call_args_list))

    def test_patch_preserves_shipped_query_and_its_library_for_the_agent_to_extend(self):
        shipped = self.checkout / unit()["path"]
        shipped.parent.mkdir(parents=True)
        shipped.write_text("shipped query stays here\n")
        library = shipped.with_name("Existing.qll")
        library.write_text("shipped library stays here\n")
        fixture_git(self.checkout, "add", "-A")
        fixture_git(self.checkout, "commit", "-qm", "shipped fixture")
        fixture_git(self.checkout, "update-ref", "refs/remotes/origin/main", "HEAD")
        related = library.relative_to(self.checkout).as_posix()
        self.manifest.write_text(json.dumps({"language": "csharp", "units": [
            unit(patch_existing=unit()["path"], extra_files=[related])]}))
        self.run_stage()
        self.assertEqual(shipped.read_text(), "shipped query stays here\n")
        self.assertEqual(library.read_text(), "shipped library stays here\n")
        alternate = self.checkout / ".github/ccp-input/alternative-1" / unit()["path"]
        self.assertTrue(alternate.exists())
        spec = json.loads((self.work / "spec.json").read_text())
        self.assertEqual(spec["queries"][0]["target"], unit()["path"])
        self.assertTrue(spec["queries"][0]["patch_existing"])
        self.assertIn(related, (self.work / "cloud-brief.md").read_text())

    def test_empty_private_deny_warns_and_continues(self):
        with patch("sys.stderr", new_callable=io.StringIO) as err:
            result, _ = self.run_stage()
        self.assertIn("CCP_EXTRA_DENY is empty", err.getvalue())
        self.assertFalse(result["private_deny_configured"])

    def test_dry_run_removes_its_worktree_and_local_branch(self):
        worktree = self.root / "staged"
        fixture_git(self.checkout, "worktree", "add", "-q", "-b", "staging/cs-07", str(worktree), "origin/main")
        with patch.object(stage, "prepare_checkout", return_value=worktree), \
                patch.object(stage, "fetch_files", return_value=source_files()):
            result = stage.stage(self.args)
        self.assertTrue(result["checkout_removed"])
        self.assertFalse(worktree.exists())
        self.assertEqual(fixture_git(self.checkout, "branch", "--list", "staging/cs-07"), "")
        self.assertTrue((self.work / "spec.json").exists())

    def test_task_failure_after_push_says_so_and_drops_the_inherited_token(self):
        self.args.dry_run = False
        original, seen = stage.command, {}
        def fake(*args, cwd=None, env=None):
            if "push" in args:
                return ""
            if "agent-task" in args:
                seen["env"] = env
                raise RuntimeError("gh agent-task failed (exit 1); inspect locally")
            return original(*args, cwd=cwd, env=env)
        original_git = stage.git
        def no_commit(repo, *args):
            return "" if "commit" in args or "add" in args else original_git(repo, *args)
        with patch.dict(os.environ, {"GH_TOKEN": "fixture-token"}), \
                patch.object(stage, "prepare_checkout", return_value=self.checkout), \
                patch.object(stage, "fetch_files", return_value=source_files()), \
                patch.object(stage.cpm, "commit_has_signature", return_value=True), \
                patch.object(stage, "git", side_effect=no_commit), \
                patch.object(stage, "command", side_effect=fake):
            with self.assertRaises(RuntimeError) as caught:
                stage.stage(self.args)
        self.assertIn("already pushed", str(caught.exception))
        self.assertIn("gh agent-task create", str(caught.exception))
        self.assertNotIn("GH_TOKEN", seen["env"])

    def test_agent_pr_is_retargeted_to_main_as_soon_as_it_opens(self):
        url = f"https://github.com/{stage.FORK}/pull/15"
        answers = [[], [{"number": 15, "url": url}], {"baseRefName": "main"}]
        with patch.object(stage, "gh_json", side_effect=answers), \
                patch.object(stage, "command") as run, patch.object(stage.time, "sleep"):
            self.assertEqual(stage.retarget_agent_pr("staging/cs-07", 60, 1), url)
        run.assert_called_once_with("gh", "pr", "edit", "15", "-R", stage.FORK, "--base", "main")

    def test_missing_or_unconfirmed_retarget_says_staging_already_happened(self):
        for answers in ([[]], [[{"number": 15, "url": "u"}], {"baseRefName": "staging/cs-07"}]):
            with patch.object(stage, "gh_json", side_effect=answers), patch.object(stage, "command"):
                with self.assertRaisesRegex(RuntimeError, "Do not rerun staging.*--base main"):
                    stage.retarget_agent_pr("staging/cs-07", 0, 1)

    def test_source_key_selects_a_grouped_query_by_file_stem(self):
        files = source_files()
        text = files.pop("languages/csharp/custom/src/Original/Original.ql")
        files["languages/csharp/custom/src/Shared/First.ql"] = text
        files["languages/csharp/custom/src/Shared/Second.ql"] = text.replace(b"cs/original", b"cs/second")
        spec = stage.unit_plan(unit(), files, "1:First", [])
        self.assertEqual([q["source"] for q in spec["queries"]], ["languages/csharp/custom/src/Shared/First.ql"])
        with self.assertRaisesRegex(ValueError, "exactly one query file"):
            stage.unit_plan(unit(), files, "1:Missing", [])

    def test_patch_lint_allows_only_the_actual_shipped_legacy_id(self):
        chosen = unit(id="cs/web/legacy-query", patch_existing=unit()["path"])
        spec = stage.unit_plan(chosen, source_files(), "1:Original", [])
        stage.cpm.apply_plan(spec, source_files(), self.checkout, None, "patch", False)
        fixture_git(self.checkout, "add", "-A")
        fixture_git(self.checkout, "commit", "-qm", "shipped fixture")
        fixture_git(self.checkout, "update-ref", "refs/remotes/origin/main", "HEAD")
        self.assertEqual(stage.cpm.lint(self.checkout, spec, []), [])
        query = self.checkout / chosen["path"]
        query.write_text(query.read_text().replace("cs/web/legacy-query", "cs/web/renamed-query"))
        problems = stage.cpm.lint(self.checkout, spec, [])
        self.assertTrue(any("preserve the shipped query id" in p for p in problems))


class Fetching(unittest.TestCase):
    def test_truncated_listing_stops_before_file_download(self):
        with patch.object(stage, "gh_json", side_effect=[
                {"head": {"sha": "abc"}, "changed_files": 2}, [[{"filename": "one"}]]]):
            with self.assertRaisesRegex(ValueError, "incomplete"):
                stage.fetch_files(1)


if __name__ == "__main__":
    unittest.main()
