"""Offline tests. Run: python -m unittest test_finalize_unit"""

import argparse
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import finalize_unit as final
import stage_unit as stage

BOT = "copilot-pull-request-reviewer[bot]"


def review(number, head="head", body="Copilot reviewed the changes and generated no comments."):
    return {"id": number, "commit_id": head, "user": {"login": BOT}, "state": "COMMENTED",
            "submitted_at": f"2026-12-07T12:{number:02}:00Z", "body": body}


def pr(base="main", sha="head"):
    return {"state": "open", "draft": False, "head": {"sha": sha, "repo": {"full_name": stage.FORK}},
            "base": {"ref": base, "sha": "base", "repo": {"full_name": stage.FORK}},
            "html_url": f"https://github.com/{stage.FORK}/pull/1", "title": "Neutral query", "body": ""}


class ReviewGate(unittest.TestCase):
    def test_latest_completed_review_must_be_on_the_final_head(self):
        self.assertTrue(final.review_gate("head", [review(1), review(2)], [], []))
        self.assertTrue(final.review_gate("head", [review(1)], [], []))
        self.assertTrue(final.review_gate("head", [review(1, "old"), review(2)], [], []))
        self.assertFalse(final.review_gate("head", [review(1, "old")], [], []))

    def test_body_only_findings_block_a_round_without_inline_comments(self):
        self.assertFalse(final.review_gate("head", [review(1, body="Reviewed 4 files.")], [], []))
        self.assertFalse(final.review_gate("head", [review(1, body="Copilot reviewed 4 files and generated "
                                                     "no new comments.\n<details>Comments suppressed due to low "
                                                     "confidence (1)</details>")], [], []))
        self.assertFalse(final.review_gate("head", [review(1, body="Copilot reviewed 2 files and generated "
                                                     "1 comment.")], [], []))
        self.assertTrue(final.review_gate("head", [review(1, body="Copilot reviewed 4 files and generated "
                                                    "no new comments.")], [], []))
        self.assertFalse(final.review_gate("head", [], [], []))

    def test_inline_findings_disqualify_an_otherwise_clean_round(self):
        comments = [{"pull_request_review_id": 2, "user": {"login": BOT}}]
        self.assertFalse(final.review_gate("head", [review(1), review(2)], [], comments))

    def test_historical_copilot_thread_must_be_replied_to_and_resolved(self):
        thread = {"isResolved": False, "comments": {"pageInfo": {"hasNextPage": False}, "nodes": [
            {"author": {"login": BOT}, "body": "Please fix this."}]}}
        rounds = [review(1), review(2)]
        self.assertFalse(final.review_gate("head", rounds, [thread], []))
        thread["isResolved"] = True
        self.assertFalse(final.review_gate("head", rounds, [thread], []))
        thread["comments"]["nodes"].append({"author": {"login": "Copilot"}, "body": "Fixed in abc."})
        self.assertTrue(final.review_gate("head", rounds, [thread], []))

    def test_pending_dismissed_and_other_bots_do_not_count(self):
        for state in ["PENDING", "DISMISSED"]:
            two = {**review(2), "state": state}
            self.assertFalse(final.review_gate("head", [two], [], []))
        self.assertFalse(final.review_gate("head", [{**review(2), "user": {"login": "other-bot"}}], [], []))

    def test_fixing_findings_by_push_requires_the_new_heads_review(self):
        findings = [{"pull_request_review_id": 1, "user": {"login": BOT}}]
        self.assertFalse(final.review_gate("head", [review(1)], [], findings))
        self.assertTrue(final.review_gate("new", [review(1), review(2, "new")], [], findings))


class Retargeting(unittest.TestCase):
    def test_retarget_is_confirmed_before_staging_deletion(self):
        events = []
        def read(number):
            events.append("read")
            return pr("staging/cs-07") if len(events) == 1 else pr()
        def run(*args):
            events.append("delete" if "DELETE" in args else "retarget")
            return ""
        with patch.object(final, "read_pr", side_effect=read), patch.object(stage, "command", side_effect=run):
            final.retarget(1, "cs-07", True)
        self.assertEqual(events, ["read", "retarget", "read", "delete"])

    def test_failed_or_unconfirmed_retarget_never_deletes_the_base(self):
        with patch.object(final, "read_pr", return_value=pr("staging/cs-07")), \
                patch.object(stage, "command") as run:
            with self.assertRaisesRegex(ValueError, "not confirmed"):
                final.retarget(1, "cs-07", True)
        self.assertFalse(any("DELETE" in c.args for c in run.call_args_list))

    def test_existing_head_review_blocks_manual_fallback(self):
        with patch.object(final, "read_pr", return_value=pr()), \
                patch.object(final, "read_reviews", return_value=False) as read, \
                patch.object(final, "api_pages", return_value=[review(1)]), \
                patch.object(stage, "command") as run:
            with self.assertRaisesRegex(ValueError, "review gate pending"):
                final.wait_reviews(1, "cs-07", 0, 60, Path("unused"))
        self.assertEqual(read.call_count, 1)
        run.assert_not_called()

    def test_missing_head_review_can_request_exactly_once_after_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(final, "read_pr", return_value=pr()), \
                    patch.object(final, "read_reviews", return_value=False), \
                    patch.object(final, "api_pages", return_value=[]), \
                    patch.object(stage, "command") as run:
                for _ in range(2):
                    with self.assertRaisesRegex(ValueError, "review gate pending"):
                        final.wait_reviews(1, "cs-07", 0, 60, Path(tmp))
            self.assertEqual(run.call_count, 1)
            self.assertIn("POST", run.call_args.args)
            self.assertIn("reviewers[]=copilot-pull-request-reviewer[bot]", run.call_args.args)

    def test_failed_review_request_is_not_repeated_after_an_uncertain_response(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(stage, "command", side_effect=RuntimeError("uncertain")) as run:
                with self.assertRaisesRegex(RuntimeError, "uncertain"):
                    final.request_review_once(1, "head", Path(tmp))
                self.assertFalse(final.request_review_once(1, "head", Path(tmp)))
            self.assertEqual(run.call_count, 1)


class Publishing(unittest.TestCase):
    def test_template_structure_is_required_in_order(self):
        template = "## Summary\n<!-- keep -->\n## Tests\n- [ ] Validated\n"
        with patch.object(stage, "git", side_effect=[".github/pull_request_template.md", template]):
            final.check_template(Path("."), template.replace("[ ]", "[x]"))
        with patch.object(stage, "git", side_effect=[".github/pull_request_template.md", template]):
            with self.assertRaisesRegex(ValueError, "preserve"):
                final.check_template(Path("."), "## Summary\n## Tests\n")

    def test_base_or_head_change_requires_a_new_gate(self):
        for changed in [pr(sha="new"), {**pr(), "base": {**pr()["base"], "sha": "new"}}]:
            with patch.object(final, "read_pr", return_value=changed):
                with self.assertRaisesRegex(ValueError, "changed"):
                    final.ensure_snapshot(1, "head", "base")

    def test_missing_confirmation_returns_after_gates_without_squash_push_or_pr(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            spec = root / "spec.json"
            spec.write_text("{}")
            args = argparse.Namespace(unit="cs-07", ccp=root, pr=1, spec=spec, codeql=Path("codeql"),
                                       delete_staging=False, wait_seconds=0, poll_seconds=60,
                                       measure_db=None, confirm_upstream=False, review_state=root.parent / "review-state")
            calls = []
            def git(repo, *argv):
                calls.append(argv)
                if argv[:2] == ("remote", "get-url"):
                    return f"https://github.com/{stage.FORK}.git"
                if argv[0] == "rev-parse":
                    return "base"
                return ""
            with patch.dict(os.environ, {"CCP_EXTRA_DENY": "PrivateFixtureName"}), \
                    patch.object(stage, "git", side_effect=git), \
                    patch.object(stage, "command") as command, \
                    patch.object(final, "retarget", return_value=pr()), \
                    patch.object(final, "wait_reviews", return_value=pr()), \
                    patch.object(final, "ensure_snapshot", return_value=pr()), \
                    patch.object(stage, "scan_tree"), \
                    patch.object(final.cpm, "run_checks", return_value={"ok": True}):
                result = final.finalize(args)
            self.assertIsNone(result["upstream_pr"])
            self.assertFalse(any("commit-tree" in c or "push" in c for c in calls))
            command.assert_not_called()

    def test_confirmed_publication_uses_exact_tree_one_signed_commit_and_fork_only_push(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            spec, body = root / "spec.json", root / "body.md"
            spec.write_text("{}")
            body.write_text("Add a neutral query.\n")
            repo = root / "checkout"
            repo.mkdir()
            args = argparse.Namespace(
                unit="cs-07", ccp=repo, pr=1, spec=spec, codeql=Path("codeql"),
                delete_staging=False, wait_seconds=0, poll_seconds=60, measure_db=None,
                confirm_upstream=True, upstream_body=body, title="Add a neutral query",
                output_body=root / "final.md", review_state=None)
            calls = []
            def git(repo, *argv):
                calls.append(argv)
                if argv[:2] == ("remote", "get-url"):
                    return f"https://github.com/{stage.FORK}.git"
                if argv[0] == "rev-parse":
                    return "tree" if argv[-1].endswith("^{tree}") else "base"
                if argv[0] == "commit-tree":
                    return "squash"
                return ""
            with patch.dict(os.environ, {"CCP_EXTRA_DENY": ""}), \
                    patch.object(stage, "git", side_effect=git), \
                    patch.object(stage, "command", return_value="https://github.com/upstream/repo/pull/2") as cmd, \
                    patch.object(stage, "gh_json", return_value={"sha": "base"}), \
                    patch.object(final, "retarget", return_value=pr()), \
                    patch.object(final, "wait_reviews", return_value=pr()), \
                    patch.object(final, "ensure_snapshot", return_value=pr()), \
                    patch.object(final, "read_reviews", return_value=True), \
                    patch.object(stage, "scan_tree"), \
                    patch.object(final.cpm, "run_checks", return_value={"ok": True}), \
                    patch.object(final.cpm, "commit_has_signature", return_value=True):
                result = final.finalize(args)
            commits = [c for c in calls if c[0] == "commit-tree"]
            self.assertEqual(len(commits), 1)
            self.assertEqual(commits[0][:5], ("commit-tree", "-S", "tree", "-p", "base"))
            pushes = [c for c in calls if c[0] == "push"]
            self.assertEqual(pushes, [("push", "origin", "squash:refs/heads/contribute/cs-07-head")])
            create = cmd.call_args.args
            self.assertIn(stage.UPSTREAM, create)
            self.assertNotIn("--draft", create)
            self.assertIn(pr()["html_url"], args.output_body.read_text())
            self.assertEqual(result["squash"], "squash")


if __name__ == "__main__":
    unittest.main()
