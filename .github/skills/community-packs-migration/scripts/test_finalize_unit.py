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
    return {"state": "open", "draft": False, "head": {"sha": sha, "ref": "copilot/unit", "repo": {"full_name": stage.FORK}},
            "base": {"ref": base, "sha": "base", "repo": {"full_name": stage.FORK}},
            "html_url": f"https://github.com/{stage.FORK}/pull/1", "title": "Neutral query",
            "body": f"`codeql test run --threads=4 csharp/test/x` on {sha}: PASS"}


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

    def test_replied_threads_wait_for_the_harness_and_unreplied_threads_block(self):
        thread = {"id": "T1", "isResolved": False, "comments": {"pageInfo": {"hasNextPage": False}, "nodes": [
            {"author": {"login": BOT}, "body": "Please fix this."}]}}
        rounds = [review(1), review(2)]
        self.assertFalse(final.review_gate("head", rounds, [thread], [], replied_ok=True))
        thread["comments"]["nodes"].append({"author": {"login": "Copilot"}, "body": "Fixed in abc."})
        self.assertFalse(final.review_gate("head", rounds, [thread], []))
        self.assertTrue(final.review_gate("head", rounds, [thread], [], replied_ok=True))

    def test_harness_resolves_only_replied_copilot_threads(self):
        def node(tid, resolved, *authors):
            return {"id": tid, "isResolved": resolved, "comments": {"pageInfo": {"hasNextPage": False},
                    "nodes": [{"author": {"login": a}, "body": "x"} for a in authors]}}
        threads = [node("replied", False, BOT, "Copilot"), node("unreplied", False, BOT),
                   node("done", True, BOT, "Copilot"), node("human", False, "someone")]
        ok = {"data": {"resolveReviewThread": {"thread": {"isResolved": True}}}}
        with patch.object(final, "read_threads", return_value=threads), \
                patch.object(stage, "gh_json", return_value=ok) as call:
            self.assertEqual(final.resolve_replied(1), ["replied"])
        self.assertIn("id=replied", call.call_args.args)

    def test_pending_dismissed_and_other_bots_do_not_count(self):
        for state in ["PENDING", "DISMISSED"]:
            two = {**review(2), "state": state}
            self.assertFalse(final.review_gate("head", [two], [], []))
        self.assertFalse(final.review_gate("head", [{**review(2), "user": {"login": "other-bot"}}], [], []))

    def test_fixing_findings_by_push_requires_the_new_heads_review(self):
        findings = [{"pull_request_review_id": 1, "user": {"login": BOT}}]
        self.assertFalse(final.review_gate("head", [review(1)], [], findings))
        self.assertTrue(final.review_gate("new", [review(1), review(2, "new")], [], findings))

    def test_round_must_postdate_the_retarget_even_on_the_same_head(self):
        since = "2026-12-07T12:05:00Z"
        self.assertFalse(final.review_gate("head", [review(4)], [], [], since))
        self.assertFalse(final.review_gate("head", [review(5)], [], [], since))
        self.assertTrue(final.review_gate("head", [review(4), review(6)], [], [], since))

    def test_waiver_accepts_findings_on_head_but_not_unreplied_threads_or_stale_rounds(self):
        findings = [{"pull_request_review_id": 1, "user": {"login": BOT}}]
        noisy = [review(1, body="Changes recommended")]
        open_thread = {"isResolved": False, "comments": {"nodes": [{"author": {"login": BOT}}],
                                                         "pageInfo": {"hasNextPage": False}}}
        self.assertTrue(final.review_gate("head", noisy, [], findings, waive_clean=True))
        self.assertFalse(final.review_gate("head", noisy, [open_thread], findings, waive_clean=True))
        self.assertFalse(final.review_gate("new", noisy, [], findings, waive_clean=True))
        self.assertFalse(final.review_gate("head", noisy, [], findings, "2026-12-07T13:00:00Z", waive_clean=True))
        with tempfile.TemporaryDirectory() as tmp:
            self.assertFalse(final.record_waiver(Path(tmp), 15, None))
            self.assertTrue(final.record_waiver(Path(tmp), 15, "heuristic scope, user override"))
            self.assertIn("heuristic scope", (Path(tmp) / "15.waive-clean-review").read_text(encoding="utf-8"))

    def test_current_summary_format_needs_approval_and_no_missed_or_deferred_issues(self):
        changed = ("<details>\n<summary><strong>What changed in this PR</strong></summary>\n\n"
                   "Adds a check that defers to a human review helper.\n</details>\n")
        clean = ("<!-- ccr-overview-v2 -->\n\n### \U0001f7e2 Approval recommended\n\nNo active review issues.\n\n"
                 "**No open issues** \U0001f389\n\n" + changed)
        self.assertTrue(final.body_clean(clean))
        missed = clean.replace("Approval recommended", "Needs a closer look") + (
            "<details>\n<summary><strong>2 previously missed issues</strong></summary>\nx\n</details>\n")
        self.assertFalse(final.body_clean(missed))
        self.assertFalse(final.body_clean(clean + "<details><summary><strong>1 previously missed issue"
                                                  "</strong></summary></details>"))
        self.assertFalse(final.body_clean(clean.replace("Approval recommended", "Changes recommended")))
        self.assertFalse(final.body_clean(clean.replace("No active review issues.",
                                                        "Deferred to a human reviewer.")))
        self.assertFalse(final.body_clean(clean.replace("**No open issues**", "**2 open issues**")))


class Retargeting(unittest.TestCase):
    def test_main_base_is_confirmed_before_staging_deletion(self):
        with patch.object(final, "read_pr", return_value=pr()), patch.object(stage, "command") as run:
            final.require_main(1, "cs-07", True)
        run.assert_called_once()
        self.assertIn("DELETE", run.call_args.args)

    def test_staging_base_is_rejected_without_retargeting_or_deleting(self):
        with patch.object(final, "read_pr", return_value=pr("staging/cs-07")), \
                patch.object(stage, "command") as run:
            with self.assertRaisesRegex(ValueError, "--base main"):
                final.require_main(1, "cs-07", True)
        run.assert_not_called()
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

    def test_pre_retarget_head_review_allows_the_manual_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(final, "read_pr", return_value=pr()), \
                    patch.object(final, "read_reviews", return_value=False), \
                    patch.object(final, "api_pages", return_value=[review(1)]), \
                    patch.object(stage, "command") as run:
                with self.assertRaisesRegex(ValueError, "after the retarget"):
                    final.wait_reviews(1, "cs-07", 0, 60, Path(tmp), "2026-12-07T12:30:00Z")
            self.assertEqual(run.call_count, 1)

    def test_failed_review_request_is_not_repeated_after_an_uncertain_response(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(stage, "command", side_effect=RuntimeError("uncertain")) as run:
                with self.assertRaisesRegex(RuntimeError, "uncertain"):
                    final.request_review_once(1, "head", Path(tmp))
                self.assertFalse(final.request_review_once(1, "head", Path(tmp)))
            self.assertEqual(run.call_count, 1)


class ForkCi(unittest.TestCase):
    CI = {"__typename": "CheckRun", "workflowName": "Build CodeQL Packs", "name": "Build",
          "status": "COMPLETED", "conclusion": "SUCCESS"}

    def test_requires_fork_ci_among_completed_successful_checks(self):
        self.assertEqual(final.checks_state([]), "pending")
        self.assertEqual(final.checks_state([self.CI, {**self.CI, "workflowName": "Other",
                                                       "conclusion": "SKIPPED"}]), "pass")
        self.assertEqual(final.checks_state([{**self.CI, "status": "IN_PROGRESS"}]), "pending")
        self.assertEqual(final.checks_state([self.CI, {"__typename": "StatusContext", "state": "PENDING"}]),
                         "pending")
        self.assertEqual(final.checks_state([{**self.CI, "conclusion": "FAILURE"}]), "fail")
        self.assertEqual(final.checks_state([self.CI, {"__typename": "StatusContext", "state": "ERROR"}]),
                         "fail")

    def run_(self, status="completed", conclusion="success", run_id=1):
        return {"id": run_id, "name": "Build CodeQL Packs", "head_sha": "head", "status": status,
                "conclusion": conclusion, "created_at": f"2026-12-07T12:0{run_id}:00Z",
                "html_url": f"https://ci/run/{run_id}"}

    def test_gate_waits_for_the_pull_request_run_and_its_check(self):
        view = {"headRefOid": "head", "statusCheckRollup": [self.CI]}
        answers = [{"workflow_runs": [self.run_("in_progress", None)]}, {"workflow_runs": [self.run_()]}, view]
        with patch.object(stage, "gh_json", side_effect=answers), patch.object(final.time, "sleep"), \
                patch.object(stage, "command") as run:
            self.assertEqual(final.ci_gate(1, "head", 60, 1, Path("unused")), "https://ci/run/1")
        run.assert_not_called()

    def test_action_required_is_rerun_once_then_left_to_a_human(self):
        waiting = {"workflow_runs": [self.run_(conclusion="action_required", run_id=2),
                                     self.run_(conclusion="action_required")]}
        with tempfile.TemporaryDirectory() as tmp, patch.object(stage, "gh_json", return_value=waiting), \
                patch.object(stage, "command") as run, patch.object(final.time, "sleep"):
            with self.assertRaisesRegex(ValueError, "Approve and run workflows.*run/2 https://ci/run/1"):
                final.ci_gate(1, "head", 60, 1, Path(tmp))
        self.assertEqual([c.args[:4] for c in run.call_args_list], [("gh", "run", "rerun", "2")])

    def test_failed_rerun_stops_with_run_urls(self):
        waiting = {"workflow_runs": [self.run_(conclusion="action_required")]}
        with tempfile.TemporaryDirectory() as tmp, patch.object(stage, "gh_json", return_value=waiting), \
                patch.object(stage, "command", side_effect=RuntimeError("403")):
            with self.assertRaisesRegex(ValueError, "Approve and run workflows.*run/1"):
                final.ci_gate(1, "head", 60, 1, Path(tmp))

    def test_failure_stops_with_run_url(self):
        with patch.object(stage, "gh_json", return_value={"workflow_runs": [self.run_(conclusion="failure")]}):
            with self.assertRaisesRegex(ValueError, "failed.*run/1"):
                final.ci_gate(1, "head", 60, 1, Path("unused"))

    def test_head_without_a_run_is_closed_and_reopened_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(stage, "gh_json", return_value={"workflow_runs": []}), \
                    patch.object(stage, "command") as run:
                for _ in range(2):
                    self.assertEqual(final.ci_status(1, "head", Path(tmp)), ("pending", []))
            self.assertEqual([c.args[2] for c in run.call_args_list], ["close", "reopen"])
class Publishing(unittest.TestCase):
    def test_pr_body_must_show_local_test_evidence_for_the_head(self):
        head = "0c84280a1b2c3d4e5f60718293a4b5c6d7e8f901"
        final.require_test_evidence(f"Head 0c84280a: `codeql test run --threads=4 csharp/test/x` PASS 10/10", head)
        for body in [None, "codeql test run passed on 1234567", f"tested {head}"]:
            with self.assertRaisesRegex(ValueError, "codeql test run"):
                final.require_test_evidence(body, head)

    def test_agent_comment_counts_as_test_evidence_but_other_authors_do_not(self):
        head = "0c84280a1b2c3d4e5f60718293a4b5c6d7e8f901"
        text = "`codeql test run --threads=4 csharp/test/x` at 0c84280a: PASS"
        final.require_test_evidence("placeholder", head, [{"user": {"login": "Copilot"}, "body": text}])
        with self.assertRaisesRegex(ValueError, "codeql test run"):
            final.require_test_evidence("placeholder", head, [{"user": {"login": "someone"}, "body": text}])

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
                                       delete_staging=False, wait_seconds=0, poll_seconds=60, ci_seconds=0,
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
                    patch.object(final, "require_main", return_value=pr()), \
                    patch.object(final, "retarget_time", return_value=None), \
                    patch.object(final, "ci_gate", return_value="passed"), \
                    patch.object(final, "wait_reviews", return_value=pr()), \
                    patch.object(final, "resolve_replied", return_value=[]), \
                    patch.object(final, "read_pr", return_value=pr()), \
                    patch.object(final, "ensure_snapshot", return_value=pr()), \
                    patch.object(final, "read_reviews", return_value=True), \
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
                delete_staging=False, wait_seconds=0, poll_seconds=60, ci_seconds=0, measure_db=None,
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
                    patch.object(final, "require_main", return_value=pr()), \
                    patch.object(final, "retarget_time", return_value=None), \
                    patch.object(final, "ci_gate", return_value="passed"), \
                    patch.object(final, "wait_reviews", return_value=pr()), \
                    patch.object(final, "resolve_replied", return_value=[]), \
                    patch.object(final, "read_pr", return_value=pr()), \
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
