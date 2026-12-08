"""Offline tests. Run: python -m unittest test_address_reviews"""

import json
import unittest
from unittest.mock import patch

import address_reviews as addr
import stage_unit as stage
from test_finalize_unit import BOT, pr, review

FINDINGS = "Copilot reviewed 3 files and generated 2 comments."


def thread(resolved=False, replied=False):
    nodes = [{"author": {"login": BOT}}] + ([{"author": {"login": "copilot-swe-agent"}}] if replied else [])
    return {"isResolved": resolved, "comments": {"nodes": nodes, "pageInfo": {"hasNextPage": False}}}


def nudge(minute):
    return {"created_at": f"2026-12-07T12:{minute:02}:00Z", "body": addr.NUDGE}


class Decide(unittest.TestCase):
    def test_idle_agent_with_open_threads_on_reviewed_head_is_nudged(self):
        self.assertEqual(addr.decide("head", [review(1, body=FINDINGS)], [thread()], [], [], False, None, 5),
                         "nudge")

    def test_busy_agent_or_unreviewed_push_waits(self):
        self.assertEqual(addr.decide("head", [review(1, body=FINDINGS)], [thread()], [], [], True, None, 5),
                         "wait")
        self.assertEqual(addr.decide("new", [review(1, body=FINDINGS)], [thread()], [], [], False, None, 5),
                         "wait")

    def test_no_second_nudge_until_a_newer_review_round(self):
        rounds = [review(1, body=FINDINGS)]
        self.assertEqual(addr.decide("head", rounds, [thread()], [], [nudge(2)], False, None, 5), "wait")
        rounds.append(review(3, body=FINDINGS))
        self.assertEqual(addr.decide("head", rounds, [thread()], [], [nudge(2)], False, None, 5), "nudge")

    def test_cap_stops_and_findings_only_in_the_summary_still_nudge(self):
        self.assertEqual(addr.decide("head", [review(9, body=FINDINGS)], [thread()], [],
                                     [nudge(1), nudge(2)], False, None, 2), "stop")
        missed = "Copilot reviewed 2 files and generated no new comments. 1 comment suppressed due to low confidence."
        self.assertEqual(addr.decide("head", [review(1, body=missed)], [], [], [], False, None, 5), "nudge")

    def test_clean_gate_passes_and_settled_clean_pre_retarget_round_waits(self):
        settled = [thread(resolved=True, replied=True)]
        self.assertEqual(addr.decide("head", [review(5)], settled, [], [], False, None, 5), "pass")
        self.assertEqual(addr.decide("head", [review(5)], settled, [], [], False,
                                     "2026-12-07T12:30:00Z", 5), "wait")

    def test_ci_must_pass_and_failing_checks_on_a_clean_round_nudge(self):
        settled = [thread(resolved=True, replied=True)]
        self.assertEqual(addr.decide("head", [review(5)], settled, [], [], False, None, 5, "pending"), "wait")
        self.assertEqual(addr.decide("head", [review(5)], settled, [], [], False, None, 5, "fail"), "nudge")

    def test_replied_but_unresolved_threads_do_not_nudge_and_pass_with_ci(self):
        replied = [thread(replied=True)]
        self.assertEqual(addr.decide("head", [review(5)], replied, [], [], False, None, 5, "pending"), "wait")
        self.assertEqual(addr.decide("head", [review(5)], replied, [], [], False, None, 5), "pass")

    def test_clean_round_and_ci_without_test_evidence_nudges_instead_of_passing(self):
        settled = [thread(resolved=True, replied=True)]
        self.assertEqual(addr.decide("head", [review(5)], settled, [], [], False, None, 5, "pass", False),
                         "nudge")
        self.assertEqual(addr.decide("head", [review(5)], settled, [], [], False, None, 5, "pending", False),
                         "wait")
        self.assertIn("codeql test run", addr.NUDGE)

    def test_failed_task_after_the_last_nudge_retries_without_a_new_round(self):
        rounds = [review(1, body=FINDINGS)]
        self.assertEqual(addr.decide("head", rounds, [thread()], [], [nudge(2)], False, None, 5,
                                     retry=True), "nudge")
        failed = [{"state": "failed", "createdAt": "2026-12-07T12:03:00Z"}]
        self.assertTrue(addr.failed_after(failed, [nudge(2)]))
        self.assertFalse(addr.failed_after(failed, [nudge(2), nudge(4)]))
        self.assertFalse(addr.failed_after([{"state": "completed", "createdAt": "2026-12-07T12:03:00Z"}],
                                           [nudge(2)]))

    def test_waived_clean_round_passes_only_when_every_thread_is_replied(self):
        rounds = [review(5, body=FINDINGS)]
        self.assertEqual(addr.decide("head", rounds, [thread(replied=True)], [], [], False, None, 5,
                                     waive_clean=True), "pass")
        self.assertEqual(addr.decide("head", rounds, [thread()], [], [], False, None, 5,
                                     waive_clean=True), "nudge")
        self.assertEqual(addr.decide("head", rounds, [thread(replied=True)], [], [], False, None, 5,
                                     "fail", waive_clean=True), "nudge")

    def test_earlier_manual_copilot_mentions_count_toward_the_cap(self):
        self.assertTrue(addr.is_nudge({"body": "@copilot please address the open threads"}))
        self.assertFalse(addr.is_nudge({"body": "Looks good"}))


class AgentState(unittest.TestCase):
    LOG = "\n".join(f"Validate test results\tValidate test results\t2026-12-07T21:25:21Z {line}" for line in [
        "PASS 8/10", "ERROR: The following tests failed:", "{",
        '  "test": "/home/runner/work/Packs/Packs/csharp/test/security/CWE-942/Credentials.qlref",',
        '  "pass": false,', '  "failureStage": "RESULT",',
        '  "expected": "/home/runner/work/Packs/Packs/csharp/test/security/CWE-942/Credentials.expected",',
        '  "diff": ["-| a |", "+| b |"]', "}", "{",
        '  "test": "/home/runner/work/Packs/Packs/csharp/test/security/CWE-942/Other.qlref",',
        '  "pass": true,', "}", "{",
        '  "test": "/home/runner/work/Packs/Packs/csharp/test/audit/Broken.qlref",',
        '  "pass": false,', '  "failureStage": "COMPILATION",', "}"])

    def test_failing_expected_files_and_test_dirs_are_parsed_from_the_ci_log(self):
        paths = addr.failing_tests(self.LOG)
        self.assertEqual(paths, ["csharp/test/security/CWE-942/Credentials.expected",
                                 "csharp/test/audit/Broken.qlref"])
        self.assertEqual(addr.test_command(paths),
                         "codeql test run --threads=4 csharp/test/audit csharp/test/security/CWE-942")

    def test_failure_note_names_the_tests_and_ignores_unreadable_logs(self):
        with patch.object(stage, "command", return_value=self.LOG) as run:
            note = addr.ci_failure_note(["https://github.com/o/r/actions/runs/47916108109"])
        self.assertEqual(run.call_args.args[:4], ("gh", "run", "view", "47916108109"))
        self.assertIn("`csharp/test/security/CWE-942/Credentials.expected`", note)
        self.assertIn("codeql test run --threads=4 csharp/test/audit", note)
        with patch.object(stage, "command", side_effect=RuntimeError("gone")):
            self.assertEqual(addr.ci_failure_note(["https://ci/runs/1"]), "")
        self.assertEqual(addr.ci_failure_note([]), "")

    def test_transient_read_failures_retry_then_stop(self):
        with patch.object(addr.final, "read_pr", side_effect=RuntimeError("gh api failed")) as read, \
                patch.object(addr.time, "sleep"):
            with self.assertRaisesRegex(RuntimeError, "gh api failed"):
                addr.loop(1, "cs-07", 5, 1, 3600, addr.Path("unused"))
        self.assertEqual(read.call_count, addr.TRANSIENT_LIMIT)

    def test_busy_matches_this_pr_only_and_drops_the_inherited_token(self):
        url = pr()["html_url"]
        tasks = [{"pullRequestUrl": url, "state": "idle"},
                 {"pullRequestUrl": url.replace("/1", "/2"), "state": "in_progress"}]
        with patch.object(stage, "command", return_value=json.dumps(tasks)) as run:
            self.assertFalse(addr.agent_busy(url))
        self.assertNotIn("GH_TOKEN", run.call_args.kwargs["env"])


if __name__ == "__main__":
    unittest.main()
