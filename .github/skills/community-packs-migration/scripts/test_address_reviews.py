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

    def test_earlier_manual_copilot_mentions_count_toward_the_cap(self):
        self.assertTrue(addr.is_nudge({"body": "@copilot please address the open threads"}))
        self.assertFalse(addr.is_nudge({"body": "Looks good"}))


class AgentState(unittest.TestCase):
    def test_busy_matches_this_pr_only_and_drops_the_inherited_token(self):
        url = pr()["html_url"]
        tasks = [{"pullRequestUrl": url, "state": "idle"},
                 {"pullRequestUrl": url.replace("/1", "/2"), "state": "in_progress"}]
        with patch.object(stage, "command", return_value=json.dumps(tasks)) as run:
            self.assertFalse(addr.agent_busy(url))
        self.assertNotIn("GH_TOKEN", run.call_args.kwargs["env"])


if __name__ == "__main__":
    unittest.main()
