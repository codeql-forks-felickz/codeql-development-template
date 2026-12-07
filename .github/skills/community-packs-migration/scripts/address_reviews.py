#!/usr/bin/env python3
"""Keep a fork PR's cloud agent working on its Copilot review threads until the gate passes.

Each poll: if the agent is busy, or the latest push has no Copilot review yet, wait.
If the gate passes, stop. If open Copilot threads remain and the agent is idle, post
one @copilot comment asking it to fix or explain, reply, and resolve each thread.
A new comment is posted only after a newer Copilot review round than the last one,
and at most --max-iterations times. Writes only comments to the fork PR.
"""

from __future__ import annotations

import argparse
import json
import sys
import time

import finalize_unit as final
import stage_unit as stage

MARKER = "<!-- address-reviews -->"
NUDGE = ("@copilot Please address every open Copilot code review thread on this PR, and any issue "
         "listed only in the latest Copilot review summary. For each one, either fix the code or "
         "explain why the finding does not apply, reply on the thread with what you did, and "
         "resolve it. Then push your changes.\n\n" + MARKER)
BUSY = {"queued", "in_progress"}


def is_nudge(comment: dict) -> bool:
    body = (comment.get("body") or "").lstrip()
    return MARKER in body or body.casefold().startswith("@copilot")


def agent_busy(url: str) -> bool:
    """gh agent-task needs gh's own login, so the inherited token is dropped."""
    tasks = json.loads(stage.command("gh", "agent-task", "list", "-L", "100", "--json",
                                     "pullRequestUrl,state", env=stage.oauth_env()))
    return any(t.get("pullRequestUrl") == url and t.get("state") in BUSY for t in tasks)


def copilot_rounds(reviews: list[dict]) -> list[dict]:
    return sorted([r for r in reviews if final.is_copilot((r.get("user") or {}).get("login"))
                   and r.get("submitted_at")], key=lambda r: (r["submitted_at"], r["id"]))


def decide(head: str, reviews: list[dict], threads: list[dict], comments: list[dict],
           nudges: list[dict], busy: bool, since: str | None, limit: int) -> str:
    """pass, wait, nudge or stop. Pure, so the policy is testable offline."""
    if final.review_gate(head, reviews, threads, comments, since):
        return "pass"
    rounds = copilot_rounds(reviews)
    if busy or not rounds or rounds[-1].get("commit_id") != head:
        return "wait"
    if all(final.thread_settled(t) for t in threads) and final.body_clean(rounds[-1].get("body")):
        return "wait"  # nothing for the agent; a clean review of the full diff is still due
    last = max((n["created_at"] for n in nudges), default="")
    if last and rounds[-1]["submitted_at"] <= last:
        return "wait"  # the agent already has this round's threads
    return "stop" if len(nudges) >= limit else "nudge"


def loop(number: int, unit: str, limit: int, poll: int, seconds: int) -> str:
    deadline = time.monotonic() + seconds
    while True:
        pr = final.read_pr(number)
        final.validate_pr(pr, unit)
        head = pr["head"]["sha"]
        reviews = final.api_pages(f"repos/{stage.FORK}/pulls/{number}/reviews")
        comments = final.api_pages(f"repos/{stage.FORK}/pulls/{number}/comments")
        nudges = [c for c in final.api_pages(f"repos/{stage.FORK}/issues/{number}/comments")
                  if is_nudge(c)]
        since = final.retarget_time(number)
        busy = agent_busy(pr["html_url"])
        action = decide(head, reviews, final.read_threads(number), comments, nudges,
                        busy, since, limit)
        print(f"{time.strftime('%H:%M:%S')} {pr['html_url']} head {head[:12]}: {action}", file=sys.stderr)
        # An idle agent's head is final until the next nudge; fork CI ignores PRs based on staging.
        if not busy and action != "nudge" and final.dispatch_ci(pr["head"]["ref"], head):
            print(f"dispatched fork CI on {pr['head']['ref']} for {head[:12]}", file=sys.stderr)
        if action == "pass":
            return "pass"
        if action == "stop":
            raise ValueError(f"open Copilot threads remain after {limit} requests; a human decides next")
        if action == "nudge":
            stage.command("gh", "pr", "comment", str(number), "-R", stage.FORK, "--body", NUDGE)
        if time.monotonic() >= deadline:
            raise ValueError("timed out before the review gate passed; rerun to continue")
        time.sleep(poll)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unit")
    parser.add_argument("--pr", type=int, required=True, help="fork PR number")
    parser.add_argument("--max-iterations", type=int, default=5, help="most @copilot requests per PR")
    parser.add_argument("--poll-seconds", type=int, default=120)
    parser.add_argument("--timeout-seconds", type=int, default=4 * 3600)
    args = parser.parse_args(argv)
    if args.max_iterations < 1 or args.poll_seconds < 1:
        parser.error("--max-iterations and --poll-seconds must be positive")
    try:
        print(loop(args.pr, args.unit, args.max_iterations, args.poll_seconds, args.timeout_seconds))
    except (ValueError, RuntimeError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
