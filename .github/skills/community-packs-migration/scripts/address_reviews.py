#!/usr/bin/env python3
"""Keep a fork PR's cloud agent working until its review and CI gates pass.

Each poll: if the agent is busy, or the latest push has no Copilot review yet, wait.
If the review gate passes and the PR's own checks pass, stop. If open Copilot findings
or failing checks remain and the agent is idle, post one @copilot comment asking it to
fix or explain, reply, resolve, and make CI pass. A new comment is posted only after a
newer Copilot review round than the last one, and at most --max-iterations times.
Writes only comments to the fork PR.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
import time
from pathlib import Path, PurePosixPath

import finalize_unit as final
import stage_unit as stage

MARKER = "<!-- address-reviews -->"
NUDGE = ("@copilot Please address every open Copilot code review thread on this PR, and any issue "
         "listed only in the latest Copilot review summary. For each one, either fix the code or "
         "explain why the finding does not apply, reply on the thread with what you did, and "
         "resolve it. Also fix any failing checks on this PR. Before pushing, run `codeql test run "
         "--threads=4` on every test directory of the query and make it pass. Commit and push each "
         "fix as soon as its tests pass; the session has a time limit and unpushed work is lost. "
         "After the final push, update the PR description (or, if you cannot, post a PR comment) "
         "with the exact test command, the pushed head commit SHA and the final "
         "result.\n\n" + MARKER)
TRANSIENT_LIMIT = 5
ENDED_UNFINISHED = {"failed", "cancelled", "canceled", "timed_out"}
RETRY_NOTE = ("\n\nYour previous session ended (for example at the time limit) before pushing. "
              "Work in small steps: commit and push each fix as soon as its tests pass, and "
              "post the test command, pushed head SHA and result as a PR comment.")
BUSY = {"queued", "in_progress"}
TEST_ENTRY = re.compile(r'"test":\s*"([^"]+)"')
FAILED = re.compile(r'"pass":\s*false')
EXPECTED = re.compile(r'"expected":\s*"([^"]+)"')
RUNNER_ROOT = re.compile(r"^.*?/work/[^/]+/[^/]+/")


def failing_tests(log: str) -> list[str]:
    """Repository paths of the .expected files (or tests) that failed in a CI log, in order."""
    records: list[dict] = []
    for line in log.splitlines():
        if match := TEST_ENTRY.search(line):
            records.append({"test": match.group(1), "failed": False, "expected": None})
        elif records and FAILED.search(line):
            records[-1]["failed"] = True
        elif records and (match := EXPECTED.search(line)):
            records[-1]["expected"] = match.group(1)
    found: list[str] = []
    for record in records:
        path = RUNNER_ROOT.sub("", record["expected"] or record["test"])
        if record["failed"] and path not in found:
            found.append(path)
    return found


def test_command(paths: list[str]) -> str:
    dirs = sorted({str(PurePosixPath(p).parent) for p in paths})
    return "codeql test run --threads=4 " + " ".join(dirs)


def ci_failure_note(urls: list[str]) -> str:
    """Failing test files from the failed run's log, so the agent fixes them locally first."""
    run_id = (urls[0].rstrip("/").rsplit("/", 1)[-1]) if urls else ""
    if not run_id.isdigit():
        return ""
    try:
        log = stage.command("gh", "run", "view", run_id, "-R", stage.FORK, "--log-failed")
    except RuntimeError:
        return ""
    paths = failing_tests(log)
    if not paths:
        return ""
    return ("\n\nCI failed these tests:\n" + "".join(f"- `{p}`\n" for p in paths)
            + f"\nReproduce and fix locally before pushing (CI takes about 25 minutes):\n"
            f"`{test_command(paths)}`\nRun every test directory of the query, not only one test, "
            "and paste the command and final result for the pushed head in the PR description.")


def is_nudge(comment: dict) -> bool:
    body = (comment.get("body") or "").lstrip()
    return MARKER in body or body.casefold().startswith("@copilot")


def agent_tasks(url: str) -> list[dict]:
    """This PR's agent tasks. gh agent-task needs gh's own login, so the inherited token is dropped."""
    tasks = json.loads(stage.command("gh", "agent-task", "list", "-L", "100", "--json",
                                     "pullRequestUrl,state,createdAt", env=stage.oauth_env()))
    return [t for t in tasks if t.get("pullRequestUrl") == url]


def agent_busy(url: str) -> bool:
    return any(t.get("state") in BUSY for t in agent_tasks(url))


def failed_after(tasks: list[dict], nudges: list[dict]) -> bool:
    """The newest task, started after the last nudge, ended without finishing (for example the
    59 minute timeout), so the last request was never delivered as a push."""
    if not tasks or not nudges:
        return False
    latest = max(tasks, key=lambda t: t.get("createdAt") or "")
    last = max(n["created_at"] for n in nudges)
    return latest.get("state") in ENDED_UNFINISHED and (latest.get("createdAt") or "") >= last


def copilot_rounds(reviews: list[dict]) -> list[dict]:
    return sorted([r for r in reviews if final.is_copilot((r.get("user") or {}).get("login"))
                   and r.get("submitted_at")], key=lambda r: (r["submitted_at"], r["id"]))


def decide(head: str, reviews: list[dict], threads: list[dict], comments: list[dict],
           nudges: list[dict], busy: bool, since: str | None, limit: int, checks: str = "pass",
           evidence: bool = True, retry: bool = False, waive_clean: bool = False) -> str:
    """pass, wait, nudge or stop. checks is the PR head's pass, pending or fail state;
    evidence is whether local test results for head were reported; retry is whether the task
    for the last nudge ended unfinished. Pure, so testable offline."""
    if (final.review_gate(head, reviews, threads, comments, since, replied_ok=True, waive_clean=waive_clean)
            and checks == "pass"
            and evidence):
        return "pass"
    rounds = copilot_rounds(reviews)
    if busy or not rounds or rounds[-1].get("commit_id") != head:
        return "wait"
    if (all(final.thread_ready(t) for t in threads) and (waive_clean or final.body_clean(rounds[-1].get("body")))
            and checks != "fail" and (evidence or checks != "pass")):
        return "wait"  # nothing for the agent; a clean review or CI result is still due
    last = max((n["created_at"] for n in nudges), default="")
    if last and rounds[-1]["submitted_at"] <= last and not retry:
        return "wait"  # the agent already has this round's threads
    return "stop" if len(nudges) >= limit else "nudge"


def loop(number: int, unit: str, limit: int, poll: int, seconds: int, state: Path,
         waive: str | None = None) -> str:
    waived = final.record_waiver(state, number, waive)
    deadline = time.monotonic() + seconds
    failures = 0
    while True:
        try:
            pr = final.read_pr(number)
            final.validate_pr(pr, unit)
            head = pr["head"]["sha"]
            reviews = final.api_pages(f"repos/{stage.FORK}/pulls/{number}/reviews")
            comments = final.api_pages(f"repos/{stage.FORK}/pulls/{number}/comments")
            issue_comments = final.api_pages(f"repos/{stage.FORK}/issues/{number}/comments")
            nudges = [c for c in issue_comments if is_nudge(c)]
            since = final.retarget_time(number)
            tasks = agent_tasks(pr["html_url"])
            busy = any(t.get("state") in BUSY for t in tasks)
            retry = failed_after(tasks, nudges)
            # CI is read only for an idle agent, whose head is final; ci_status may close and
            # reopen the PR once when the head has no pull_request run.
            checks, urls = ("pending", []) if busy else final.ci_status(number, head, state)
            threads = final.read_threads(number)
        except RuntimeError as exc:
            # Reads only: a transient gh or network failure retries; repeated failures stop.
            failures += 1
            if failures >= TRANSIENT_LIMIT:
                raise
            print(f"{time.strftime('%H:%M:%S')} read failed ({exc}); retry {failures}/{TRANSIENT_LIMIT}",
                  file=sys.stderr)
            time.sleep(poll)
            continue
        failures = 0
        try:
            final.require_test_evidence(pr.get("body"), head, issue_comments)
            evidence = True
        except ValueError:
            evidence = False
        action = decide(head, reviews, threads, comments, nudges, busy, since, limit, checks, evidence, retry, waived)
        print(f"{time.strftime('%H:%M:%S')} {pr['html_url']} head {head[:12]} checks {checks} "
              f"evidence {evidence} retry {retry}: {action}",
              file=sys.stderr)
        if action == "pass":
            # Replied threads are resolved only now: clean round on head and CI passed.
            final.resolve_replied(number)
            if final.read_pr(number)["head"]["sha"] != head or not final.read_reviews(number, head, since, waive_clean=waived):
                raise ValueError("review gate changed while resolving replied threads; rerun")
            return "pass"
        if action == "stop":
            raise ValueError(f"open Copilot findings or failing checks remain after {limit} requests; a human decides next")
        if action == "nudge":
            note = ci_failure_note(urls) if checks == "fail" else ""
            note += RETRY_NOTE if retry else ""
            body = NUDGE.replace("\n\n" + MARKER, note + "\n\n" + MARKER)
            stage.command("gh", "pr", "comment", str(number), "-R", stage.FORK, "--body", body)
        elif checks == "approve":
            raise ValueError("fork CI is waiting for 'Approve and run workflows'; approve these runs, "
                             f"then rerun: {' '.join(urls)}")
        if time.monotonic() >= deadline:
            raise ValueError("timed out before the review and CI gates passed; rerun to continue")
        time.sleep(poll)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unit")
    parser.add_argument("--pr", type=int, required=True, help="fork PR number")
    parser.add_argument("--max-iterations", type=int, default=5, help="most @copilot requests per PR")
    parser.add_argument("--poll-seconds", type=int, default=120)
    parser.add_argument("--timeout-seconds", type=int, default=4 * 3600)
    parser.add_argument("--state-dir", type=Path, default=Path(tempfile.gettempdir()) / "ccp-review-state",
                        help="records the one close and reopen per head that starts CI")
    parser.add_argument("--waive-clean-review", metavar="REASON",
                        help="recorded human override, as in finalize_unit.py")
    args = parser.parse_args(argv)
    if args.max_iterations < 1 or args.poll_seconds < 1:
        parser.error("--max-iterations and --poll-seconds must be positive")
    try:
        print(loop(args.pr, args.unit, args.max_iterations, args.poll_seconds, args.timeout_seconds,
                   args.state_dir, args.waive_clean_review))
    except (ValueError, RuntimeError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
