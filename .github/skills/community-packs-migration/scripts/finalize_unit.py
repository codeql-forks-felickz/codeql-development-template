#!/usr/bin/env python3
"""Gate a cloud unit locally, then optionally publish one signed squash upstream.

Requires a reviewed local spec from stage_unit.py and a clean, dedicated worktree.
By default this only checks the fork PR targets main, waits for review and CI, and runs local gates.
Only --confirm-upstream authorizes pushing a contribution branch to the fork and
opening a ready upstream PR. No command pushes to the upstream repository.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

import community_packs_migrate as cpm
import stage_unit as stage

CI_WORKFLOW = "Build CodeQL Packs"
COPILOT_LOGINS = {"copilot-pull-request-reviewer", "copilot-pull-request-reviewer[bot]"}
REVIEW_QUERY = """
query($owner:String!, $name:String!, $number:Int!, $cursor:String) {
  repository(owner:$owner, name:$name) {
    pullRequest(number:$number) {
      reviewThreads(first:100, after:$cursor) {
        pageInfo { hasNextPage endCursor }
        nodes {
          id
          isResolved
          comments(first:100) {
            pageInfo { hasNextPage }
            nodes { author { login } body }
          }
        }
      }
    }
  }
}
"""


def is_copilot(login: str | None) -> bool:
    return bool(login) and login.casefold() in COPILOT_LOGINS


CLEAN_BODY = re.compile(r"generated no (?:new )?comments", re.I)
BODY_FINDINGS = re.compile(r"low confidence|suppressed|unchanged (?:lines|code)|outside (?:of )?the diff", re.I)
# Current summary format: a verdict heading, then open and "previously missed" issues.
V2_MARKER = "<!-- ccr-overview-v2 -->"
V2_CLEAN = re.compile(r"^#{1,6} .*Approval recommended\s*$", re.M)
V2_FINDINGS = re.compile(r"previously missed|needs a closer look|changes recommended|human review|"
                         r"defer|could not review|wasn't able to review|unable to review|"
                         r"\b\d+ open issues?\b", re.I)


def thread_replied(thread: dict) -> bool:
    """A Copilot thread has a reply from someone other than the reviewer (or is not Copilot's)."""
    nodes = thread["comments"]["nodes"]
    first = next((i for i, c in enumerate(nodes) if is_copilot((c.get("author") or {}).get("login"))), None)
    if first is None:
        return True
    if thread["comments"]["pageInfo"]["hasNextPage"]:
        return False
    return any((c.get("author") or {}).get("login") and not is_copilot(c["author"]["login"])
               for c in nodes[first + 1:])


def thread_settled(thread: dict) -> bool:
    """A Copilot thread passes only when resolved after a reply from someone other than the reviewer."""
    return thread_replied(thread) and (thread["isResolved"] or not any(
        is_copilot((c.get("author") or {}).get("login")) for c in thread["comments"]["nodes"]))


def thread_ready(thread: dict) -> bool:
    """Settled, or replied and only waiting for the harness to resolve it after a clean round."""
    return thread_settled(thread) or thread_replied(thread)


def body_clean(body: str | None) -> bool:
    """Fail closed: findings outside the diff appear only in the body, so require an explicit clean summary."""
    body = body or ""
    if V2_MARKER in body:
        # The PR description summary is not a finding; scan the verdict and issue sections only.
        verdict = re.sub(r"<details>\s*<summary><strong>What changed in this PR</strong></summary>.*?</details>",
                         "", body, flags=re.S)
        return (bool(V2_CLEAN.search(verdict)) and "No open issues" in verdict
                and not V2_FINDINGS.search(verdict) and not BODY_FINDINGS.search(verdict))
    return bool(CLEAN_BODY.search(body)) and not BODY_FINDINGS.search(body)


def review_gate(head: str, reviews: list[dict], threads: list[dict], comments: list[dict],
                since: str | None = None, replied_ok: bool = False, waive_clean: bool = False) -> bool:
    """One clean Copilot round on head; with since, the round must postdate the retarget to main.
    With replied_ok, replied but unresolved threads count, so the harness may resolve them.
    waive_clean is a recorded human override: the round on head need not be clean, but every
    Copilot thread must still be replied to (and resolved before publishing)."""
    if not all((thread_ready if replied_ok else thread_settled)(t) for t in threads):
        return False
    rounds = sorted(
        [r for r in reviews if is_copilot((r.get("user") or {}).get("login"))
         and r.get("state") in ("APPROVED", "COMMENTED", "CHANGES_REQUESTED")
         and r.get("submitted_at")],
        key=lambda r: (r.get("submitted_at") or "", r["id"]))
    if not rounds or rounds[-1].get("commit_id") != head:
        return False
    # Retargeting changes the reviewed diff without changing head; older rounds saw a smaller diff.
    if since and rounds[-1]["submitted_at"] <= since:
        return False
    if waive_clean:
        return True
    if not body_clean(rounds[-1].get("body")):
        return False
    return not any(c.get("pull_request_review_id") == rounds[-1]["id"] for c in comments)


def record_waiver(state: Path, number: int, reason: str | None) -> bool:
    """Write the human override to the local state directory and log it; returns whether waived."""
    if not reason:
        return False
    if not reason.strip():
        raise ValueError("--waive-clean-review needs a reason")
    state.mkdir(parents=True, exist_ok=True)
    (state / f"{number}.waive-clean-review").write_text(
        f"{time.strftime('%Y-%m-%dT%H:%M:%S')} clean Copilot round waived: {reason.strip()}\n", encoding="utf-8")
    print(f"WAIVER: clean Copilot round waived for PR {number}: {reason.strip()}", file=sys.stderr)
    return True


def retarget_time(number: int) -> str | None:
    """When the base last changed (UTC ISO). Read from GitHub, so retries keep the requirement."""
    events = api_pages(f"repos/{stage.FORK}/issues/{number}/timeline")
    times = [e["created_at"] for e in events if e.get("event") == "base_ref_changed" and e.get("created_at")]
    return max(times) if times else None


def api_pages(endpoint: str) -> list[dict]:
    pages = stage.gh_json("api", "--paginate", "--slurp", endpoint + "?per_page=100")
    return [row for page in pages for row in page]


def read_pr(number: int) -> dict:
    return stage.gh_json("api", f"repos/{stage.FORK}/pulls/{number}")


def read_threads(number: int) -> list[dict]:
    owner, name = stage.FORK.split("/")
    threads, cursor = [], None
    while True:
        args = ["api", "graphql", "-f", f"query={REVIEW_QUERY}", "-F", f"owner={owner}",
                "-F", f"name={name}", "-F", f"number={number}"]
        if cursor:
            args += ["-f", f"cursor={cursor}"]
        response = stage.gh_json(*args)
        if response.get("errors"):
            raise ValueError("review thread query failed; cannot pass the review gate")
        connection = response["data"]["repository"]["pullRequest"]["reviewThreads"]
        threads += connection["nodes"]
        if not connection["pageInfo"]["hasNextPage"]:
            return threads
        cursor = connection["pageInfo"]["endCursor"]


def read_reviews(number: int, head: str, since: str | None = None, replied_ok: bool = False,
                 waive_clean: bool = False) -> bool:
    reviews = api_pages(f"repos/{stage.FORK}/pulls/{number}/reviews")
    comments = api_pages(f"repos/{stage.FORK}/pulls/{number}/comments")
    return review_gate(head, reviews, read_threads(number), comments, since, replied_ok, waive_clean)


RESOLVE = "mutation($id:ID!){resolveReviewThread(input:{threadId:$id}){thread{isResolved}}}"


def resolve_replied(number: int) -> list[str]:
    """Resolve Copilot threads that have a reply, once a clean round on head and CI have passed.
    Threads without a reply are never resolved here. Returns and logs the resolved thread ids."""
    resolved = []
    for thread in read_threads(number):
        if thread["isResolved"] or thread_settled(thread) or not thread_replied(thread):
            continue
        response = stage.gh_json("api", "graphql", "-f", f"query={RESOLVE}", "-f", f"id={thread['id']}")
        if response.get("errors") or not response["data"]["resolveReviewThread"]["thread"]["isResolved"]:
            raise ValueError(f"could not resolve review thread {thread['id']}")
        print(f"resolved replied Copilot thread {thread['id']} on PR {number}", file=sys.stderr)
        resolved.append(thread["id"])
    return resolved


def validate_pr(pr: dict, unit: str) -> None:
    if pr["state"] != "open":
        raise ValueError("fork PR must be open")
    if pr["head"]["repo"]["full_name"] != stage.FORK or pr["base"]["repo"]["full_name"] != stage.FORK:
        raise ValueError("both sides of the agent PR must be in the fork")
    if pr["base"]["ref"] not in ("main", f"staging/{unit}"):
        raise ValueError("unexpected agent PR base")


def require_main(number: int, unit: str, delete_staging: bool) -> dict:
    """stage_unit retargets the agent PR to main as soon as it opens; finalize only confirms it."""
    pr = read_pr(number)
    validate_pr(pr, unit)
    if pr["base"]["ref"] != "main":
        raise ValueError(f"fork PR must target main so CI and review cover the whole unit; run "
                         f"gh pr edit {number} -R {stage.FORK} --base main, wait for a new push "
                         "or review, then rerun (staging branch retained)")
    if delete_staging:
        stage.command("gh", "api", "--method", "DELETE",
                      f"repos/{stage.FORK}/git/refs/heads/staging/{unit}")
    return pr


def request_review_once(number: int, head: str, state: Path) -> bool:
    """Record intent before the API write so uncertain outcomes cannot be retried."""
    state.mkdir(parents=True, exist_ok=True)
    marker = state / f"{number}-{head}.requested"
    try:
        with marker.open("x", encoding="utf-8") as file:
            file.write("One manual review request attempted. Inspect GitHub before any recovery.\n")
    except FileExistsError:
        return False
    stage.command("gh", "api", "--method", "POST", f"repos/{stage.FORK}/pulls/{number}/requested_reviewers",
                  "-f", "reviewers[]=copilot-pull-request-reviewer[bot]")
    return True


def wait_reviews(number: int, unit: str, seconds: int, poll: int, state: Path,
                 since: str | None = None, waive_clean: bool = False) -> dict:
    deadline = time.monotonic() + seconds
    requested = False
    while True:
        pr = read_pr(number)
        validate_pr(pr, unit)
        if pr["base"]["ref"] != "main":
            raise ValueError("fork PR base changed during review")
        if read_reviews(number, pr["head"]["sha"], since, replied_ok=True, waive_clean=waive_clean):
            latest = read_pr(number)
            if latest["head"]["sha"] == pr["head"]["sha"]:
                return latest
        if time.monotonic() >= deadline:
            reviews = api_pages(f"repos/{stage.FORK}/pulls/{number}/reviews")
            exists = any(is_copilot((r.get("user") or {}).get("login")) and r.get("commit_id") == pr["head"]["sha"]
                         and (not since or (r.get("submitted_at") or "") > since)
                         for r in reviews)
            if not requested and not exists and request_review_once(number, pr["head"]["sha"], state):
                requested = True
                deadline = time.monotonic() + seconds
                continue
            raise ValueError("review gate pending: latest completed Copilot review must be on the current head, "
                             "submitted after the retarget to main, "
                             "with zero new inline comments, a clean summary, and every "
                             "Copilot thread replied to and resolved; "
                             "at most one manual request is recorded in the local review state")
        time.sleep(min(poll, max(0, deadline - time.monotonic())))


def checks_state(rollup: list[dict]) -> str:
    """pass, pending or fail for a PR head's own checks. Fork CI must be among them."""
    if not any(c.get("workflowName") == CI_WORKFLOW for c in rollup):
        return "pending"
    state = "pass"
    for check in rollup:
        if check.get("__typename") == "StatusContext":
            value = check.get("state")
            if value in ("PENDING", "EXPECTED"):
                state = "pending"
            elif value != "SUCCESS":
                return "fail"
        elif check.get("status") != "COMPLETED":
            state = "pending"
        elif check.get("conclusion") not in ("SUCCESS", "SKIPPED", "NEUTRAL"):
            return "fail"
    return state


def pr_ci_runs(sha: str) -> list[dict]:
    """pull_request runs of fork CI for this exact commit, newest first."""
    runs = stage.gh_json("api", f"repos/{stage.FORK}/actions/runs?event=pull_request&head_sha={sha}&per_page=50")
    return sorted([r for r in runs.get("workflow_runs", [])
                   if r.get("name") == CI_WORKFLOW and r.get("head_sha") == sha],
                  key=lambda r: (r.get("created_at") or "", r["id"]), reverse=True)


def reopen_once(number: int, sha: str, state: Path) -> bool:
    """A retarget does not fire pull_request CI, but close and reopen does. Once per head,
    with the intent recorded first so an uncertain outcome is never repeated."""
    state.mkdir(parents=True, exist_ok=True)
    try:
        with (state / f"{number}-{sha}.reopened").open("x", encoding="utf-8") as file:
            file.write("One close and reopen attempted to start CI. Check the PR is open.\n")
    except FileExistsError:
        return False
    stage.command("gh", "pr", "close", str(number), "-R", stage.FORK)
    try:
        stage.command("gh", "pr", "reopen", str(number), "-R", stage.FORK)
    except RuntimeError as exc:
        raise RuntimeError(f"fork PR {number} was closed to start CI but did not reopen ({exc}); "
                           f"run gh pr reopen {number} -R {stage.FORK}") from None
    return True


def rerun_once(run: dict, state: Path) -> bool:
    """Agent pushes can land in action_required, and the approve API refuses same-repository
    PRs, but `gh run rerun` starts the run the same way the UI approval does. Once per run id;
    a run that returns to action_required, or a rerun that fails, goes back to the human."""
    state.mkdir(parents=True, exist_ok=True)
    try:
        with (state / f"run-{run['id']}.rerun").open("x", encoding="utf-8") as file:
            file.write(f"gh run rerun attempted for {run['html_url']}\n")
    except FileExistsError:
        return False
    try:
        stage.command("gh", "run", "rerun", str(run["id"]), "-R", stage.FORK)
    except RuntimeError as exc:
        print(f"gh run rerun {run['id']} failed ({exc}); approve {run['html_url']}", file=sys.stderr)
        return False
    print(f"started action_required run with gh run rerun: {run['html_url']}", file=sys.stderr)
    return True


def ci_status(number: int, sha: str, state: Path) -> tuple[str, list[str]]:
    """pass, pending, fail or approve for the PR head, with the run URLs that matter.
    Only pull_request runs count: they are the ones shown in the PR checks."""
    runs = pr_ci_runs(sha)
    if not runs:
        reopen_once(number, sha, state)
        return "pending", []
    waiting = [r["html_url"] for r in runs if r.get("conclusion") == "action_required"]
    latest = runs[0]
    if latest.get("conclusion") == "action_required":
        if rerun_once(latest, state):
            return "pending", [latest["html_url"]]
        return "approve", waiting
    if latest.get("status") != "completed":
        return "pending", [latest["html_url"]]
    if latest.get("conclusion") != "success":
        return "fail", [latest["html_url"]]
    view = stage.gh_json("pr", "view", str(number), "-R", stage.FORK, "--json", "headRefOid,statusCheckRollup")
    if view["headRefOid"] != sha:
        raise ValueError("fork PR head changed while checking CI; rerun finalization")
    return checks_state(view.get("statusCheckRollup") or []), [latest["html_url"]]


def ci_gate(number: int, sha: str, seconds: int, poll: int, state: Path) -> str:
    """Require fork CI to pass in the PR's own checks on the reviewed head; returns the run URL."""
    deadline = time.monotonic() + seconds
    while True:
        status, urls = ci_status(number, sha, state)
        if status == "pass":
            return urls[0]
        if status == "fail":
            raise ValueError(f"fork PR checks failed on the reviewed head: {' '.join(urls)}")
        if status == "approve":
            # One gh run rerun was already tried or failed, so a human must click it.
            raise ValueError("fork CI is waiting for 'Approve and run workflows'; approve these runs, "
                             f"then rerun: {' '.join(urls)}")
        if time.monotonic() >= deadline:
            raise ValueError(f"no passing '{CI_WORKFLOW}' pull_request run on the reviewed head "
                             "before the timeout; rerun to keep waiting")
        time.sleep(min(poll, max(0, deadline - time.monotonic())))

AGENT_LOGINS = {"copilot", "copilot-swe-agent", "copilot-swe-agent[bot]"}


def require_test_evidence(body: str | None, head: str, comments: list[dict] = ()) -> None:
    """The agent must report its local `codeql test run` command and result for the pushed head,
    in the PR body or in one of its own PR comments (the cloud agent often cannot edit the body)."""
    sha = re.compile(rf"\b{re.escape(head[:7])}[0-9a-f]*\b")
    texts = [body or ""] + [c.get("body") or "" for c in comments
                            if ((c.get("user") or {}).get("login") or "").casefold() in AGENT_LOGINS]
    if not any("codeql test run" in text and sha.search(text) for text in texts):
        raise ValueError(f"fork PR body or an agent comment must show the local 'codeql test run' command "
                         f"and result for head {head[:12]}; ask the agent to run the tests and report them")


def require_clean(repo: Path) -> None:
    if stage.git(repo, "status", "--porcelain"):
        raise ValueError("dedicated checkout must be clean")


def check_template(repo: Path, body: str) -> None:
    """Keep structural template content; multiple templates need a human selection."""
    files = stage.git(repo, "ls-tree", "-r", "--name-only", "origin/main", "--", ".github").splitlines()
    templates = [p for p in files if p.lower() == ".github/pull_request_template.md"
                 or p.lower().startswith(".github/pull_request_template/")]
    if len(templates) > 1:
        raise ValueError("multiple PR templates: select and reconcile the body locally before publishing")
    if templates:
        text = stage.git(repo, "show", f"origin/main:{templates[0]}")
        structure = re.findall(r"^#{1,6} .+$|^\s*[-*] \[[ xX]\].+$|<!--[\s\S]*?-->", text, re.M)
        offset = 0
        for item in structure:
            # A completed checklist retains its wording.
            item = re.sub(r"\[[xX]\]", "[ ]", item)
            normalized = re.sub(r"\[[xX]\]", "[ ]", body)
            found = normalized.find(item, offset)
            if found < 0:
                raise ValueError("upstream body must preserve the PR template headings, comments and checklist")
            offset = found + len(item)


def ensure_snapshot(number: int, head: str, base: str) -> dict:
    pr = read_pr(number)
    if (pr["state"] != "open" or pr["head"]["sha"] != head
            or pr["base"]["ref"] != "main" or pr["base"]["sha"] != base):
        raise ValueError("fork PR changed during gates; rerun finalization")
    return pr


def finalize(args: argparse.Namespace) -> dict:
    if not re.fullmatch(r"[a-z][a-z0-9]*-\d{2,}", args.unit):
        raise ValueError("invalid unit identifier")
    stage.warn_without_private_deny()
    require_clean(args.ccp)
    if stage.git(args.ccp, "remote", "get-url", "origin") not in (
            f"https://github.com/{stage.FORK}.git", f"https://github.com/{stage.FORK}",
            f"git@github.com:{stage.FORK}.git"):
        raise ValueError("origin must be the configured public fork")
    state = args.review_state or args.spec.resolve().parent / "review-requests"
    if state.resolve().is_relative_to(args.ccp.resolve()):
        raise ValueError("--review-state must be outside the checkout")
    pr = require_main(args.pr, args.unit, args.delete_staging)
    since = retarget_time(args.pr)
    waived = record_waiver(state, args.pr, getattr(args, "waive_clean_review", None))
    pr = wait_reviews(args.pr, args.unit, args.wait_seconds, args.poll_seconds, state, since, waived)
    head, base = pr["head"]["sha"], pr["base"]["sha"]
    ci = ci_gate(args.pr, head, args.ci_seconds, args.poll_seconds, state)
    resolved = resolve_replied(args.pr)
    if read_pr(args.pr)["head"]["sha"] != head or not read_reviews(args.pr, head, since, waive_clean=waived):
        raise ValueError("review gate changed while resolving replied threads; rerun finalization")
    stage.git(args.ccp, "fetch", "origin", "main", f"refs/pull/{args.pr}/head")
    stage.git(args.ccp, "fetch", f"https://github.com/{stage.UPSTREAM}.git", "main")
    upstream = stage.git(args.ccp, "rev-parse", "FETCH_HEAD")
    if upstream != base or stage.git(args.ccp, "rev-parse", "origin/main") != base:
        raise ValueError("fork main and upstream main must match the reviewed base; sync and review again")
    stage.git(args.ccp, "checkout", "--detach", head)
    spec = json.loads(args.spec.read_text(encoding="utf-8"))
    if any(p.startswith(".github/ccp-input/") for p in stage.git(
            args.ccp, "ls-tree", "-r", "--name-only", head).splitlines()):
        raise ValueError("agent left unintegrated alternative inputs")
    stage.scan_tree(args.ccp, base)
    try:
        require_test_evidence(pr.get("body"), head)
    except ValueError:
        require_test_evidence(pr.get("body"), head, api_pages(f"repos/{stage.FORK}/issues/{args.pr}/comments"))
    stage.deny_text(pr["title"] + "\n" + (pr.get("body") or ""))
    stage.deny_text(stage.git(args.ccp, "log", "--format=%B", f"{base}..{head}"))
    checks = cpm.run_checks(spec, args.ccp, args.codeql, cpm.COMMON_DENY + cpm.extra_deny_names(),
                            False, threads=4, base=base)
    if not checks["ok"]:
        raise ValueError("local CodeQL gates failed; inspect the checkout locally (no private diagnostics exported)")
    if args.measure_db:
        measured = cpm.measure(spec, args.ccp, args.codeql, args.measure_db, args.measure_out,
                               timeout=1200, budget=60, blowup_tuples=1000000, threads=4, slots=1)
        if not measured["ok"] or measured.get("cost_class") != "low":
            raise ValueError("local corpus measure needs a performance decision")
    require_clean(args.ccp)
    stage.scan_tree(args.ccp, base)
    current = ensure_snapshot(args.pr, head, base)
    stage.deny_text(current["title"] + "\n" + (current.get("body") or ""))
    result = {"fork_pr": pr["html_url"], "head": head, "fork_ci": ci, "resolved_threads": resolved,
              "clean_review_waived": getattr(args, "waive_clean_review", None),
              "local_gates": "passed",
              "measure": "passed" if args.measure_db else "not requested", "upstream_pr": None}
    if not args.confirm_upstream:
        return result
    if not args.upstream_body or not args.title:
        raise ValueError("--confirm-upstream requires --title and --upstream-body")
    body = args.upstream_body.read_text(encoding="utf-8")
    check_template(args.ccp, body)
    # This one public link is required for history and review provenance.
    body += f"\n\nFull commit history and review discussion: {pr['html_url']}\n"
    stage.deny_text(body, allow_fork_link=True)
    stage.deny_text(args.title)
    if args.output_body.resolve().is_relative_to(args.ccp.resolve()):
        raise ValueError("--output-body must be outside the checkout")
    args.output_body.write_text(body, encoding="utf-8")
    message = f"{args.title}\n\n{stage.TRAILER}"
    stage.deny_text(message)
    tree = stage.git(args.ccp, "rev-parse", f"{head}^{{tree}}")
    squash = stage.git(args.ccp, "commit-tree", "-S", tree, "-p", base, "-m", message)
    if not cpm.commit_has_signature(args.ccp, squash):
        raise ValueError("signed squash required; no push was attempted")
    if stage.git(args.ccp, "rev-parse", f"{squash}^{{tree}}") != tree:
        raise ValueError("squash differs from the gated tree")
    # Recheck reviews and text immediately before the first publication.
    current = ensure_snapshot(args.pr, head, base)
    stage.deny_text(current["title"] + "\n" + (current.get("body") or ""))
    if not read_reviews(args.pr, head, since):
        raise ValueError("review gate changed before publication")
    branch = f"contribute/{args.unit}-{head[:12]}"
    stage.git(args.ccp, "push", "origin", f"{squash}:refs/heads/{branch}")
    # Recheck for a base change after push. Never retry an uncertain PR creation.
    if stage.gh_json("api", f"repos/{stage.UPSTREAM}/commits/main")["sha"] != base:
        raise ValueError("upstream main changed; contribution branch pushed but no upstream PR opened")
    url = stage.command("gh", "pr", "create", "-R", stage.UPSTREAM, "--base", "main",
                        "--head", f"{stage.FORK.split('/')[0]}:{branch}", "--title", args.title,
                        "--body-file", str(args.output_body))
    result["upstream_pr"] = url
    result["squash"] = squash
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unit")
    parser.add_argument("--pr", type=int, required=True, help="fork PR number")
    parser.add_argument("--ccp", type=Path, required=True, help="clean dedicated fork worktree")
    parser.add_argument("--spec", type=Path, required=True, help="local spec.json from staging")
    parser.add_argument("--codeql", type=Path, required=True)
    parser.add_argument("--wait-seconds", type=int, default=1800, help="review timeout, default 30 minutes")
    parser.add_argument("--poll-seconds", type=int, default=60)
    parser.add_argument("--ci-seconds", type=int, default=5400, help="fork CI timeout, default 90 minutes")
    parser.add_argument("--review-state", type=Path, help="local one-request markers, default beside --spec; retain across retries")
    parser.add_argument("--delete-staging", action="store_true", help="delete only after confirmed retarget")
    parser.add_argument("--measure-db", type=Path)
    parser.add_argument("--measure-out", type=Path)
    parser.add_argument("--confirm-upstream", action="store_true", help="explicit human approval to publish upstream")
    parser.add_argument("--waive-clean-review", metavar="REASON",
                        help="recorded human override: accept a non-clean Copilot round on head; every "
                             "thread must still be replied to and resolved, and CI and evidence still apply")
    parser.add_argument("--title")
    parser.add_argument("--upstream-body", type=Path, help="reviewed text preserving the upstream PR template")
    parser.add_argument("--output-body", type=Path, default=Path("upstream-body.final.md"))
    args = parser.parse_args(argv)
    if args.wait_seconds < 0 or args.poll_seconds < 1:
        parser.error("wait must be nonnegative and poll must be positive")
    if args.measure_db and not args.measure_out:
        parser.error("--measure-db requires --measure-out outside the checkout")
    if args.measure_out and args.measure_out.resolve().is_relative_to(args.ccp.resolve()):
        parser.error("--measure-out must be outside the checkout")
    try:
        print(json.dumps(finalize(args), indent=2))
    except (ValueError, RuntimeError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
