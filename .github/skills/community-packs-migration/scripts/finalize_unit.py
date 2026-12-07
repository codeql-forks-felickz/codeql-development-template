#!/usr/bin/env python3
"""Gate a cloud unit locally, then optionally publish one signed squash upstream.

Requires a reviewed local spec from stage_unit.py and a clean, dedicated worktree.
By default this only retargets the fork PR, waits for review, and runs local gates.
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

COPILOT_LOGINS = {"copilot-pull-request-reviewer", "copilot-pull-request-reviewer[bot]"}
REVIEW_QUERY = """
query($owner:String!, $name:String!, $number:Int!, $cursor:String) {
  repository(owner:$owner, name:$name) {
    pullRequest(number:$number) {
      reviewThreads(first:100, after:$cursor) {
        pageInfo { hasNextPage endCursor }
        nodes {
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


def thread_settled(thread: dict) -> bool:
    """A Copilot thread passes only when resolved after a reply from someone other than the reviewer."""
    nodes = thread["comments"]["nodes"]
    first = next((i for i, c in enumerate(nodes) if is_copilot((c.get("author") or {}).get("login"))), None)
    if first is None:
        return True
    if not thread["isResolved"] or thread["comments"]["pageInfo"]["hasNextPage"]:
        return False
    return any((c.get("author") or {}).get("login") and not is_copilot(c["author"]["login"])
               for c in nodes[first + 1:])


def body_clean(body: str | None) -> bool:
    """Fail closed: findings outside the diff appear only in the body, so require an explicit clean summary."""
    body = body or ""
    return bool(CLEAN_BODY.search(body)) and not BODY_FINDINGS.search(body)


def review_gate(head: str, reviews: list[dict], threads: list[dict], comments: list[dict]) -> bool:
    if not all(thread_settled(t) for t in threads):
        return False
    rounds = sorted(
        [r for r in reviews if is_copilot((r.get("user") or {}).get("login"))
         and r.get("state") in ("APPROVED", "COMMENTED", "CHANGES_REQUESTED")
         and r.get("submitted_at")],
        key=lambda r: (r.get("submitted_at") or "", r["id"]))
    if not rounds or rounds[-1].get("commit_id") != head or not body_clean(rounds[-1].get("body")):
        return False
    return not any(c.get("pull_request_review_id") == rounds[-1]["id"] for c in comments)


def api_pages(endpoint: str) -> list[dict]:
    pages = stage.gh_json("api", "--paginate", "--slurp", endpoint + "?per_page=100")
    return [row for page in pages for row in page]


def read_pr(number: int) -> dict:
    return stage.gh_json("api", f"repos/{stage.FORK}/pulls/{number}")


def read_reviews(number: int, head: str) -> bool:
    reviews = api_pages(f"repos/{stage.FORK}/pulls/{number}/reviews")
    comments = api_pages(f"repos/{stage.FORK}/pulls/{number}/comments")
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
            break
        cursor = connection["pageInfo"]["endCursor"]
    return review_gate(head, reviews, threads, comments)


def validate_pr(pr: dict, unit: str) -> None:
    if pr["state"] != "open":
        raise ValueError("fork PR must be open")
    if pr["head"]["repo"]["full_name"] != stage.FORK or pr["base"]["repo"]["full_name"] != stage.FORK:
        raise ValueError("both sides of the agent PR must be in the fork")
    if pr["base"]["ref"] not in ("main", f"staging/{unit}"):
        raise ValueError("unexpected agent PR base")


def retarget(number: int, unit: str, delete_staging: bool) -> dict:
    pr = read_pr(number)
    validate_pr(pr, unit)
    if pr["base"]["ref"] != "main":
        stage.command("gh", "pr", "edit", str(number), "-R", stage.FORK, "--base", "main")
        pr = read_pr(number)
        validate_pr(pr, unit)
    if pr["base"]["ref"] != "main":
        raise ValueError("retarget was not confirmed; staging branch retained")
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


def wait_reviews(number: int, unit: str, seconds: int, poll: int, state: Path) -> dict:
    deadline = time.monotonic() + seconds
    requested = False
    while True:
        pr = read_pr(number)
        validate_pr(pr, unit)
        if pr["base"]["ref"] != "main":
            raise ValueError("fork PR base changed during review")
        if read_reviews(number, pr["head"]["sha"]):
            latest = read_pr(number)
            if latest["head"]["sha"] == pr["head"]["sha"]:
                return latest
        if time.monotonic() >= deadline:
            reviews = api_pages(f"repos/{stage.FORK}/pulls/{number}/reviews")
            exists = any(is_copilot((r.get("user") or {}).get("login")) and r.get("commit_id") == pr["head"]["sha"]
                         for r in reviews)
            if not requested and not exists and request_review_once(number, pr["head"]["sha"], state):
                requested = True
                deadline = time.monotonic() + seconds
                continue
            raise ValueError("review gate pending: latest completed Copilot review must be on the current head "
                             "with zero new inline comments, a body that reports no comments, and every "
                             "Copilot thread replied to and resolved; "
                             "at most one manual request is recorded in the local review state")
        time.sleep(min(poll, max(0, deadline - time.monotonic())))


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
    pr = retarget(args.pr, args.unit, args.delete_staging)
    pr = wait_reviews(args.pr, args.unit, args.wait_seconds, args.poll_seconds, state)
    head, base = pr["head"]["sha"], pr["base"]["sha"]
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
    result = {"fork_pr": pr["html_url"], "head": head, "local_gates": "passed",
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
    if not read_reviews(args.pr, head):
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
    parser.add_argument("--review-state", type=Path, help="local one-request markers, default beside --spec; retain across retries")
    parser.add_argument("--delete-staging", action="store_true", help="delete only after confirmed retarget")
    parser.add_argument("--measure-db", type=Path)
    parser.add_argument("--measure-out", type=Path)
    parser.add_argument("--confirm-upstream", action="store_true", help="explicit human approval to publish upstream")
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
