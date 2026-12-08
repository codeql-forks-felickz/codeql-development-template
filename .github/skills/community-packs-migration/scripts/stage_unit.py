#!/usr/bin/env python3
"""Stage a reconciled unit in the public fork and hand it to its cloud agent.

All private inputs and reports stay in --work, outside the checkout. CCP_EXTRA_DENY
is optional and read only from the environment, never serialized or included in
diagnostics; when it is empty a warning is printed and the built-in scans still run.
--dry-run performs local preparation but never pushes or creates an agent task.
"""

from __future__ import annotations

import argparse
import base64
import copy
import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path, PurePosixPath
from string import Template
from urllib.parse import quote

import community_packs_migrate as cpm

FORK = "codeql-forks-felickz/CodeQL-Community-Packs"
UPSTREAM = "GitHubSecurityLab/CodeQL-Community-Packs"
SOURCE = "codeql-forks-felickz/codeql-development-template"
TRAILER = "Co-authored-by: Copilot App <223556219+Copilot@users.noreply.github.com>"


def oauth_env() -> dict[str, str]:
    """gh agent-task needs gh's own OAuth login; an inherited token makes it refuse."""
    return {k: v for k, v in os.environ.items() if k not in ("GH_TOKEN", "GITHUB_TOKEN")}


def command(*args: str, cwd: Path | None = None, env: dict[str, str] | None = None) -> str:
    proc = subprocess.run(list(args), cwd=cwd, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", env=env)
    if proc.returncode:
        if args[0] == "git" and ("commit" in args or "commit-tree" in args) and re.search(
                r"sign(?:ing)? failed|failed to fill whole buffer|1password|op-ssh-sign",
                proc.stderr, re.I):
            raise RuntimeError("git signing failed; unlock 1Password and retry locally. "
                               "No unsigned fallback or push was attempted")
        # Remote errors can echo supplied content. Do not copy them into a public report.
        raise RuntimeError(f"{args[0]} {args[1]} failed (exit {proc.returncode}); inspect locally")
    return proc.stdout.strip()


def gh_json(*args: str):
    return json.loads(command("gh", *args))


def git(repo: Path, *args: str) -> str:
    return command("git", "-C", str(repo), *args)


def safe_path(value: str) -> str:
    path = PurePosixPath(value)
    if not value or path.is_absolute() or "\\" in value or ":" in value or any(
            part in (".", "..", ".git") for part in value.split("/")):
        raise ValueError("unsafe repository path")
    return value


def select_unit(manifest: dict, name: str) -> dict:
    if not re.fullmatch(r"[a-z][a-z0-9]*-\d{2,}", name):
        raise ValueError("unit must have a neutral identifier such as cs-01")
    matches = [u for u in manifest["units"] if u["unit"] == name]
    if len(matches) != 1:
        raise ValueError("unit must occur exactly once in the manifest")
    unit = matches[0]
    for path in [unit["path"], *[m["target"] for m in unit.get("models", [])],
                 *unit.get("extra_files", [])]:
        safe_path(path)
    if unit.get("test_dir"):
        safe_path(unit["test_dir"].rstrip("/"))
    return unit


def deny_text(text: str, *, allow_fork_link: bool = False) -> None:
    """Fail closed without ever returning a denied term, line, or matched content."""
    for term in cpm.extra_deny_names():
        if term.casefold() in text.casefold():
            raise ValueError("private deny-list scan failed; inspect the input locally")
    if allow_fork_link:
        text = re.sub(rf"https://github\.com/{re.escape(FORK)}/pull/\d+\b", "", text)
    for term in cpm.COMMON_DENY:
        if term.casefold() in text.casefold():
            raise ValueError("provenance scan failed; neutralize the input locally")
    if "\u2013" in text or "\u2014" in text:
        raise ValueError("use ASCII punctuation instead of long dashes")
    for pattern, _ in cpm.SECRET_PATTERNS:
        if pattern.search(text):
            raise ValueError("secret scan failed; inspect the input locally")
    for pattern, _, in_file, in_prose in cpm.INTERNAL_PATTERNS:
        if "fail" in (in_file, in_prose) and pattern.search(text):
            raise ValueError("disclosure scan failed; inspect the input locally")


def scan_tree(repo: Path, base: str) -> None:
    """Inspect both sides of the full diff, including deletions, paths and binary data."""
    diff = command("git", "-C", str(repo), "diff", "--binary", "--no-ext-diff", base)
    deny_text(diff)
    for rel in cpm.changed_paths(repo, base):
        safe_path(rel)
        deny_text(rel)
        path = repo / rel
        if path.is_file():
            data = path.read_bytes()
            if cpm.is_binary(data):
                raise ValueError("binary payload requires manual review")
            deny_text(data.decode("utf-8"))


def fetch_files(pr: int) -> dict[str, bytes]:
    meta = gh_json("api", f"repos/{SOURCE}/pulls/{pr}")
    sha = meta["head"]["sha"]
    pages = gh_json("api", "--paginate", "--slurp", f"repos/{SOURCE}/pulls/{pr}/files?per_page=100")
    rows = [row for page in pages for row in page]
    # GitHub truncates the files endpoint at 3000 files.
    if len(rows) != meta["changed_files"]:
        raise ValueError("incomplete pull request file listing")
    files = {}
    for row in rows:
        path = safe_path(row["filename"])
        if row["status"] == "removed" or cpm.classify(path)["kind"] in ("skip", "other"):
            continue
        item = gh_json("api", f"repos/{SOURCE}/contents/{quote(path)}?ref={sha}")
        if item.get("encoding") != "base64" or item.get("type") != "file":
            raise ValueError("source file is not a supported regular file")
        files[path] = base64.b64decode(item["content"], validate=False)
    return files


def source_query(files: dict[str, bytes], stem: str) -> str:
    matches = [p for p in files if cpm.classify(p)["kind"] == "query" and PurePosixPath(p).stem == stem]
    if len(matches) != 1:
        raise ValueError("source key must name exactly one query file")
    return matches[0]


def unit_plan(unit: dict, files: dict[str, bytes], key: str, replacements: list[str]) -> dict:
    pr, stem = key.split(":", 1)
    # The key names the query file, whose directory may differ from its stem (grouped queries).
    source = source_query(files, stem)
    directory = cpm.classify(source)["dir"]
    options = argparse.Namespace(
        only=sorted({directory, stem}), precision=unit["precision"], experimental=True,
        placement=unit["group"], cwe=f"CWE-{int(unit['cwe']):03d}", id_name=unit["id"].split("/")[-1],
        replace=replacements)
    spec = cpm.build_plan(files, int(pr), "origin/main", None, options)
    spec["queries"] = [q for q in spec["queries"] if q["source"] == source]
    spec["tests"] = [t for t in spec["tests"] if t["source_dir"] in (directory, stem)]
    if len(spec["queries"]) != 1:
        raise ValueError("source key must select exactly one query")
    query = spec["queries"][0]
    query.update(target=unit["path"], target_stem=PurePosixPath(unit["path"]).stem, id=unit["id"])
    if unit.get("patch_existing"):
        query["patch_existing"] = True
    for test in spec["tests"]:
        test["target"] = unit.get("test_dir") or unit["path"].replace("/src/", "/test/", 1)[:-3]
        test["target"] = test["target"].rstrip("/")
    spec["models"] = []
    return spec


def render_brief(unit: dict, alternatives: list[str], task: str) -> str:
    template = Path(__file__).parent.parent / "references" / "cloud-brief.md"
    if unit.get("patch_existing"):
        task += ("\n\nPatch the shipped query, do not replace it with a duplicate standalone query. "
                 "Read its version on main and extend its existing libraries. Preserve the shipped "
                 "query id even when it uses a legacy format. The staged candidate is a reference "
                 "to integrate, not a replacement approved for shipping.")
    if unit.get("extra_files"):
        task += "\n\nRelated shipped files to adapt as needed:\n" + "\n".join(
            f"- {p}" for p in unit["extra_files"])
    text = Template(template.read_text(encoding="utf-8")).substitute(
        query_id=unit["id"], query_path=unit["path"], precision=unit["precision"],
        group=unit["group"], alternatives="\n".join(f"- {p}" for p in alternatives) or "None.",
        requirements=task)
    deny_text(text)
    if len(text) > 60000:
        raise ValueError("brief is too large; keep the task concise")
    return text


def prepare_checkout(ccp: Path, work: Path, branch: str) -> Path:
    if ccp.resolve() == work.resolve() or ccp.resolve() in work.resolve().parents:
        raise ValueError("--work must be outside the CCP checkout")
    if work.exists():
        raise ValueError("--work must be new (never reuse a partially staged run)")
    if git(ccp, "remote", "get-url", "origin") not in (
            f"https://github.com/{FORK}.git", f"https://github.com/{FORK}",
            f"git@github.com:{FORK}.git"):
        raise ValueError("origin must be the configured public fork")
    work.mkdir(parents=True)
    git(ccp, "fetch", "origin", "main")
    checkout = work / "checkout"
    git(ccp, "worktree", "add", "-b", branch, str(checkout), "origin/main")
    return checkout


def warn_without_private_deny() -> bool:
    """The private list is optional; the built-in neutrality scans always run."""
    if cpm.extra_deny_names():
        return True
    print("warning: CCP_EXTRA_DENY is empty, so no private names are checked; "
          "built-in neutrality, provenance and secret scans still run", file=sys.stderr)
    return False


def stage(args: argparse.Namespace) -> dict:
    args.ccp, args.work = args.ccp.resolve(), args.work.resolve()
    deny_configured = warn_without_private_deny()
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    unit = select_unit(manifest, args.unit)
    if manifest["language"] != "csharp":
        raise ValueError("cloud staging currently supports reconciled C# query units")
    task = args.requirements.read_text(encoding="utf-8") if args.requirements else (
        "Finish the staged prototype. Add focused positive and negative regression cases.")
    deny_text(task)
    branch = f"staging/{args.unit}"
    checkout = prepare_checkout(args.ccp, args.work, branch)
    pushed = False
    try:
        result = stage_in(args, unit, task, branch, checkout, deny_configured)
        pushed = not args.dry_run
    finally:
        # A dry run, or any failure before the push, leaves no worktree or local branch behind,
        # so a later real run can create them again.
        if not pushed:
            remove_checkout(args.ccp, checkout, branch)
            if args.dry_run:
                print(f"dry run: removed worktree {checkout} and local branch {branch}", file=sys.stderr)
    return result


def remove_checkout(ccp: Path, checkout: Path, branch: str) -> None:
    for args in (("worktree", "remove", "--force", str(checkout)), ("worktree", "prune"),
                 ("branch", "-D", branch)):
        try:
            git(ccp, *args)
        except RuntimeError as exc:
            # Best effort; a missing worktree or branch is already clean.
            print(f"cleanup: git {args[0]} skipped: {exc}", file=sys.stderr)


def stage_in(args: argparse.Namespace, unit: dict, task: str, branch: str, checkout: Path,
             deny_configured: bool) -> dict:
    for path in unit.get("extra_files", []):
        if not (checkout / path).is_file() or not git(checkout, "ls-files", "--", path):
            raise ValueError("extra_files must already exist in fork main; new files need a source mapping")
    cache = {int(key.split(":")[0]): None for key in unit["sources"]}
    cache.update({int(m["source"].split(":")[0]): None for m in unit.get("models", [])})
    for pr in cache:
        cache[pr] = fetch_files(pr)
    alternatives, primary = [], None
    for index, key in enumerate(unit["sources"]):
        files = cache[int(key.split(":")[0])]
        spec = unit_plan(unit, files, key, args.replace)
        if not index:
            primary = spec
        if index or unit.get("patch_existing"):
            spec = copy.deepcopy(spec)
            prefix = f".github/ccp-input/alternative-{index + 1}"
            alternatives.append(prefix)
            for query in spec["queries"]:
                query["target"] = f"{prefix}/{query['target']}"
            for test in spec["tests"]:
                test["target"] = f"{prefix}/{test['target']}"
            if spec["libraries"]:
                raise ValueError("merged sources with shared libraries need an explicit migration plan")
        cpm.apply_plan(spec, files, checkout, None, "patch", False)
    if primary is None:
        raise ValueError("unit has no source queries")
    for model in unit.get("models", []):
        pr, name = model["source"].split(":", 1)
        matches = [p for p in cache[int(pr)] if PurePosixPath(p).name == name]
        if len(matches) != 1:
            raise ValueError("model source must select exactly one file")
        cpm.write(checkout, model["target"], cache[int(pr)][matches[0]], [],
                  cpm.case_variants([r.split("=", 1) for r in args.replace]), False)
        primary["models"].append({"source": matches[0], "target": model["target"]})
    # Never serialize the manifest, source keys, or the private deny list into the public tree.
    brief = render_brief(unit, alternatives, task)
    scan_tree(checkout, "origin/main")
    brief_path = args.work / "cloud-brief.md"
    brief_path.write_text(brief, encoding="utf-8")
    (args.work / "spec.json").write_text(json.dumps(primary, indent=2) + "\n", encoding="utf-8")
    message = f"Add {unit['id'].split('/')[-1]} query prototype\n\n{TRAILER}"
    deny_text(message)
    actions = [
        ["git", "push", "origin", f"HEAD:refs/heads/{branch}"],
        ["gh", "agent-task", "create", "-R", FORK, "--base", branch,
         "--custom-agent", "query-contributor", "-F", str(brief_path)],
        ["gh", "pr", "edit", "<agent PR>", "-R", FORK, "--base", "main"],
    ]
    if not args.dry_run:
        git(checkout, "add", "-A")
        git(checkout, "-c", "commit.gpgsign=true", "commit", "-S", "-m", message)
        if not cpm.commit_has_signature(checkout, git(checkout, "rev-parse", "HEAD")):
            raise ValueError("signed commit required; no push was attempted")
        command(*actions[0], cwd=checkout)
        try:
            receipt = command(*actions[1], cwd=checkout, env=oauth_env())
        except RuntimeError as exc:
            raise RuntimeError(
                f"{branch} was already pushed to the fork, but the agent task was not created ({exc}). "
                "Do not rerun staging. Create the task manually with gh's own login (no GH_TOKEN): "
                + shlex.join(actions[1])) from None
        (args.work / "agent-task-receipt.txt").write_text(receipt + "\n", encoding="utf-8")
        fork_pr = retarget_agent_pr(branch, args.pr_wait_seconds, args.poll_seconds)
    return {"dry_run": args.dry_run, "private_deny_configured": deny_configured,
            "branch": branch, "checkout": str(checkout), "checkout_removed": args.dry_run,
            "spec": str(args.work / "spec.json"), "planned_actions": actions,
            "fork_pr": None if args.dry_run else fork_pr}


def retarget_agent_pr(branch: str, seconds: int, poll: int) -> str:
    """Point the agent PR at fork main as soon as it opens, so fork CI (pull_request on main)
    runs on every agent push and Copilot review sees the whole unit. Returns the PR URL."""
    manual = shlex.join(["gh", "pr", "edit", "<agent PR>", "-R", FORK, "--base", "main"])
    deadline = time.monotonic() + seconds
    try:
        while True:
            prs = gh_json("pr", "list", "-R", FORK, "--base", branch, "--state", "open",
                          "--json", "number,url")
            if len(prs) > 1:
                raise ValueError(f"more than one open PR targets {branch}")
            if prs:
                break
            if time.monotonic() >= deadline:
                raise ValueError(f"no agent PR targeting {branch} appeared in time")
            time.sleep(min(poll, max(0, deadline - time.monotonic())))
        number = str(prs[0]["number"])
        command("gh", "pr", "edit", number, "-R", FORK, "--base", "main")
        if gh_json("pr", "view", number, "-R", FORK, "--json", "baseRefName")["baseRefName"] != "main":
            raise ValueError(f"retarget of PR {number} to main was not confirmed")
    except (ValueError, RuntimeError) as exc:
        raise RuntimeError(
            f"{branch} was pushed and the agent task was created, but the PR was not retargeted ({exc}). "
            f"Do not rerun staging. Once the agent PR opens, run: {manual}") from None
    return prs[0]["url"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unit")
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--ccp", type=Path, required=True, help="clone of the public fork")
    parser.add_argument("--work", type=Path, required=True, help="new local directory outside the clone")
    parser.add_argument("--requirements", type=Path, help="reviewed neutral task text, not raw triage")
    parser.add_argument("--replace", action="append", default=[], metavar="OLD=NEW")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--pr-wait-seconds", type=int, default=900,
                        help="how long to wait for the agent PR before retargeting it to main")
    parser.add_argument("--poll-seconds", type=int, default=15)
    args = parser.parse_args(argv)
    if any("=" not in r or not r.split("=", 1)[0] for r in args.replace):
        parser.error("--replace requires nonempty OLD=NEW")
    if any(any(c in r.split("=", 1)[1] for c in ("/", "\\", "..", "\0")) for r in args.replace):
        parser.error("replacement values cannot contain path separators or traversal")
    try:
        print(json.dumps(stage(args), indent=2))
    except (ValueError, RuntimeError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
