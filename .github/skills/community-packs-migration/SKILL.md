---
name: community-packs-migration
description: Move a gap-issue query or data extension model from a Copilot pull request in this repository into GitHubSecurityLab/CodeQL-Community-Packs as a neutral, tested, reviewable pull request, then verify that the released query detects the original finding and that the scans did not get much slower. Use when asked to migrate, port, upstream or contribute a gap issue to Community Packs, to check or measure a Community Packs unit, to run the Copilot code review loop on such a pull request, to update the tracker after one merges, to check that a language pack and its audit suite are named in the configs and selected by a suite, to verify and count detections after a release, or to compare the code scanning job times before and after a release. Runs in a local, human-gated session. Do not use it from the cloud agent.
---

# Community Packs migration

A gap issue in this repository has a Copilot draft pull request with a prototype query or model
rows. When the triage says the destination is
[CodeQL Community Packs](https://github.com/GitHubSecurityLab/CodeQL-Community-Packs) (CCP), this skill turns
the prototype into a CCP pull request that stands on its own, and afterwards checks that the released
query finds what it was written for.

Develop and test the prototype with the `ql-tdd-agent`. Use this skill once a prototype exists.
Paths are relative to this skill's directory (`.github/skills/community-packs-migration`).

## Do not use it when

- The triage destination is `github/codeql` (a data extension edit or an unambiguous add, or a
  query with very-high precision and no concerns). Raise it there instead.
- The pull request spans more than one language. Split it first (`plan` refuses it).
- You are the Copilot cloud agent reading the local workflow. Use only your rendered
  [cloud brief](references/cloud-brief.md) in the fork, never the local publishing steps.

## Rules that cost the most when missed

1. **Nothing public without a human's approval.** No push, pull request, issue, comment or tracker
   edit until the human has reviewed the whole diff and every outbound string. Running
   `stage_unit.py` without `--dry-run` authorizes its fork push and agent task.
   `finalize_unit.py` cannot publish upstream without `--confirm-upstream`.
2. **Public text is neutral.** It never mentions this repository, its issues or pull requests, the
   tracker, any internal repository, any customer or the synthetic applications. Replace their
   identifiers at plan time (`--replace OLD=NEW`) and deny them at check time. Set `CCP_EXTRA_DENY`
   (comma separated) to the names that are not public; every gate applies it.
3. **Never change a pack `version:`.** A release sets every version, and merging never publishes.
   `check` fails on it. (The CCP `CONTRIBUTING.md` still lists a version bump in its checklist. This
   skill does not follow that line.)
4. **One pull request per reconciled unit** in the cloud flow, opened ready upstream after the
   fork gates. The local workflow still opens drafts per gap issue. Experimental queries stay in the default
   suite: do not change what an existing suite selects. `@precision` is the assessed value from
   the triage, never the prototype's.
5. **A merged query does not run until a config names its pack and a suite selects it.** Adding
   queries does not add the pack to `configs/default.yml` and `configs/synthetics.yml`, and an
   audit query is selected only by `<language>-audit.qls`, which `configs/audit.yml` names after
   the release that carries the suite. This was missed for Actions and again for Rust. `check`
   fails on both, `community_packs_onboard.py` reports every language and fixes them with
   `--apply`, and a config on `main` must not name a suite or pack that the latest release lacks:
   the CLI cannot read it, and a scan that uses that config would fail (`--published` finds those)
   ([guide](references/migration-guide.md), section 4).
6. **Hide the user CodeQL config for every local gate** (`CODEQL_CONFIG_FILE` pointing at an empty
   file; the scripts do it). Use the CLI version in `.codeqlversion` of CCP.
7. **Read Copilot code review in full.** Findings in unchanged code appear only in the review body,
   with no thread. Reply once to each, fix the real ones test first, and stop when a review lists
   nothing open. Cloud finalization requires the latest completed Copilot review on the current
   head, zero new inline comments in that review, a review body that reports no comments
   (body-only findings block), and every Copilot thread replied to and resolved.
   The fork and upstream rulesets auto-request review on pushes and drafts. Only the local
   finalizer may make one manual fallback request after a missing-review timeout.
8. **Cost is yours to judge.** The pack's CI runs queries only on tiny databases and `experimental`
   does not keep a query out of the default suite, so `measure` is the only performance check.
   In the local flow, record the cost class it reports. The cloud flow keeps corpus measurement
   local and opt-in (`finalize_unit.py --measure-db --measure-out`), and reports when it was not run.
   A query that is not `low` needs a decision (fix, narrow, audit
   only when it is audit-grade, a maintainer suite change, or withhold) before it leaves draft
   ([guide](references/migration-guide.md), Performance risk).
9. **Passing tests do not prove detection.** A test database and a scan database can resolve the same
   code differently, and a fixture that imports the same names explicitly elsewhere in the file
   resolves what the real code does not (the Iron prelude, which `check` cannot see). Give a library
   model a fixture with the imports of the real sample and nothing more. After the release, look for
   the alert in the scan, and when it is missing read the call resolution of that database
   (`scripts/scan_database.py`) before blaming the query
   ([verify-detection.md](references/verify-detection.md), section 6). When the calls turn out to have
   no target, the fix is a fallback by name with its own test pattern
   ([guide](references/migration-guide.md), "A fallback for calls that have no target"), and its result
   is checked on that scan database before the pull request opens.

## Setup, once

- `gh` signed in, the `codeql` CLI at the version in the CCP `.codeqlversion`, Python 3.
- A clone of CCP (fetch `origin/main`), and a sparse clone of `github/codeql` for stubs
  ([guide](references/migration-guide.md), Tooling).
- A clone of this repository with the pull request heads fetched, because `plan` reads them from
  `refs/prs/*`: `git fetch origin '+refs/pull/*/head:refs/prs/*'`.
- Short paths outside every repository for `<work-root>`, `<wt-root>`, `<corpus-root>`, `<stubs>`.

## Workflow

| Step         | Do                                                                                                                                                                                                                                                                                                                                                                                                                                                        | Details                                                                |
| ------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| 0. Reconcile | For a batch of one language: `reconcile_units.py inventory`, write the decisions (units, merges, patches of shipped queries, drops), `manifest` until it passes, `render`, then post the issue comments, the tracker batch comment and the workbook sheet. Build each unit in the CCP fork first (CI green, Copilot review triaged), then the human-gated upstream pull request                                                                           | Guide, section 10 (Reconcile), Human gate (Fork-first), Tracker        |
| 1. Read      | The gap issue (labels `precision:*`, `tags:experimental`, the CWE, and the triage comment that starts with `<!-- upstream-triage -->`) and its pull request. Go or no-go.                                                                                                                                                                                                                                                                                 | Guide, section 1                                                       |
| 2. Plan      | `plan <pr> --template <clone> --triage ... --replace OLD=NEW` (or the flags `--precision --experimental --placement --cwe --id-name` when there is no triage file)                                                                                                                                                                                                                                                                                        | Guide, sections 2 to 5                                                 |
| 3. Port      | `prepare`, then `apply`, then hand edits: readiness items, neutral fixtures, negative tests                                                                                                                                                                                                                                                                                                                                                               | Guide, section 6                                                       |
| 4. Gate 1    | `check`: CCP rules, format, strict compile, tests                                                                                                                                                                                                                                                                                                                                                                                                         | Guide, section 7                                                       |
| 5. Gate 2    | `measure` on a real corpus (`community_packs_corpus.py`), classify every row, record the cost class                                                                                                                                                                                                                                                                                                                                                       | Guide, section 7                                                       |
| 6. Packet    | The evidence and the drafted pull request text; `scan` must have no `fail`                                                                                                                                                                                                                                                                                                                                                                                | Guide, Human gate                                                      |
| 7. Publish   | Human approves, then sign, push the branch, `gh pr create --draft`                                                                                                                                                                                                                                                                                                                                                                                        | Guide, Human gate                                                      |
| 8. Review    | Copilot code review loop until a review lists nothing open                                                                                                                                                                                                                                                                                                                                                                                                | Guide, Human gate                                                      |
| 9. Track     | `tracker_action.py set <issue> "<link>" --apply`                                                                                                                                                                                                                                                                                                                                                                                                          | Guide, Tracker                                                         |
| 10. Verify   | After the release: run `community_packs_onboard.py --apply --published` on a fresh `main` (a pack or an audit suite that no config names is the usual reason nothing shows up), then predict locally, enable the language, point the scan at the pack, count. A linked alert that is missing although the query ran: read the scan database (`scan_database.py download`, then `calls`; [verify-detection.md](references/verify-detection.md), section 6) | [verify-detection.md](references/verify-detection.md), sections 1 to 6 |
| 11. Time     | Last check, before recording: save the scan times before the release, then confirm that every repository uses the new pack (`packs`), compare the job times before and after (`compare`), and for a pair that got much slower read the logs (`explain`): new queries, other new queries of the release, or something else                                                                                                                                 | [verify-detection.md](references/verify-detection.md), section 7       |

```powershell
python scripts/reconcile_units.py inventory --template <clone> --language <language> --pr <pr>=<issue> --ccp <ccp clone> --draft <n> --stock <github/codeql clone> --out <work>\inventory.json
python scripts/reconcile_units.py manifest --inventory <work>\inventory.json --decisions <work>\decisions.json --out <work>\manifest.json --md <work>\manifest.md
python scripts/reconcile_units.py render --manifest <work>\manifest.json --out-dir <work>\comments
python scripts/reconcile_units.py excel --manifest <work>\manifest.json --workbook <tracker.xlsx> --apply   # back the workbook up first
python scripts/community_packs_migrate.py plan <pr> --template <clone> --out <work>\spec.json --replace OLD=NEW
python scripts/community_packs_migrate.py prepare --spec <work>\spec.json --ccp <ccp-checkout> --wt-root <wt-root> --work-root <work-root> --stubs <stubs>
python scripts/community_packs_migrate.py apply --spec <spec> --ccp <worktree> --codeql <cli>
python scripts/community_packs_migrate.py check --spec <spec> --ccp <worktree> --codeql <cli> --deny-file <work>\deny.txt
python scripts/community_packs_onboard.py --ccp <worktree> --language <language> [--apply]   # pack lines in the configs, the audit suite
python scripts/community_packs_migrate.py measure --spec <spec> --ccp <worktree> --codeql <cli> --db <db> --out <work>\measure
python scripts/community_packs_migrate.py scan --ccp <worktree> --deny-file <work>\deny.txt --pr-body <work>\pr-body.md
python scripts/tracker_action.py set <issue> "<link>" --apply
python scripts/verify_alerts.py gap --issue <issue> --rule <released query id>
python scripts/scan_database.py download --repo <owner/repo> --language rust --out <work>\scan-db   # the database of the newest scan
python scripts/scan_database.py calls --db <work>\scan-db\db\rust --codeql <cli> --file "%<file>%" --unresolved   # the calls that have no target (Rust)
python scripts/scan_timing.py collect --out <work>\scan-before.json   # before the release, and again after it
python scripts/trigger_scans.py --property Synthetic=true --language <language> --apply   # scan again after the release
python scripts/scan_timing.py packs --jobs <work>\scan-after.json --version <release> --since <published at> --ours <rule id>
python scripts/scan_timing.py compare --jobs <work>\scan-before.json --jobs <work>\scan-after.json --cutoff <published at> --version <release>
python scripts/scan_timing.py explain --jobs <work>\scan-before.json --jobs <work>\scan-after.json --cutoff <published at> --version <release> --ours <rule id>
```

`apply` never overwrites, `plan` is deterministic (change a flag and plan again, do not edit the
spec), and `check`, `measure`, `scan` and `baseline` run with the user config hidden. A model-only
unit has no query to measure; the guide says what replaces it. All options: `--help` on each
command.

## Cloud agent handoff (fork-first C# units)

Use this flow for the remaining reconciled C# units when local concurrent workers
would overload the machine. Keep diagnosis that needs private scan databases,
corpus measurement, reconciliation and tracker updates local. Use the local
workflow for other languages and units requiring interactive diagnosis.

The manifest is local input, not a public artifact. Locate the existing
`csharp-manifest.json`, or regenerate it with `reconcile_units.py manifest` from
the reviewed inventory and decisions. Never infer reconciliation decisions just
to recreate a missing manifest.

### Stage locally, then launch in the fork

`stage_unit.py` fetches PR files through authenticated `gh` at their head SHA,
uses the existing planner and copier for layout, metadata, test names and C#
help conversion, and writes only neutral files to `staging/cs-NN` in the public
fork. Private names in `CCP_EXTRA_DENY` are optional; set them in the parent
environment when needed. The cloud scripts never write this list to a file,
diagnostics or brief. When it is empty they print a warning and continue, and
the built-in scans (repository and tracker names, replacements, punctuation,
secrets and provenance) still run. Use `--replace` for reviewed neutral
replacements. Hits abort before the first public write.

```powershell
python scripts\stage_unit.py cs-07 --manifest <work>\csharp-manifest.json --ccp <fork-clone> --work <new-work>\cs-07 --requirements <work>\neutral-requirements.md --dry-run
# Review the checkout, brief, full diff and planned actions. A real run needs a fresh --work directory.
python scripts\stage_unit.py cs-07 --manifest <work>\csharp-manifest.json --ccp <fork-clone> --work <new-work>\cs-07-launch --requirements <work>\neutral-requirements.md
```

`--dry-run` fetches and prepares local files but never commits, pushes or creates
a task. Every run creates a dedicated worktree and refuses an existing staging
branch or work directory, so an uncertain remote write is not blindly retried.
A dry run, and any run that fails before the push, removes its dedicated
worktree and local `staging/cs-NN` branch when it ends; the rendered brief,
spec and planned actions stay in `--work`. Keep a dry run's `--work` directory
for review and give the real run a new one.
Real staging creates one signed local commit (1Password must be unlocked),
pushes only to the fork, and invokes:

```powershell
gh agent-task create -R codeql-forks-felickz/CodeQL-Community-Packs --base staging/cs-07 --custom-agent query-contributor -F <work>\cloud-brief.md
```

`gh agent-task` needs gh's own OAuth login, so the script drops an inherited
`GH_TOKEN` or `GITHUB_TOKEN` for that call only. If task creation fails after the
push, the error says the branch is already on the fork and prints the exact
command to create the task by hand; do not rerun staging.

Then the script waits for the agent PR (`--pr-wait-seconds`, default 15 minutes)
and **retargets it to fork `main`** with `gh pr edit <n> --base main`, keeping the
staging branch. Fork CI ("Build CodeQL Packs") runs only on pull requests to
`main`, so this makes CI run in the PR's own checks on every agent push, and
Copilot review covers the staging commit plus the agent changes from the start.
If the PR does not appear or the retarget is not confirmed, the error says the
push and task already happened and prints the manual `gh pr edit` command.

The CLI has no model or effort flag. Use the fork's `query-contributor` profile
with its configured ql-mcp, not a guessed CLI option. The rendered
[cloud brief](references/cloud-brief.md) carries the constraints; source
repository names, PR numbers, tracker text and the manifest never go to the
agent. Supply neutral behavioral requirements instead of raw triage. Multiple
source candidates are staged under `.github/ccp-input/alternative-N` for the
agent to integrate and remove. Patches also put the prototype there, preserving
the shipped query and libraries on main for the agent to extend; shipped legacy
ids stay unchanged. `extra_files` name related files already on main and are
listed in the brief, not guessed source mappings. New unmapped extra files and
merged shared libraries stop for an explicit plan rather than silently dropping files.

The cloud worker runs behind a firewall with no cross-repository API access,
can fetch public github.com git refs, and has roughly 59 minutes. It opens a PR
only in its own fork, based on the staging branch. Its commits are signed by
GitHub. A human may need to click **Approve and run workflows** on agent pushes.
No tracker work or corpus build belongs in the cloud task.

### Finalize locally, then publish only with confirmation

Review the agent's complete diff before running local tooling. Use a clean,
dedicated fork worktree, the local `spec.json` from staging, and the pinned CLI:

```powershell
python scripts\finalize_unit.py cs-07 --pr <fork-pr> --ccp <dedicated-worktree> --spec <work>\cs-07\spec.json --codeql <cli> --delete-staging
```

The finalizer does not retarget. It requires the fork PR base to already be
`main` (staging did that) and otherwise stops with the `gh pr edit` command.
Only after a fresh read confirms that base may `--delete-staging` delete
`staging/cs-NN`. Deleting a PR base first closes the PR. Cleanup is opt-in and
should run only once.

The fork auto-requests Copilot review on new pushes and drafts, with effort Max.
The gate passes when **the latest completed Copilot review is on the current
head SHA, was submitted after the PR was retargeted to `main`, added zero new
inline comments, its summary reports no findings, and every Copilot thread has
a reply and is resolved**. A review from before the retarget saw only the agent
diff against staging, so it never passes even on the same head. Clean summaries
are the legacy "generated no comments" text without suppressed or out-of-diff
findings, or the current format with "Approval recommended", "No open issues"
and no previously missed, deferred or not reviewed issues. "Needs a closer look"
and "Changes recommended" fail. The "What changed in this PR" description is
ignored. A finding fixed by a push is followed by that new head's automatic
review. One clean round is enough. The body check fails closed: an unrecognized
summary blocks until a human reads it.

Every Copilot thread needs a reply (fix or reason) before it is resolved. The
cloud agent replies but may not resolve. A Copilot thread with a reply from anyone
other than the reviewer may be **resolved by the harness**, but only once a clean
Copilot round exists on the current head and the PR checks pass on that head.
Both `address_reviews.py` and `finalize_unit.py` then resolve those threads, log
each thread id (`resolved_threads` in the finalize result), and recheck the strict
gate. Threads with no reply stay open and trigger another `@copilot` request.

Retargeting is not a push and may not trigger a review. The default
missing-review timeout is 30 minutes (`--wait-seconds 1800`). Only when no
Copilot review submitted after the retarget exists for the current head after
that timeout may the finalizer make **one** manual request. It writes a local intent marker
before the API call, so failures and uncertain receipts cannot cause duplicate
requests on a retry. Keep `--review-state` (by default `review-requests` beside
the spec) across runs. A pending review or an existing head review with findings
does not authorize a manual request. After a fallback the finalizer waits for
one more bounded timeout, then stops if the gate still does not pass.

### Address review threads with the cloud agent

With the PR already based on `main`, run:

```powershell
python scripts\address_reviews.py cs-07 --pr <fork-pr> --max-iterations 5
```

It polls the fork PR and **writes only PR comments**. When the agent task for
that PR is idle, the latest Copilot review is on the current head, and open
Copilot threads, summary-only findings or failing PR checks remain, it posts one
`@copilot` comment asking the agent to fix or explain each finding, reply on the
thread, resolve it, fix failing checks and push. It posts again only after a
newer Copilot round, counts earlier `@copilot` comments toward the cap, and stops
for a human at the cap or timeout. It exits successfully when the review gate
passes and the PR's checks pass on head. Run `finalize_unit.py` afterwards.

CI must pass **in the PR's own checks** on the reviewed head. Only `pull_request`
runs of "Build CodeQL Packs" count, because `workflow_dispatch` runs do not appear
in the PR checks; never dispatch CI. `finalize_unit.py` reads those runs for the
head SHA, requires the latest to succeed, and then requires every check in the PR
rollup to succeed, be skipped or be neutral (`--ci-seconds`, default 90 minutes).
A retarget does not fire `pull_request` CI, which is why staging retargets before
the agent's first push. If the head still has no run, the gate closes and reopens
the PR **once per head** (intent recorded in the review state directory first).
Runs on agent pushes land in `action_required`, and the API refuses to approve
them for same-repository agent PRs. `gh run rerun <id>` starts them the same way
the UI approval does, so the gate runs it **once per run id** (logged, intent
recorded in the state directory first) and keeps polling. Only when the rerun
fails or the run returns to `action_required` does the gate stop and print the
run URLs for a human to click **Approve and run workflows**. A failure blocks.
`address_reviews.py` uses the same CI check while the agent is idle (state in
`--state-dir`), nudges the agent on failing checks, and stops with the URLs when
approval is still needed. When CI fails, the nudge lists the failing `.expected`
files parsed from the run log and the local `codeql test run --threads=4 <dirs>`
command, because C# CI takes about 25 minutes and the agent must test locally on
the whole test directory before every push (brief rule 5).
Finalization requires the fork PR body, or a PR comment by the Copilot agent, to
show the local `codeql test run` command and result naming the current head SHA
(at least its first 7 characters). Cloud agents often report in comments because
they cannot edit the description. `address_reviews.py` treats missing evidence
as unfinished work and nudges the agent for it, and retries transient read
failures up to 5 polls in a row. When the agent task started after the last
nudge ends unfinished (state `failed` or `cancelled`, for example at the
59-minute limit, which drops uncommitted work), the loop nudges again without
waiting for a new review round and asks the agent to push each fix as soon as
its tests pass.
A human may waive the clean-round rule for one unit with
`--waive-clean-review "<reason>"` (on both `address_reviews.py` and
`finalize_unit.py`), for example when a broad heuristic query keeps drawing new
speculative edge cases. The waiver is written to the state directory, logged,
and reported in the finalize result. It only accepts a Copilot round on head
(after the retarget) that is not clean; every Copilot thread must still have a
reply ("won't fix, heuristic scope: <reason>" for declined findings) and be
resolved, and the CI, test-evidence and local gates still apply.
Local gates scan both sides of the full diff, the fork PR title and body, and
commit messages without exposing denied terms. They run format, strict compile,
tests, suites and config checks with the user CodeQL config hidden and
`--threads=4`. Optional `--measure-db <db> --measure-out <local-dir>` runs corpus
measurement locally; non-low cost blocks. No upstream write occurs by default.
Fork `main` must match upstream `main` at the reviewed base, otherwise sync and
review the resulting diff again.

After human approval, run the same finalization command with:

```powershell
--confirm-upstream --title "<neutral title>" --upstream-body <work>\upstream-body.md --output-body <work>\upstream-body.final.md
```

Read the upstream PR template and preserve its headings, comments and checklist
in the supplied body, including exact validation commands and results when
requested. The script checks structure (multiple templates stop for a decision),
adds the fork PR link for full commit history and review discussions, and scans
the text. This exact fork review link is the only provenance exception.
It creates a **single signed squash commit** with the gated tree and upstream
`main` as its sole parent, pushes `contribute/cs-NN-<head>` to the fork, and opens
a **normal, not draft** PR to upstream `main`. It never pushes to upstream.
Upstream auto-runs Copilot review on every push, including drafts. Review that
PR normally. Do not retry an uncertain task or PR creation, inspect GitHub first.
All tracker updates remain local and separately authorized.

## References

- [references/migration-guide.md](references/migration-guide.md): the contract. Layout, ids,
  metadata, suites, tests, quality bar, disclosure, human gate, tooling.
- [references/worker-brief.md](references/worker-brief.md): the operating rules for one delegated
  worker that migrates a single issue into a local branch.
- [references/cloud-brief.md](references/cloud-brief.md): neutral fork cloud worker template,
  rendered by `stage_unit.py`; `finalize_unit.py` enforces local publishing gates.
- [references/verify-detection.md](references/verify-detection.md): after the release, closing the
  loop, counting alerts and timing the scans before and after.
- `scripts/`: `reconcile_units.py`, `community_packs_migrate.py`, `community_packs_corpus.py`, `community_packs_onboard.py`, `tracker_action.py`,
  `verify_alerts.py`, `scan_database.py`, `scan_timing.py`, `trigger_scans.py`, `rule_value.py`, `gap_overlap.py`, `default_setup_languages.py`,
  `enable_workflows.browser.js` (run in a signed-in browser page) and their offline tests
  (`python -m unittest` in that directory).
