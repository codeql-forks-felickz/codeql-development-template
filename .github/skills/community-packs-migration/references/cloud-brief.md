# Complete the staged C# query

Finish `${query_id}` in `${query_path}`. Its assessed precision is `${precision}`
and its group is `${group}`. The files on this branch are a prototype, not an
approved implementation. Read the repository's contributor and agent instructions.

## Requirements

${requirements}

## Additional staged candidates

${alternatives}

When candidates exist, integrate their distinct behavior and regression cases
into the canonical query. Remove `.github/ccp-input` before finishing. Do not
leave duplicate query ids, obsolete help or tests, or temporary reference files.

## Hard rules

1. Work and publish only in this fork. Never push to upstream or open a pull
   request in another repository. Open your own fork pull request against the
   branch you started from. The local coordinator retargets it to `main` soon after
   it opens so CI and review cover the whole unit; keep working on the same branch.
2. Never mention provenance, another development repository, its issues or pull
   requests, a tracker, internal repositories, customers, or application names
   in public text, code, tests, comments, commits or the pull request.
3. Use neutral fixtures. Add negative tests for each false positive class. Keep
   the assessed precision, query id, experimental tag and security/audit placement.
   Never bump pack versions or change what an existing suite selects.
4. Read the help's known limitations and update them truthfully. C# query help
   is `.qhelp`; tests use `.qlref` and reviewed `.expected` results. Do not commit
   `.actual`, databases, logs or generated extraction artifacts. If you learn
   results, inspect their diff and explain why it is correct.
5. Run formatting, strict query and test-query compilation, and CodeQL tests.
   Use the CLI pinned in `.codeqlversion`. Run one heavy command at a time with
   `--threads=4`. Set `CODEQL_CONFIG_FILE` to an empty file for every CodeQL
   command. Never override HOME or USERPROFILE. Before **every** push, run
   `codeql test run --threads=4` on the whole test directory of the unit's query,
   plus every test directory whose query imports a library you changed. Never
   push with failing local tests. Paste the exact command, the pushed head commit
   SHA and the final pass/fail summary in the PR description (or, if you cannot
   edit it, in a PR comment), and update it on each push. CI takes about 25
   minutes, so it is a final check, not the test loop. The session ends after
   about 59 minutes and unpushed work is lost: commit and push each fix as soon
   as its tests pass instead of batching everything into one final push.
6. Make sure the query is selected by the suite for its group and its pack is
   named in the published configs. Do not add a config reference to an
   unpublished pack or suite. Report a blocker rather than guessing.
7. No em dashes or en dashes anywhere. Use commas, periods or parentheses.
8. Use GitHub's signed agent commits. Do not disable signing. Report the exact
   commands and results, remaining readiness items and limitations in your PR.
9. Copilot code review is requested automatically, including on new pushes and
   drafts. Do not manually request reviews. Read its full review body as well
   as inline threads. Fix actionable findings test first, or reply once with a
   concrete reason. Resolve fully addressed threads. Do not ignore body-only
   findings. Do not claim a pending review completed.
10. You have about 59 minutes and cannot use APIs for other repositories. Use
    the staged files, local tooling and the configured query-contributor MCP.
    Do not attempt to retrieve the original sources. Do not build corpora or
    run performance measurements here. Report unfinished work clearly.

Agent pushes may need a human to choose "Approve and run workflows". State
that CI is blocked when this applies, not that tests or CI passed.
