#!/usr/bin/env python3
"""Reconcile a batch of template pull requests into migration units before any of them is ported.

Several gap issues of one language often prototype the same query twice, overlap a query that
Community Packs (CCP) already ships, or overlap a stock CodeQL query. This script does the
deterministic part of deciding what to migrate; a person (or the coordinating agent) writes the
decisions, and the script checks them and renders every record that follows from them.

    reconcile_units.py inventory --template <clone> --language csharp --pr 91=88 --pr 93=90 ...
                                 --ccp <ccp clone> [--ccp-ref origin/main] [--draft 269 ...]
                                 [--stock <github/codeql clone>] --out inventory.json
    reconcile_units.py manifest  --inventory inventory.json --decisions decisions.json
                                 --out manifest.json --md manifest.md
    reconcile_units.py render    --manifest manifest.json --out-dir <dir>
                                 [--template-repo owner/repo] [--tracker 64]
    reconcile_units.py excel     --manifest manifest.json --workbook <tracker.xlsx> [--apply]

``inventory`` reads the template pull request heads (``refs/prs/<n>``, fetched as the skill's setup
says), the CCP queries on ``--ccp-ref``, the CCP draft pull requests (``refs/prs/<n>`` in the CCP
clone) and the stock queries, and lists every candidate overlap with the reasons:

  same-name    the same query file stem (case-insensitive)
  same-id      the same last segment of ``@id``
  cwe          a shared CWE (``exact``) or a shared CWE family (``family``, from gap_overlap.py)
  api          string literals and model rows that name the same types and members

``manifest`` checks the decisions: every template query and model file is in exactly one unit or
dropped with a reason, ids and paths follow the guide, no id collides with a CCP query unless the unit
patches it, and no two units touch the same file (so that the units can run in parallel). It writes
the manifest and a Markdown table. ``render`` writes the tracker comments from the manifest, and
``excel`` adds or refreshes the ``CCP migration`` sheet of the tracker workbook (only with
``--apply``). Nothing here writes to GitHub.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import community_packs_migrate as cpm  # noqa: E402
import gap_overlap as go  # noqa: E402

PACK_DIR = {"cs": "csharp", **{v: k for k, v in cpm.ID_LANGUAGE.items() if v != "cs"}}
LITERAL_RE = re.compile(r'"([A-Za-z_][\w.`]*)"')
# Literals that every query mentions; they say nothing about overlap.
COMMON_LITERALS = {
    "System", "Microsoft", "String", "Object", "Int32", "Boolean", "Void", "Main", "ToString", "Equals",
    "GetHashCode", "Value", "Name", "Item", "Count", "Length", "Add", "Get", "Set", "Invoke", "Text",
    "Collections", "Generic", "Linq", "Threading", "Tasks", "Task", "IO", "Net", "Data", "Web", "Mvc",
    "AspNetCore", "Http", "manual", "remote", "local", "taint", "value", "Argument", "ReturnValue",
    "Qualifier", "true", "false", "this", "code", "file", "path", "url", "None",
}
UNIT_FIELDS = ("unit", "id", "path", "group", "precision", "sources", "workstream")


# --------------------------------------------------------------------------- reading queries


def git_text(repo: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True)
    if proc.returncode:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout.decode("utf-8", "replace")


def header_fields(text: str) -> dict:
    """The metadata of a query (name, id, kind, precision, severity, CWE numbers); empty without a header."""
    try:
        header = cpm.Header(text)
    except ValueError:
        return {}
    tags = header.tags()
    return {"title": header.value("name"), "id": header.value("id"), "kind": header.value("kind"),
            "precision": header.value("precision"), "severity": header.value("problem.severity"),
            "security_severity": header.value("security-severity"), "tags": tags, "cwes": go.cwes_from_tags(tags)}


def api_tokens(*texts: str) -> list[str]:
    """Distinctive string literals (type, namespace and member names) of a query and its libraries."""
    found = set()
    for text in texts:
        for literal in LITERAL_RE.findall(text):
            for part in [literal, *literal.split(".")]:
                if len(part) >= 4 and part not in COMMON_LITERALS and part[:1].isupper():
                    found.add(part)
    return sorted(found)


def model_rows(text: str) -> list[dict]:
    """The rows of a data extension file as {extensible, row}; rows are lists of strings."""
    import yaml  # PyYAML, only needed for model files

    data = yaml.safe_load(text) or {}
    rows = []
    for ext in data.get("extensions") or []:
        extensible = (ext.get("addsTo") or {}).get("extensible")
        for row in ext.get("data") or []:
            rows.append({"extensible": extensible, "row": [str(v) for v in row]})
    return rows


def model_tokens(rows: list[dict]) -> list[str]:
    """``Namespace.Type.Member`` and the kind of every source, sink and summary row."""
    out = set()
    for item in rows:
        row = item["row"]
        if item["extensible"] in ("sourceModel", "sinkModel", "summaryModel", "neutralModel") and len(row) >= 4:
            out.update({row[1], row[3], f"{row[0]}.{row[1]}.{row[3]}"} - {""})
            if item["extensible"] in ("sourceModel", "sinkModel") and len(row) >= 8:
                out.add(f"kind:{row[7]}")
    return sorted(out)


def template_inventory(template: Path, language: str, prs: dict[int, int], base: str) -> tuple[list[dict], list[dict]]:
    """The queries and model files of every template pull request (pull request number -> issue)."""
    queries, models = [], []
    for pr, issue in sorted(prs.items()):
        entries = [(p, cpm.classify(p)) for status, p in cpm.changed_files(template, pr, base) if status != "D"]
        entries = [(p, c) for p, c in entries if c.get("language") == language]
        tests = collections.defaultdict(list)
        for path, info in entries:
            if info["kind"] == "test":
                tests[info["dir"]].append(path)
        for path, info in entries:
            if info["kind"] == "query":
                text = cpm.blob(template, pr, path).decode("utf-8", "replace")
                libs = [cpm.blob(template, pr, p).decode("utf-8", "replace") for p, c in entries
                        if c["kind"] == "support" and c["dir"] == info["dir"] and p.endswith(".qll")]
                stem = PurePosixPath(path).stem
                mine = sorted(d for d in tests if d in (info["dir"], stem))
                queries.append({"key": f"{pr}:{stem}", "pr": pr, "issue": issue, "name": stem, "path": path,
                                **header_fields(text), "apis": api_tokens(text, *libs),
                                "tests": {d: len(tests[d]) for d in mine}})
            elif info["kind"] == "model":
                rows = model_rows(cpm.blob(template, pr, path).decode("utf-8", "replace"))
                models.append({"key": f"{pr}:{info['file']}", "pr": pr, "issue": issue, "file": info["file"], "path": path,
                               "rows": len(rows), "kinds": sorted({t for t in model_tokens(rows) if t.startswith("kind:")}),
                               "apis": [t for t in model_tokens(rows) if not t.startswith("kind:")]})
    return queries, models


def ccp_queries(ccp: Path, language: str, ref: str, source: str = "ccp") -> list[dict]:
    """The queries of the ``language`` pack on ``ref`` of a CCP clone."""
    paths = git_text(ccp, "ls-tree", "-r", "--name-only", ref, "--", f"{language}/src").split("\n")
    out = []
    for path in [p for p in paths if p.endswith(".ql")]:
        text = git_text(ccp, "show", f"{ref}:{path}")
        fields = header_fields(text)
        if fields.get("kind") not in ("problem", "path-problem"):
            continue
        parent = str(PurePosixPath(path).parent)
        libs = [git_text(ccp, "show", f"{ref}:{p}") for p in paths if p.endswith(".qll") and str(PurePosixPath(p).parent) == parent]
        out.append({"source": source, "name": PurePosixPath(path).stem, "path": path, **fields, "apis": api_tokens(text, *libs)})
    return out


def draft_queries(ccp: Path, language: str, base: str, numbers: list[int]) -> list[dict]:
    """The queries that CCP draft pull requests add (``refs/prs/<n>`` in the CCP clone)."""
    out = []
    for number in numbers:
        ref = f"refs/prs/{number}"
        names = git_text(ccp, "diff", "--name-only", "--no-renames", f"{base}...{ref}").split("\n")
        for path in [p for p in names if p.startswith(f"{language}/src/") and p.endswith(".ql")]:
            text = git_text(ccp, "show", f"{ref}:{path}")
            out.append({"source": f"ccp-draft#{number}", "name": PurePosixPath(path).stem, "path": path,
                        **header_fields(text), "apis": api_tokens(text)})
    return out


def stock_queries(stock: Path, language: str) -> list[dict]:
    """The security queries of a github/codeql checkout (``<language>/ql/src``)."""
    root = stock / language / "ql" / "src"
    out = []
    for path in sorted(root.rglob("*.ql")):
        rel = path.relative_to(stock).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        fields = header_fields(text)
        if "security" not in (fields.get("tags") or []):
            continue
        libs = [p.read_text(encoding="utf-8", errors="replace") for p in path.parent.glob("*.qll")]
        out.append({"source": "stock-experimental" if "/experimental/" in rel else "stock", "name": path.stem,
                    "path": rel, **fields, "apis": api_tokens(text, *libs)})
    return out


# --------------------------------------------------------------------------- overlaps


def id_tail(query_id: str | None) -> str | None:
    return query_id.rsplit("/", 1)[-1] if query_id else None


def compare(left: dict, right: dict) -> dict | None:
    """The overlap of two queries, with a score and the reasons, or None when nothing is shared."""
    reasons, score = [], 0
    if left["name"].lower() == right["name"].lower():
        reasons.append("same-name")
        score = max(score, 100)
    if id_tail(left.get("id")) and id_tail(left.get("id")) == id_tail(right.get("id")):
        reasons.append("same-id")
        score = max(score, 95)
    cwe = go.cwe_relation(left.get("cwes"), right.get("cwes"))
    shared = sorted(set(left.get("apis") or []) & set(right.get("apis") or []))
    if cwe:
        reasons.append(f"cwe-{cwe}")
    if shared:
        reasons.append(f"api:{','.join(shared[:6])}{'...' if len(shared) > 6 else ''}")
    if cwe == "exact" and len(shared) >= 2:
        score = max(score, 85)
    elif cwe == "exact" and shared:
        score = max(score, 70)
    elif cwe == "family" and len(shared) >= 2:
        score = max(score, 60)
    elif len(shared) >= 3:
        score = max(score, 50)
    elif cwe == "exact":
        score = max(score, 30)
    return {"score": score, "reasons": reasons, "shared_apis": shared} if score else None


def overlaps(template: list[dict], others: list[dict], minimum_stock: int = 50) -> list[dict]:
    """Every candidate overlap of a template query with another template query or a CCP or stock query.

    A shared CWE alone (score 30) is listed against template and CCP queries, which are few, and not
    against stock queries, where it would list half the pack.
    """
    out = []
    for i, left in enumerate(template):
        candidates = [("template", r) for r in template[i + 1:]] + [(r["source"], r) for r in others]
        for source, right in candidates:
            found = compare(left, right)
            if not found or (source.startswith("stock") and found["score"] < minimum_stock):
                continue
            out.append({"query": left["key"], "other": right.get("key") or right["path"], "source": source,
                        "other_id": right.get("id"), **found})
    return sorted(out, key=lambda o: (o["query"], -o["score"], o["other"]))


# --------------------------------------------------------------------------- manifest


def expected_path(unit: dict) -> str:
    """``<pack>/src/<group>/CWE-NNN/<Name>.ql`` from the unit's id, group and CWE."""
    language = PACK_DIR[unit["id"].split("/")[-2]]
    return f"{language}/src/{unit['group']}/CWE-{int(unit['cwe']):03d}/{cpm.pascal(id_tail(unit['id']))}.ql"


def unit_files(unit: dict) -> list[str]:
    """The files and directories a unit adds or edits in CCP (a trailing slash is a directory)."""
    if unit.get("patch_existing"):
        stem = unit["patch_existing"][:-3]
        files = [unit["patch_existing"], f"{stem}.qhelp", f"{stem}.md"]
        test = unit.get("test_dir")
    else:
        stem = unit["path"][:-3]
        files = [unit["path"], f"{stem}.qhelp"]
        test = unit["path"].replace("/src/", "/test/", 1)[:-3] + "/"
    files.append(test or "")
    files += [m["target"] for m in unit.get("models") or []]
    files += unit.get("extra_files") or []
    return sorted(f for f in files if f)


def touches(a: str, b: str) -> bool:
    return a == b or (a.endswith("/") and b.startswith(a)) or (b.endswith("/") and a.startswith(b))


def validate(inventory: dict, decisions: dict) -> list[str]:
    """Every rule the decisions must meet; an empty list when they meet all of them."""
    problems = []
    queries = {q["key"]: q for q in inventory["template"]["queries"]}
    models = {m["key"]: m for m in inventory["template"]["models"]}
    taken = collections.Counter()
    for unit in decisions["units"]:
        missing = [f for f in UNIT_FIELDS if not unit.get(f)]
        if missing:
            problems.append(f"{unit.get('unit')}: missing {', '.join(missing)}")
            continue
        taken.update(unit["sources"])
        taken.update(m["source"] for m in unit.get("models") or [])
        if unit.get("patch_existing"):
            pass  # a patch keeps the id and path of the shipped query; checked against the CCP inventory below
        elif not cpm.ID_PATTERN.match(unit["id"]):
            problems.append(f"{unit['unit']}: id {unit['id']} does not follow githubsecuritylab/[audit/]<lang>/<kebab-name>")
        elif ("/audit/" in unit["id"]) != (unit["group"] == "audit"):
            problems.append(f"{unit['unit']}: group {unit['group']} does not match id {unit['id']}")
        elif not str(unit.get("cwe") or "").isdigit():
            problems.append(f"{unit['unit']}: cwe {unit.get('cwe')!r} should be the CWE number of a new query")
        elif unit["path"] != expected_path(unit):
            problems.append(f"{unit['unit']}: path {unit['path']} should be {expected_path(unit)}")
        if unit["precision"] not in cpm.PRECISIONS:
            problems.append(f"{unit['unit']}: precision {unit['precision']}")
        for key in unit["sources"]:
            if key not in queries:
                problems.append(f"{unit['unit']}: unknown source query {key}")
        for model in unit.get("models") or []:
            if model["source"] not in models:
                problems.append(f"{unit['unit']}: unknown model file {model['source']}")
    for item in decisions.get("dropped", []):
        taken[item["source"]] += 1
        if not item.get("reason"):
            problems.append(f"dropped {item['source']}: no reason")
    for key in list(queries) + list(models):
        if taken[key] != 1:
            problems.append(f"{key}: in {taken[key]} units or drops, must be exactly 1")
    ids = collections.Counter(u["id"] for u in decisions["units"] if u.get("id"))
    problems += [f"id {i} is used by {n} units" for i, n in ids.items() if n > 1]
    shipped = {o.get("id"): o for o in inventory.get("others", []) if o["source"] == "ccp"}
    by_path = {o["path"]: o for o in shipped.values()}
    for unit in decisions["units"]:
        target = unit.get("patch_existing")
        if target and target not in by_path:
            problems.append(f"{unit['unit']}: patch target {target} is not a shipped CCP query")
        elif target and by_path[target].get("id") != unit.get("id"):
            problems.append(f"{unit['unit']}: id {unit.get('id')} should be the shipped id {by_path[target].get('id')}")
        if unit.get("id") in shipped and target != shipped[unit["id"]]["path"]:
            problems.append(f"{unit['unit']}: id {unit['id']} is shipped by {shipped[unit['id']]['path']}; patch it or rename")
    files = {u["unit"]: unit_files(u) for u in decisions["units"] if all(u.get(f) for f in UNIT_FIELDS)}
    names = sorted(files)
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            clash = sorted({x for x in files[a] for y in files[b] if touches(x, y)})
            if clash:
                problems.append(f"units {a} and {b} both touch {', '.join(clash)}")
    return problems


def build_manifest(inventory: dict, decisions: dict) -> dict:
    """The manifest: the decisions with the source metadata, issues and files filled in."""
    queries = {q["key"]: q for q in inventory["template"]["queries"]}
    models = {m["key"]: m for m in inventory["template"]["models"]}
    units = []
    for unit in decisions["units"]:
        sources = [queries[k] for k in unit["sources"]]
        unit_models = [models[m["source"]] for m in unit.get("models") or []]
        units.append({**unit, "issues": sorted({s["issue"] for s in sources + unit_models}),
                      "prs": sorted({s["pr"] for s in sources + unit_models}), "files": unit_files(unit),
                      "source_ids": {s["key"]: s.get("id") for s in sources}})
    workstreams = collections.defaultdict(list)
    for unit in units:
        workstreams[unit["workstream"]].append(unit["unit"])
    dropped = []
    for item in decisions.get("dropped", []):
        source = queries.get(item["source"]) or models.get(item["source"]) or {}
        dropped.append({**item, "issue": source.get("issue"), "pr": source.get("pr")})
    return {"language": decisions["language"], "pr_issue": inventory["pr_issue"], "units": units, "dropped": dropped,
            "workstreams": dict(sorted(workstreams.items())), "upstream": decisions.get("upstream", {}),
            "notes": decisions.get("notes", [])}


def per_source_rows(manifest: dict) -> list[dict]:
    """One row per template query or model file: where it goes and what was decided."""
    rows = []
    for unit in manifest["units"]:
        merged = len(unit["sources"]) > 1 or unit.get("patch_existing")
        for key in unit["sources"]:
            pr, name = key.split(":", 1)
            rows.append({"source": key, "pr": int(pr), "name": name, "kind": "query", "unit": unit["unit"], "id": unit["id"],
                         "path": unit.get("patch_existing") or unit["path"], "workstream": unit["workstream"],
                         "decision": "patch existing" if unit.get("patch_existing") else ("merge" if merged else "keep"),
                         "issue": _issue_of(manifest, key), "note": unit.get("note", "")})
        for model in unit.get("models") or []:
            pr, name = model["source"].split(":", 1)
            rows.append({"source": model["source"], "pr": int(pr), "name": name, "kind": "model", "unit": unit["unit"],
                         "id": unit["id"], "path": model["target"], "workstream": unit["workstream"], "decision": "keep",
                         "issue": _issue_of(manifest, model["source"]), "note": model.get("note", "")})
    for item in manifest["dropped"]:
        pr, name = item["source"].split(":", 1)
        rows.append({"source": item["source"], "pr": int(pr), "name": name, "kind": item.get("kind", "query"), "unit": "",
                     "id": item.get("covered_by", ""), "path": "", "workstream": "", "decision": "drop",
                     "issue": item["issue"], "note": item["reason"]})
    return sorted(rows, key=lambda r: (r["issue"] or 0, r["pr"], r["kind"], r["name"]))


def _issue_of(manifest: dict, key: str) -> int | None:
    pr = int(key.split(":", 1)[0])
    return manifest.get("pr_issue", {}).get(str(pr))


def render_markdown(manifest: dict, link=lambda n: f"#{n}") -> str:
    """The manifest as Markdown: units, workstreams and drops."""
    lines = [f"# {manifest['language']} migration units", "",
             "| Unit | Workstream | Query id | Path | Precision | Issues | Sources | Models |",
             "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for unit in manifest["units"]:
        lines.append(f"| {unit['unit']} | {unit['workstream']} | `{unit['id']}` | `{unit.get('patch_existing') or unit['path']}`"
                     f"{' (patch)' if unit.get('patch_existing') else ''} | {unit['precision']} | "
                     f"{', '.join(link(i) for i in unit['issues'])} | {', '.join(unit['sources'])} | "
                     f"{', '.join(m['target'].rsplit('/', 1)[-1] for m in unit.get('models') or []) or '-'} |")
    lines += ["", "## Workstreams", ""]
    for name, units in manifest["workstreams"].items():
        lines.append(f"- **{name}**: {', '.join(units)}")
    if manifest["dropped"]:
        lines += ["", "## Dropped", "", "| Source | Issue | Covered by | Reason |", "| --- | --- | --- | --- |"]
        for item in manifest["dropped"]:
            lines.append(f"| {item['source']} | {link(item['issue'])} | {item.get('covered_by') or '-'} | {item['reason']} |")
    if manifest.get("notes"):
        lines += ["", "## Notes", ""] + [f"- {n}" for n in manifest["notes"]]
    return "\n".join(lines) + "\n"


def issue_comment(manifest: dict, issue: int, repo: str) -> str:
    """The short comment for one gap issue: its units and what was merged or dropped."""
    rows = [r for r in per_source_rows(manifest) if r["issue"] == issue]
    lines = ["<!-- ccp-reconciliation -->", f"**Community Packs migration plan ({manifest['language']})**", ""]
    for row in rows:
        what = f"`{row['name']}` ({row['kind']}, from https://github.com/{repo}/pull/{row['pr']})"
        if row["decision"] == "drop":
            lines.append(f"- {what}: dropped. {row['note']}")
        else:
            lines.append(f"- {what}: unit `{row['unit']}` (workstream {row['workstream']}) as `{row['id']}` at "
                         f"`{row['path']}`, {row['decision']}.{(' ' + row['note']) if row['note'] else ''}")
    lines += ["", "Flow: one pull request per unit in the public fork first (tests, CI and Copilot code review "
              "triaged), then a human-gated pull request to GitHubSecurityLab/CodeQL-Community-Packs. The template "
              "pull request stays open until its unit lands upstream."]
    return "\n".join(lines) + "\n"


def batch_comment(manifest: dict, repo: str) -> str:
    """The batch comment for the tracking issue: every issue, its units and decisions."""
    lines = [f"**{manifest['language']}: Community Packs reconciliation**", "",
             f"{len(manifest['units'])} migration units from "
             f"{len({r['source'] for r in per_source_rows(manifest) if r['kind'] == 'query'})} template queries; "
             f"{sum(1 for d in manifest['dropped'] if d.get('kind', 'query') == 'query')} queries dropped. "
             "Each unit is built in the fork first, then sent upstream after a human review.", "",
             "| Issue | Template PR | Source | Unit | Decision | Query id |", "| --- | --- | --- | --- | --- | --- |"]
    for row in per_source_rows(manifest):
        lines.append(f"| https://github.com/{repo}/issues/{row['issue']} | https://github.com/{repo}/pull/{row['pr']} | "
                     f"`{row['name']}` | {row['unit'] or '-'} | {row['decision']}{(': ' + row['note']) if row['decision'] == 'drop' else ''} | "
                     f"{('`' + row['id'] + '`') if row['id'] else '-'} |")
    lines += ["", "Workstreams (no two touch the same file):", ""]
    for name, units in manifest["workstreams"].items():
        lines.append(f"- {name}: {', '.join(units)}")
    for note in manifest.get("upstream", {}).get("tracker_notes", []):
        lines.append(f"\n{note}")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- workbook

SHEET = "CCP migration"
COLUMNS = ("Issue", "Template PR", "Source", "Kind", "Unit", "Workstream", "Final query id", "CCP path", "Decision",
           "Note", "Fork PR", "Upstream PR", "Status")
# Per-issue sheets that get a "CCP units" cell. Their own triage cells (Destination and so on) are left as they are.
ISSUE_SHEETS = ("Tracking issues", "Upstream triage")
ISSUE_COLUMN = "CCP units"


def fill_issue_sheets(book, manifest: dict) -> int:
    """Write the units of each issue into the ``CCP units`` column of the per-issue sheets. Returns the cells set."""
    units: dict[int, list[str]] = {}
    for unit in manifest["units"]:
        for issue in unit["issues"]:
            units.setdefault(int(issue), []).append(f"{unit['unit']} {unit['id']}")
    dropped: dict[int, list[str]] = {}
    for drop in manifest.get("dropped", []):
        for issue in drop.get("issues") or ([drop["issue"]] if drop.get("issue") else []):
            dropped.setdefault(int(issue), []).append(f"dropped {drop['source']}, covered by {drop.get('covered_by', '')}")
    changed = 0
    for name in ISSUE_SHEETS:
        if name not in book.sheetnames:
            continue
        sheet = book[name]
        header = [c.value for c in sheet[1]]
        if "Issue" not in header:
            continue
        col = header.index(ISSUE_COLUMN) + 1 if ISSUE_COLUMN in header else len(header) + 1
        sheet.cell(row=1, column=col, value=ISSUE_COLUMN)
        issue_col = header.index("Issue") + 1
        for row in range(2, sheet.max_row + 1):
            match = re.search(r"(\d+)\s*$", str(sheet.cell(row=row, column=issue_col).value or ""))
            number = int(match.group(1)) if match else None
            if number in units or number in dropped:
                text = "\n".join(units.get(number, []) + dropped.get(number, []))
                sheet.cell(row=row, column=col, value=text)
                changed += 1
    return changed


def update_workbook(manifest: dict, workbook: Path, apply: bool, repo: str) -> dict:
    """Add or refresh the CCP migration sheet. Rows of other languages and the PR and status cells are kept."""
    import openpyxl

    book = openpyxl.load_workbook(workbook)
    sheet = book[SHEET] if SHEET in book.sheetnames else book.create_sheet(SHEET)
    kept, old = [], {}
    if sheet.max_row >= 2:
        for values in sheet.iter_rows(min_row=2, values_only=True):
            record = dict(zip(COLUMNS, values))
            if record.get("Source") and str(record.get("Source")).startswith(f"{manifest['language']}:"):
                old[record["Source"]] = record
            elif any(v is not None for v in values):
                kept.append(values)
    rows = []
    for row in per_source_rows(manifest):
        source = f"{manifest['language']}:{row['source']}"
        previous = old.get(source, {})
        rows.append((f"https://github.com/{repo}/issues/{row['issue']}", f"https://github.com/{repo}/pull/{row['pr']}", source,
                     row["kind"], row["unit"], row["workstream"], row["id"], row["path"], row["decision"], row["note"],
                     previous.get("Fork PR"), previous.get("Upstream PR"),
                     previous.get("Status") or ("dropped" if row["decision"] == "drop" else "planned")))
    sheet.delete_rows(1, sheet.max_row)
    sheet.append(COLUMNS)
    for values in kept + rows:
        sheet.append(list(values))
    issue_cells = fill_issue_sheets(book, manifest)
    result = {"sheet": SHEET, "rows": len(rows), "kept_other_rows": len(kept), "issue_cells": issue_cells,
              "applied": apply}
    if apply:
        book.save(workbook)
    return result


# --------------------------------------------------------------------------- main


def parse_pairs(values: list[str]) -> dict[int, int]:
    out = {}
    for value in values:
        pr, _, issue = value.partition("=")
        out[int(pr)] = int(issue or 0)
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    inv = sub.add_parser("inventory", help="read every query and model file, list candidate overlaps")
    inv.add_argument("--template", required=True, type=Path)
    inv.add_argument("--language", required=True)
    inv.add_argument("--pr", action="append", required=True, help="template pull request=issue, repeatable")
    inv.add_argument("--base", default="main")
    inv.add_argument("--ccp", type=Path)
    inv.add_argument("--ccp-ref", default="origin/main")
    inv.add_argument("--draft", action="append", type=int, default=[], help="CCP draft pull request, repeatable")
    inv.add_argument("--stock", type=Path, help="a github/codeql checkout")
    inv.add_argument("--out", required=True, type=Path)
    man = sub.add_parser("manifest", help="check the decisions and write the manifest")
    man.add_argument("--inventory", required=True, type=Path)
    man.add_argument("--decisions", required=True, type=Path)
    man.add_argument("--out", required=True, type=Path)
    man.add_argument("--md", type=Path)
    ren = sub.add_parser("render", help="write the tracker comments from the manifest")
    ren.add_argument("--manifest", required=True, type=Path)
    ren.add_argument("--out-dir", required=True, type=Path)
    ren.add_argument("--template-repo", default="codeql-forks-felickz/codeql-development-template")
    xl = sub.add_parser("excel", help="add or refresh the CCP migration sheet of the tracker workbook")
    xl.add_argument("--manifest", required=True, type=Path)
    xl.add_argument("--workbook", required=True, type=Path)
    xl.add_argument("--template-repo", default="codeql-forks-felickz/codeql-development-template")
    xl.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)

    if args.command == "inventory":
        prs = parse_pairs(args.pr)
        queries, models = template_inventory(args.template, args.language, prs, args.base)
        others = []
        if args.ccp:
            others += ccp_queries(args.ccp, args.language, args.ccp_ref)
            others += draft_queries(args.ccp, args.language, args.ccp_ref, args.draft)
        if args.stock:
            others += stock_queries(args.stock, args.language)
        data = {"language": args.language, "pr_issue": {str(k): v for k, v in prs.items()},
                "template": {"queries": queries, "models": models}, "others": others, "overlaps": overlaps(queries, others)}
        args.out.write_text(json.dumps(data, indent=1), encoding="utf-8")
        names = collections.Counter(q["name"] for q in queries)
        print(f"{len(queries)} queries ({len(names)} names), {len(models)} model files, {len(others)} other queries, "
              f"{len(data['overlaps'])} candidate overlaps")
        for name, count in sorted(names.items()):
            if count > 1:
                print(f"  duplicate name: {name} x{count}")
        return 0
    if args.command == "manifest":
        inventory = json.loads(args.inventory.read_text(encoding="utf-8"))
        decisions = json.loads(args.decisions.read_text(encoding="utf-8"))
        problems = validate(inventory, decisions)
        for problem in problems:
            print(f"problem: {problem}", file=sys.stderr)
        if problems:
            return 1
        manifest = build_manifest(inventory, decisions)
        args.out.write_text(json.dumps(manifest, indent=1), encoding="utf-8")
        if args.md:
            args.md.write_text(render_markdown(manifest), encoding="utf-8")
        print(f"{len(manifest['units'])} units in {len(manifest['workstreams'])} workstreams, {len(manifest['dropped'])} dropped")
        return 0
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    if args.command == "render":
        args.out_dir.mkdir(parents=True, exist_ok=True)
        for issue in sorted({r["issue"] for r in per_source_rows(manifest)}):
            (args.out_dir / f"issue-{issue}.md").write_text(issue_comment(manifest, issue, args.template_repo), encoding="utf-8")
        (args.out_dir / "tracker-batch.md").write_text(batch_comment(manifest, args.template_repo), encoding="utf-8")
        print(f"wrote {len(list(args.out_dir.glob('issue-*.md')))} issue comments and tracker-batch.md to {args.out_dir}")
        return 0
    print(json.dumps(update_workbook(manifest, args.workbook, args.apply, args.template_repo)))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
