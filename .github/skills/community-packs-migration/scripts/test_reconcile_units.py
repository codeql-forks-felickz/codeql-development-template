"""Offline tests for reconcile_units.py. Run: python -m unittest test_reconcile_units"""

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
import reconcile_units as ru  # noqa: E402

REPO = "owner/tracker"


def q(key, cwes=(79,), apis=(), qid=None, issue=1):
    pr, name = key.split(":")
    return {"key": key, "pr": int(pr), "issue": issue, "name": name, "id": qid or f"cs/{name.lower()}",
            "cwes": list(cwes), "apis": list(apis)}


def inventory(queries, models=(), others=()):
    return {"language": "csharp", "pr_issue": {str(x["pr"]): x["issue"] for x in [*queries, *models]},
            "template": {"queries": list(queries), "models": list(models)}, "others": list(others)}


def unit(name, sources, cwe=79, ws="ws1", **extra):
    pascal = "".join(p.capitalize() for p in name.split("-"))
    return {"unit": name, "id": f"githubsecuritylab/cs/{name}", "path": f"csharp/src/security/CWE-{cwe:03d}/{pascal}.ql",
            "group": "security", "cwe": cwe, "precision": "medium", "sources": sources, "workstream": ws, **extra}


class Tokens(unittest.TestCase):
    def test_api_tokens_keep_distinctive_type_and_namespace_names(self):
        text = 'c.hasFullyQualifiedName("System.Web", "HttpResponse") and m.getName() = "Write" and "ab" = x'
        self.assertEqual(ru.api_tokens(text), ["HttpResponse", "System.Web", "Write"])

    def test_model_tokens_name_the_member_and_the_sink_kind(self):
        rows = [{"extensible": "sinkModel", "row": ["System.IO", "File", "False", "ReadAllText", "", "", "Argument[0]",
                                                     "path-injection", "manual"]},
                {"extensible": "threatModelConfiguration", "row": ["local", "True", "0"]}]
        self.assertEqual(ru.model_tokens(rows), ["File", "ReadAllText", "System.IO.File.ReadAllText", "kind:path-injection"])


class Compare(unittest.TestCase):
    def test_the_same_name_is_a_certain_duplicate(self):
        self.assertEqual(ru.compare(q("1:UnsafeReflection", (470,)), q("2:UnsafeReflection", (470,)))["score"], 100)

    def test_an_exact_cwe_and_two_shared_apis_is_a_strong_overlap(self):
        found = ru.compare(q("1:A", (918,), ("HttpClient", "GetAsync")), q("2:B", (918,), ("HttpClient", "GetAsync", "X")))
        self.assertEqual((found["score"], found["shared_apis"]), (85, ["GetAsync", "HttpClient"]))

    def test_a_shared_cwe_alone_is_weak_and_nothing_shared_is_none(self):
        self.assertEqual(ru.compare(q("1:A", (352,)), q("2:B", (352,)))["score"], 30)
        self.assertIsNone(ru.compare(q("1:A", (79,)), q("2:B", (400,))))

    def test_stock_pairs_need_more_than_a_shared_cwe(self):
        template = [q("1:A", (352,))]
        others = [{"source": "stock", "name": "S", "path": "s.ql", "id": "cs/s", "cwes": [352], "apis": []},
                  {"source": "ccp", "name": "C", "path": "c.ql", "id": "cs/c", "cwes": [352], "apis": []}]
        self.assertEqual([o["source"] for o in ru.overlaps(template, others)], ["ccp"])


class Validate(unittest.TestCase):
    def setUp(self):
        self.inv = inventory([q("1:UnsafeReflection", (470,)), q("2:UnsafeReflection", (470,), issue=2), q("3:Xss")],
                             [{"key": "3:System.Web.model.yml", "pr": 3, "issue": 1}],
                             [{"source": "ccp", "name": "RequestForgery", "id": "githubsecuritylab/cs/request-forgery",
                               "path": "csharp/src/security/CWE-918/RequestForgery.ql"}])

    def decisions(self, units, dropped=()):
        return {"language": "csharp", "units": units, "dropped": list(dropped)}

    def good(self):
        return [unit("unsafe-reflection", ["1:UnsafeReflection", "2:UnsafeReflection"], 470),
                unit("xss", ["3:Xss"], models=[{"source": "3:System.Web.model.yml",
                                                "target": "csharp/ext/manual/System.Web.xss.model.yml"}])]

    def test_a_complete_disjoint_plan_has_no_problems(self):
        self.assertEqual(ru.validate(self.inv, self.decisions(self.good())), [])

    def test_every_source_must_be_used_exactly_once(self):
        units = self.good()
        units[0]["sources"] = ["1:UnsafeReflection"]
        problems = ru.validate(self.inv, self.decisions(units, [{"source": "3:Xss", "reason": "covered"}]))
        self.assertIn("2:UnsafeReflection: in 0 units or drops, must be exactly 1", problems)
        self.assertIn("3:Xss: in 2 units or drops, must be exactly 1", problems)

    def test_the_path_must_follow_the_id_and_cwe(self):
        units = self.good()
        units[1]["path"] = "csharp/src/security/CWE-080/Xss.ql"
        self.assertEqual(ru.validate(self.inv, self.decisions(units)),
                         ["xss: path csharp/src/security/CWE-080/Xss.ql should be csharp/src/security/CWE-079/Xss.ql"])

    def test_a_new_query_without_a_cwe_is_a_problem_not_a_crash(self):
        units = self.good()
        del units[1]["cwe"]
        self.assertEqual(ru.validate(self.inv, self.decisions(units)),
                         ["xss: cwe None should be the CWE number of a new query"])

    def test_two_units_may_not_touch_the_same_file(self):
        units = self.good()
        units[0]["extra_files"] = ["csharp/ext/manual/System.Web.xss.model.yml"]
        self.assertEqual(ru.validate(self.inv, self.decisions(units)),
                         ["units unsafe-reflection and xss both touch csharp/ext/manual/System.Web.xss.model.yml"])

    def test_a_shipped_id_must_be_a_patch_of_that_query(self):
        units = self.good()
        units[1]["id"] = "githubsecuritylab/cs/request-forgery"
        units[1]["path"] = "csharp/src/security/CWE-079/RequestForgery.ql"
        self.assertTrue(any("is shipped by" in p for p in ru.validate(self.inv, self.decisions(units))))
        units[1].update(patch_existing="csharp/src/security/CWE-918/RequestForgery.ql",
                        path="csharp/src/security/CWE-918/RequestForgery.ql",
                        test_dir="csharp/test/security/CWE-918/RequestForgeryExtended/")
        self.assertEqual(ru.validate(self.inv, self.decisions(units)), [])

    def test_a_patch_must_target_a_shipped_query_and_keep_its_id(self):
        units = self.good()
        units[1].update(patch_existing="csharp/src/security/CWE-918/RequestForgery.ql", id="githubsecuritylab/cs/other")
        self.assertIn("xss: id githubsecuritylab/cs/other should be the shipped id githubsecuritylab/cs/request-forgery",
                      ru.validate(self.inv, self.decisions(units)))
        units[1]["patch_existing"] = "csharp/src/security/CWE-079/Missing.ql"
        self.assertIn("xss: patch target csharp/src/security/CWE-079/Missing.ql is not a shipped CCP query",
                      ru.validate(self.inv, self.decisions(units)))


class Render(unittest.TestCase):
    def setUp(self):
        inv = inventory([q("1:UnsafeReflection", (470,)), q("2:UnsafeReflection", (470,), issue=2),
                         q("3:ReverseDns", (350,))])
        units = [unit("unsafe-reflection", ["1:UnsafeReflection", "2:UnsafeReflection"], 470, note="Merged.")]
        self.manifest = ru.build_manifest(inv, {"language": "csharp", "units": units,
                                                "dropped": [{"source": "3:ReverseDns", "reason": "Drafted upstream."}]})

    def test_rows_mark_merges_and_drops_with_their_issue(self):
        rows = [(r["source"], r["issue"], r["decision"]) for r in ru.per_source_rows(self.manifest)]
        self.assertEqual(rows, [("1:UnsafeReflection", 1, "merge"), ("3:ReverseDns", 1, "drop"),
                                ("2:UnsafeReflection", 2, "merge")])

    def test_the_issue_comment_lists_only_that_issue_with_raw_links(self):
        text = ru.issue_comment(self.manifest, 2, REPO)
        self.assertIn("https://github.com/owner/tracker/pull/2", text)
        self.assertNotIn("ReverseDns", text)
        self.assertNotIn("\u2014", text)

    def test_the_batch_comment_counts_units_and_drops(self):
        self.assertIn("1 migration units from 3 template queries; 1 queries dropped.", ru.batch_comment(self.manifest, REPO))


class Workbook(unittest.TestCase):
    def test_refresh_keeps_other_languages_and_the_pr_and_status_cells(self):
        import openpyxl

        manifest = ru.build_manifest(inventory([q("1:A")]), {"language": "csharp", "units": [unit("a", ["1:A"])]})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "t.xlsx"
            book = openpyxl.Workbook()
            sheet = book.create_sheet(ru.SHEET)
            sheet.append(ru.COLUMNS)
            sheet.append(["i", "p", "java:9:J", "query"] + [None] * 9)
            sheet.append(["i", "p", "csharp:1:A", "query"] + [None] * 6 + ["fork#5", None, "in review"])
            book.save(path)
            self.assertEqual(ru.update_workbook(manifest, path, False, REPO)["kept_other_rows"], 1)
            ru.update_workbook(manifest, path, True, REPO)
            rows = list(openpyxl.load_workbook(path)[ru.SHEET].iter_rows(min_row=2, values_only=True))
        self.assertEqual([r[2] for r in rows], ["java:9:J", "csharp:1:A"])
        self.assertEqual((rows[1][4], rows[1][10], rows[1][12]), ("a", "fork#5", "in review"))

    def test_issue_sheets_get_a_units_cell_and_keep_their_own_cells(self):
        import openpyxl

        manifest = ru.build_manifest(inventory([q("1:A")]), {"language": "csharp", "units": [unit("a", ["1:A"])]})
        issue = manifest["units"][0]["issues"][0]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "t.xlsx"
            book = openpyxl.Workbook()
            sheet = book.create_sheet("Tracking issues")
            sheet.append(["Issue", "Destination"])
            sheet.append([f"https://github.com/{REPO}/issues/{issue}", "Community Packs"])
            sheet.append([f"https://github.com/{REPO}/issues/999", "github/codeql"])
            book.save(path)
            self.assertEqual(ru.update_workbook(manifest, path, True, REPO)["issue_cells"], 1)
            rows = list(openpyxl.load_workbook(path)["Tracking issues"].iter_rows(values_only=True))
        self.assertEqual(rows[0], ("Issue", "Destination", "CCP units"))
        self.assertEqual(rows[1][1:], ("Community Packs", f"a {manifest['units'][0]['id']}"))
        self.assertIsNone(rows[2][2])


if __name__ == "__main__":
    unittest.main()
