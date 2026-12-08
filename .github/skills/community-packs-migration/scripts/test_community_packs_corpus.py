"""Offline tests for community_packs_corpus.py. Run: python -m unittest test_community_packs_corpus"""

import argparse
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
import community_packs_corpus as corpus  # noqa: E402


class Clone(unittest.TestCase):
    def fake_run(self, fetched):
        def run(cmd, cwd=None, timeout=None, env=None):
            if cmd[:2] == ["git", "fetch"]:
                fetched.append(cmd[-1])
            if cmd[:2] == ["git", "init"]:
                (Path(cwd) / ".git").mkdir()
            out = f"sha-of-{fetched[-1]}\n" if cmd[:2] == ["git", "rev-parse"] else ""
            return subprocess.CompletedProcess(cmd, 0, out, "")
        return run

    def test_a_cached_checkout_is_reused_only_for_the_same_ref(self):
        fetched = []
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(corpus, "run", self.fake_run(fetched)):
            dest = Path(tmp) / "o__r"
            self.assertEqual(corpus.clone("o/r", "v1", dest, {}), "sha-of-v1")
            self.assertEqual(corpus.clone("o/r", "v1", dest, {}), "sha-of-v1")
            self.assertEqual(corpus.clone("o/r", "v2", dest, {}), "sha-of-v2")
            self.assertEqual(corpus.clone("o/r", None, dest, {}), "sha-of-HEAD")
        self.assertEqual(fetched, ["v1", "v2", "HEAD"])


class Build(unittest.TestCase):
    def test_a_rebuild_drops_unselected_checkouts_and_refuses_a_second_ref_of_one_repository(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "src" / "old__repo").mkdir(parents=True)

            def clone(repo, ref, dest, env):
                dest.mkdir(parents=True, exist_ok=True)
                return f"sha-{ref}"

            args = argparse.Namespace(out=out, language="python", codeql="codeql", threads=1, ram=1000)
            ok = subprocess.CompletedProcess([], 0, "", "")
            with mock.patch.object(corpus, "clone", clone), mock.patch.object(corpus, "create_database", return_value=ok), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(corpus.build(args, [("o/a", "v1", {}), ("o/a", "v2", {}), ("o/a", "v1", {})]), 0)
            manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(sorted(p.name for p in (out / "src").iterdir()), ["o__a"])
        self.assertEqual([(r["repo"], r["ref"]) for r in manifest["repos"]], [("o/a", "v1")])
        self.assertEqual(manifest["skipped"], [{"repo": "o/a", "ref": "v2", "reason": "conflicts with o/a@v1 in the same corpus"}])


if __name__ == "__main__":
    unittest.main()
