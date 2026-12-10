"""Smoke and regression tests. Stdlib only: python -m unittest discover -s tests"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures"
CORPUS = ROOT / "data" / "corpus_sanitized.csv"
IOCS = ROOT / "data" / "published_iocs.csv"


def run(*args, env=None):
    return subprocess.run([sys.executable, *map(str, args)], capture_output=True,
                          text=True, env=env, cwd=ROOT)


class TestTools(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = {**os.environ, "SUBBOMB_DB": str(Path(self.tmp.name) / "t.db")}

    def tearDown(self):
        self.tmp.cleanup()

    def test_subbomb_ingest_and_attribution(self):
        r = run(ROOT / "tools/subbomb.py", "ingest", *sorted(FIX.glob("*.eml")), env=self.env)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run(ROOT / "tools/subbomb.py", "attribution", env=self.env)
        self.assertEqual(r.returncode, 0, r.stderr)
        # one full and one GDPR-coarsened submitter IP in the same /16 must cluster
        self.assertIn("198[.]51[.]0[.]0/16", r.stdout)
        self.assertNotIn("198.51.100.23", r.stdout, "output must stay defanged")

    def test_hash_manifest_roundtrip(self):
        emls = sorted(FIX.glob("*.eml"))
        r = run(ROOT / "analysis/hash_manifest.py", *emls)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("@", r.stdout, "manifest must not carry addresses")
        man = Path(self.tmp.name) / "m.csv"
        man.write_text(r.stdout, encoding="utf-8")
        r = run(ROOT / "analysis/hash_manifest.py", "--verify", man, *emls)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn(f"{len(emls)}/{len(emls)} files match", r.stdout)

    def test_eml_triage_json(self):
        r = run(ROOT / "tools/eml_triage.py", FIX / "01_confirm_mailchimp.eml", "--json")
        self.assertIn(r.returncode, (0, 1, 2), r.stderr)
        self.assertIsInstance(json.loads(r.stdout), dict)


class TestCaseStudyFigures(unittest.TestCase):
    """The README quotes these numbers; fail if the data and the write-up drift apart."""

    @classmethod
    def setUpClass(cls):
        r = run(ROOT / "analysis/wave_stats.py", CORPUS, "--json")
        assert r.returncode == 0, r.stderr
        cls.d = json.loads(r.stdout)

    def test_volume_and_burst(self):
        d = self.d
        self.assertEqual((d["messages"], d["sender_domains"], d["esps"]), (21, 20, 16))
        b = d["burst"]
        self.assertEqual((b["messages"], b["first_contacts_in_90s"], b["non_english"]), (16, 7, 12))
        self.assertEqual(b["first_contacts_span_s"], 82)
        self.assertEqual(b["median_gap_s"], 27)

    def test_auth(self):
        a = self.d["auth"]
        self.assertEqual(a["spf_pass"], "20/21 (95%)")
        self.assertEqual(a["dkim_pass"], "19/21 (90%)")
        self.assertEqual(a["dmarc_pass"], "15/21 (71%)")
        self.assertEqual(a["inbox"], "20/21 (95%)")
        self.assertEqual(a["enforcing_dmarc_domains"], "9/20")

    def test_languages_and_submit_net(self):
        self.assertEqual(self.d["language_count"], 13)
        self.assertEqual(self.d["shared_submit_networks"], ["193[.]233[.]0[.]0/16"])


class TestPublishedData(unittest.TestCase):
    def test_no_overlap_with_published_iocs(self):
        r = run(ROOT / "analysis/ioc_crossref.py", CORPUS, IOCS)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("37 network indicators", r.stdout)

    def test_public_files_are_defanged_and_anonymous(self):
        import re
        live_ip = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
        address = re.compile(r"[\w.+=-]+@[\w-]+\.[a-z]{2,}", re.I)
        for p in ("README.md", "data/corpus_sanitized.csv", "data/published_iocs.csv"):
            text = (ROOT / p).read_text(encoding="utf-8")
            self.assertIsNone(live_ip.search(text), f"live IP in {p}")
            self.assertIsNone(address.search(text), f"undefanged address in {p}")


if __name__ == "__main__":
    unittest.main()
