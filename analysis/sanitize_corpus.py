#!/usr/bin/env python3
"""
sanitize_corpus.py - turn a private `subbomb.py export` CSV into a publishable one.

Drops every column that can identify the target mailbox or a person
(Message-ID, From/Reply-To addresses and display names, Return-Path, which
carries the recipient address on VERP bounces, subjects, List-Id, file names),
defangs every IP and hostname, and adds an analyst language column.

    python3 analysis/sanitize_corpus.py private/corpus.csv data/corpus_sanitized.csv \
        --lang analyst_lang.csv

analyst_lang.csv is an optional two-column file (row id, language) holding a
human reading of each subject line, because subbomb.py's language tag is only
a heuristic.
"""

import argparse
import csv
import re
import sys

KEEP = [
    "received_utc", "dkim_ts", "delay_sec",
    "sender_domain", "bounce_domain", "helo_host", "esp",
    "remote_ip", "submit_ip",
    "spf", "dkim", "dmarc", "dmarc_policy",
    "has_unsub", "unsub_oneclick", "msg_class",
    "spamscore", "spam_action", "tracking_pixel",
]
DEFANG = {"sender_domain", "bounce_domain", "helo_host", "remote_ip", "submit_ip"}

# Anything that still looks like an address after column selection is a bug.
EMAIL_RE = re.compile(r"[\w.+=-]+@[\w-]+\.[\w.-]+")


def defang(v: str) -> str:
    return v.replace(".", "[.]") if v else v


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("src")
    ap.add_argument("dst")
    ap.add_argument("--lang", help="CSV of id,language from a manual read of subjects")
    a = ap.parse_args()

    lang = {}
    if a.lang:
        with open(a.lang, newline="", encoding="utf-8") as f:
            lang = {row[0]: row[1] for row in csv.reader(f) if row}

    with open(a.src, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    rows.sort(key=lambda r: r["received_utc"])

    out = []
    for n, r in enumerate(rows, 1):
        rec = {"seq": n}
        for col in KEEP:
            v = r.get("from_domain" if col == "sender_domain" else col, "") or ""
            rec[col] = defang(v) if col in DEFANG else v
        rec["analyst_lang"] = lang.get(r.get("id", ""), "")
        blob = " ".join(str(x) for x in rec.values())
        if EMAIL_RE.search(blob.replace("[.]", ".")):
            sys.exit(f"refusing to write: row {n} still contains an email address")
        out.append(rec)

    with open(a.dst, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0].keys()))
        w.writeheader()
        w.writerows(out)
    print(f"wrote {len(out)} rows, {len(out[0])} columns -> {a.dst}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
