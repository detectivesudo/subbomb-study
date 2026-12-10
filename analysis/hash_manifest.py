#!/usr/bin/env python3
"""
hash_manifest.py - publish proof that the raw corpus exists without publishing the corpus.

    python3 analysis/hash_manifest.py ~/mail-export/*.eml > data/evidence_manifest.csv
    python3 analysis/hash_manifest.py --verify data/evidence_manifest.csv ~/mail-export/*.eml

Writes one row per raw .eml: SHA-256 of the exact file bytes, size, and the received time
taken from the newest Received header. No addresses, subjects or bodies leave the machine,
so the manifest is safe to commit. Anyone you later share a raw file with (an ESP abuse
desk, a reviewer) can hash it and match it to a row here.

Stdlib only.
"""

import argparse
import csv
import email
import email.policy
import email.utils
import hashlib
import sys
from datetime import timezone
from pathlib import Path


def received_utc(raw: bytes) -> str:
    msg = email.message_from_bytes(raw, policy=email.policy.compat32)
    top = msg.get_all("Received") or []
    if top and ";" in top[0]:
        dt = email.utils.parsedate_to_datetime(top[0].rsplit(";", 1)[1].strip())
        if dt is not None and dt.tzinfo is not None:
            return dt.astimezone(timezone.utc).isoformat()
    return ""


def rows(paths):
    out = []
    for p in paths:
        raw = Path(p).read_bytes()
        out.append({"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw),
                    "received_utc": received_utc(raw)})
    return sorted(out, key=lambda r: (r["received_utc"], r["sha256"]))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--verify", metavar="MANIFEST", help="check files against an existing manifest")
    ap.add_argument("files", nargs="+")
    a = ap.parse_args()

    current = rows(a.files)
    if a.verify:
        with open(a.verify, newline="", encoding="utf-8") as f:
            known = {r["sha256"] for r in csv.DictReader(f)}
        missing = [r for r in current if r["sha256"] not in known]
        for r in current:
            print(f"{'OK  ' if r['sha256'] in known else 'MISS'} {r['sha256']}")
        print(f"{len(current) - len(missing)}/{len(current)} files match {a.verify}")
        sys.exit(1 if missing else 0)

    w = csv.DictWriter(sys.stdout, fieldnames=["sha256", "bytes", "received_utc"])
    w.writeheader()
    w.writerows(current)


if __name__ == "__main__":
    main()
