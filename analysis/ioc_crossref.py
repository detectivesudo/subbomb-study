#!/usr/bin/env python3
"""
ioc_crossref.py - check a sanitized sub-bombing corpus against published IOCs.

    python3 analysis/ioc_crossref.py data/corpus_sanitized.csv data/published_iocs.csv

Match rules:
  * IP     - exact match, or the published IP falls inside a /16 that a
             form-submission IP in the corpus belongs to (catches masked IPs
             such as x.y.0.0 that some ESPs log).
  * domain - exact match or subdomain match in either direction, against the
             corpus sender, bounce and HELO hosts.
  * url / email - reduced to their host, then matched as a domain.

Exit code 0 = no overlap, 1 = overlap found. Output stays defanged.
"""

import argparse
import csv
import ipaddress
import sys
from collections import Counter
from urllib.parse import urlsplit


def refang(v: str) -> str:
    return v.replace("hxxp", "http").replace("[://]", "://").replace("[.]", ".").replace("[@]", "@")


def defang(v: str) -> str:
    return v.replace(".", "[.]")


def host_of(kind: str, value: str) -> str:
    if kind == "url":
        return (urlsplit(value).hostname or "").lower()
    if kind == "email":
        return value.rsplit("@", 1)[-1].lower()
    return value.lower()


def related(a: str, b: str) -> bool:
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def main() -> int:
    ap = argparse.ArgumentParser(description="Cross-reference corpus against published IOCs.")
    ap.add_argument("corpus")
    ap.add_argument("iocs")
    a = ap.parse_args()

    with open(a.corpus, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    with open(a.iocs, newline="", encoding="utf-8") as f:
        iocs = list(csv.DictReader(f))

    ips = {refang(r[c]) for r in rows for c in ("remote_ip", "submit_ip") if r[c]}
    submit_nets = {ipaddress.ip_network(f"{refang(r['submit_ip'])}/16", strict=False)
                   for r in rows if r["submit_ip"]}
    hosts = {refang(r[c]).lower() for r in rows
             for c in ("sender_domain", "bounce_domain", "helo_host") if r[c]}

    hits = []
    for ioc in iocs:
        kind, raw = ioc["type"], refang(ioc["indicator"])
        if kind == "ip":
            ip = ipaddress.ip_address(raw)
            if raw in ips:
                hits.append((ioc, "exact IP"))
            elif any(ip in net for net in submit_nets):
                hits.append((ioc, "inside a form-submission /16"))
        else:
            h = host_of(kind, raw)
            for c in hosts:
                if related(h, c):
                    hits.append((ioc, f"host match with {defang(c)}"))
                    break

    by_src = Counter(i["source"] for i in iocs)
    print(f"Corpus: {len(rows)} messages, {len(ips)} IPs "
          f"({len(submit_nets)} form-submission /16s), {len(hosts)} hostnames")
    print(f"IOCs:   {len(iocs)} network indicators -> " +
          ", ".join(f"{s} {n}" for s, n in sorted(by_src.items())))
    if not hits:
        print("Result: no overlap (exact, subdomain, or /16 containment)")
        return 0
    for ioc, why in hits:
        print(f"HIT     {ioc['indicator']} ({ioc['source']}): {why}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
