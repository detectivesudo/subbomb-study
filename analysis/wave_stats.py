#!/usr/bin/env python3
"""
wave_stats.py - recompute every figure in the case study from the sanitized corpus.

    python3 analysis/wave_stats.py data/corpus_sanitized.csv
    python3 analysis/wave_stats.py data/corpus_sanitized.csv --json

Stdlib only. Reads the defanged CSV and refangs internally for math, never for output.
"""

import argparse
import csv
import ipaddress
import json
import statistics
import sys
from collections import Counter
from datetime import datetime, timedelta

BURST_GAP = timedelta(minutes=10)  # a gap longer than this ends the burst


def refang(v: str) -> str:
    return v.replace("[.]", ".")


def ts(v: str) -> datetime:
    return datetime.fromisoformat(v)


def pct(n: int, d: int) -> str:
    return f"{n}/{d} ({round(100 * n / d)}%)"


def find_burst(times):
    """Longest run of messages where no gap exceeds BURST_GAP."""
    best, start = (0, 0), 0
    for i in range(1, len(times) + 1):
        if i == len(times) or times[i] - times[i - 1] > BURST_GAP:
            if i - start > best[1] - best[0]:
                best = (start, i)
            start = i
    return best


def analyse(rows):
    rows = sorted(rows, key=lambda r: r["received_utc"])
    n = len(rows)
    times = [ts(r["received_utc"]) for r in rows]
    b0, b1 = find_burst(times)
    burst = rows[b0:b1]
    btimes = times[b0:b1]
    gaps = [(b - a).total_seconds() for a, b in zip(btimes, btimes[1:])]

    # how many first contacts landed in the first 90 seconds of the burst
    first_90 = sum(1 for t in btimes if (t - btimes[0]).total_seconds() <= 90)
    first_90_span = max((t - btimes[0]).total_seconds() for t in btimes
                        if (t - btimes[0]).total_seconds() <= 90)

    def passed(col):
        return sum(r[col] == "pass" for r in rows)

    all3 = sum(all(r[c] == "pass" for c in ("spf", "dkim", "dmarc")) for r in rows)
    enforcing = {r["sender_domain"] for r in rows if r["dmarc_policy"] in ("quarantine", "reject")}
    senders = {r["sender_domain"] for r in rows}
    langs = Counter(r["analyst_lang"] for r in rows)
    burst_non_en = sum(r["analyst_lang"] != "English" for r in burst)

    confirm_needed = sum(r["msg_class"] == "doi_confirm" for r in rows)

    submit = sorted({refang(r["submit_ip"]) for r in rows if r["submit_ip"]})
    nets = Counter(str(ipaddress.ip_network(f"{ip}/16", strict=False)) for ip in submit)
    shared = [net for net, c in nets.items() if c > 1]

    return {
        "messages": n,
        "sender_domains": len(senders),
        "esps": len({r["esp"] for r in rows}),
        "first_utc": rows[0]["received_utc"],
        "last_utc": rows[-1]["received_utc"],
        "burst": {
            "messages": len(burst),
            "start_utc": burst[0]["received_utc"],
            "end_utc": burst[-1]["received_utc"],
            "minutes": round((btimes[-1] - btimes[0]).total_seconds() / 60, 1),
            "median_gap_s": statistics.median(gaps),
            "longest_gap_s": max(gaps),
            "first_contacts_in_90s": first_90,
            "first_contacts_span_s": first_90_span,
            "non_english": burst_non_en,
        },
        "tail_messages": n - len(burst),
        "auth": {
            "spf_pass": pct(passed("spf"), n),
            "dkim_pass": pct(passed("dkim"), n),
            "dmarc_pass": pct(passed("dmarc"), n),
            "all_three": pct(all3, n),
            "inbox": pct(sum(r["spam_action"] == "inbox" for r in rows), n),
            "enforcing_dmarc_domains": f"{len(enforcing)}/{len(senders)}",
            "mean_spamscore": round(statistics.mean(int(r["spamscore"]) for r in rows), 1),
            "max_spamscore": max(int(r["spamscore"]) for r in rows),
        },
        "languages": dict(langs.most_common()),
        "language_count": len(langs),
        "classes": dict(Counter(r["msg_class"] for r in rows).most_common()),
        "double_opt_in": pct(confirm_needed, n),
        "list_unsubscribe": pct(sum(r["has_unsub"] == "1" for r in rows), n),
        "one_click_unsub": pct(sum(r["unsub_oneclick"] == "1" for r in rows), n),
        "esp_counts": dict(Counter(r["esp"] for r in rows).most_common()),
        "submit_ips": [s.replace(".", "[.]") for s in submit],
        "shared_submit_networks": [s.replace(".", "[.]") for s in shared],
    }


def show(d):
    b = d["burst"]
    print(f"Corpus: {d['messages']} messages, {d['sender_domains']} sender domains, "
          f"{d['esps']} sending platforms ({d['first_utc'][:10]} to {d['last_utc'][:10]})")
    print(f"Burst:  {b['messages']} messages {b['start_utc'][11:19]}-{b['end_utc'][11:19]} UTC "
          f"({b['minutes']} min), median gap {b['median_gap_s']:.0f}s, longest {b['longest_gap_s']:.0f}s")
    print(f"        {b['first_contacts_in_90s']} first contacts in {b['first_contacts_span_s']:.0f}s; "
          f"{b['non_english']}/{b['messages']} not in English")
    print(f"Tail:   {d['tail_messages']} messages after the burst")
    print("Auth:   " + ", ".join(f"{k} {v}" for k, v in d["auth"].items()))
    print(f"Langs:  {d['language_count']} -> {d['languages']}")
    print(f"Class:  {d['classes']}; double opt-in {d['double_opt_in']}")
    print(f"Unsub:  List-Unsubscribe {d['list_unsubscribe']}, one-click {d['one_click_unsub']}")
    print(f"ESPs:   {d['esp_counts']}")
    print(f"Submit: {d['submit_ips']} shared /16: {d['shared_submit_networks'] or 'none'}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Recompute the case study figures.")
    ap.add_argument("csv")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    with open(a.csv, newline="", encoding="utf-8") as f:
        d = analyse(list(csv.DictReader(f)))
    print(json.dumps(d, indent=2, ensure_ascii=False)) if a.json else show(d)
    return 0


if __name__ == "__main__":
    sys.exit(main())
