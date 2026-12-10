#!/usr/bin/env python3
"""
subbomb.py - Subscription bombing corpus builder.

Ingests raw .eml / header dumps, extracts sender + auth + ESP fingerprints
into SQLite for pattern analysis.

Usage:
    ./subbomb.py ingest samples/*.eml
    ./subbomb.py ingest --stdin < msg.eml
    ./subbomb.py stats
    ./subbomb.py list [--esp sendgrid] [--no-unsub]
    ./subbomb.py timeline
    ./subbomb.py export corpus.csv
    ./subbomb.py iocs            # defanged indicator dump
"""

import argparse
import csv
import email
import email.policy
import email.utils
import hashlib
import ipaddress
import os
import re
import sqlite3
import sys
from datetime import datetime, timezone, timedelta
from pathlib import Path

# Override with SUBBOMB_DB=/path/to/corpus.db (used by the tests).
DB_PATH = Path(os.environ.get("SUBBOMB_DB", Path(__file__).parent / "subbomb.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS messages (
    id              INTEGER PRIMARY KEY,
    msg_hash        TEXT UNIQUE NOT NULL,
    message_id      TEXT,
    received_utc    TEXT,
    from_display    TEXT,
    from_addr       TEXT,
    from_domain     TEXT,
    org_domain      TEXT,
    return_path     TEXT,
    bounce_domain   TEXT,
    reply_to        TEXT,
    subject         TEXT,
    subject_lang    TEXT,
    remote_ip       TEXT,
    submit_ip       TEXT,
    helo_host       TEXT,
    esp             TEXT,
    spf             TEXT,
    dkim            TEXT,
    dmarc           TEXT,
    dmarc_policy    TEXT,
    has_unsub       INTEGER,
    unsub_oneclick  INTEGER,
    list_id         TEXT,
    msg_class       TEXT,
    dkim_ts         TEXT,
    delay_sec       INTEGER,
    spamscore       INTEGER,
    spam_action     TEXT,
    tracking_pixel  INTEGER,
    src_file        TEXT,
    ingested_utc    TEXT
);
CREATE INDEX IF NOT EXISTS idx_recv ON messages(received_utc);
CREATE INDEX IF NOT EXISTS idx_esp  ON messages(esp);
CREATE INDEX IF NOT EXISTS idx_dom  ON messages(org_domain);
"""

# ESP fingerprints: (label, [regexes matched against full raw headers])
ESP_SIGS = [
    ("SendGrid",            [r"sendgrid\.net", r"geopod-ismtpd", r"X-SG-EID", r"X-Sg-Eid"]),
    ("Salesforce MC",       [r"mc\.salesforce\.com", r"X-SFMC-Stack", r"X-Sfmc-Stack", r"exacttarget"]),
    ("Mapp/eC-Messenger",   [r"ec-messenger\.com", r"eC-Messenger"]),
    ("Mailchimp",           [r"mcsv\.net", r"mailchimp", r"X-MC-User"]),
    ("Mandrill (Mailchimp Transactional)", [r"mandrillapp\.com", r"X-Mandrill-User"]),
    ("Klaviyo",             [r"klaviyomail\.com", r"klaviyo"]),
    ("Braze",               [r"appboy", r"braze\.com"]),
    ("HubSpot",             [r"hubspotemail\.net", r"X-HS-"]),
    ("Amazon SES",          [r"amazonses\.com"]),
    ("Mailgun",             [r"mailgun\.org", r"X-Mailgun"]),
    ("Postmark",            [r"pstmrk\.it", r"postmarkapp"]),
    ("Iterable",            [r"iterable\.com"]),
    ("Marketo",             [r"mktomail\.com", r"X-MSFBL"]),
    ("Adobe Campaign",      [r"neolane", r"adobe(-|\.)campaign"]),
    ("Sailthru",            [r"sailthru\.com"]),
    ("Emarsys",             [r"emarsys(mail)?\.(net|com)"]),
    ("Selligent",           [r"slgnt\.eu", r"selligent"]),
    ("Zoho Campaigns",      [r"zohomail|zcsend"]),
    ("Constant Contact",    [r"constantcontact|ctctusercontent"]),
    ("Brevo/Sendinblue",    [r"sendinblue|brevo"]),
    ("JustClick (RU)",      [r"justclick\.(ru|live)", r"X-Mailru-Msgtype"]),
    ("Stibee (KR)",         [r"stibee\.com"]),
    ("Mailrelay",           [r"mailrelay"]),
    ("cPanel/Exim (self-hosted)", [r"X-Source-Dir", r"X-Get-Message-Sender-Via", r"with local \(Exim"]),
    ("Microsoft 365 / EOP",  [r"outbound\.protection\.outlook\.com", r"X-MS-Exchange", r"protection\.outlook\.com"]),
    ("On-prem Exchange",     [r"Microsoft SMTPSVC", r"\.dom\b.*Microsoft SMTP Server", r"X-MS-Exchange-Crosstenant-Fromentityheader"]),
    ("PHP mail() / web app", [r"X-Authentication-Warning:.*apache", r"\(from (apache|www-data|nobody)@localhost\)", r"PHPMailer", r"activeMailLib", r"SwiftMailer", r"\bswift@"]),
    ("Self-hosted MTA (local inject)", [r"from userid \d+", r"Postfix, from userid"]),
    ("CleverReach (DE)",     [r"crsend\.com", r"cleverreach\.com"]),
    ("Strato/RZone (DE)",    [r"rzone\.de", r"strato\.(de|com)", r"X-Rzg-Class-Id"]),
    ("Aruba (IT)",           [r"aruba\.it", r"X-Cmae-Envelope"]),
    ("home.pl (PL)",         [r"home\.net\.pl", r"X-Homepl-User-Id"]),
    ("Engaging Networks",    [r"e-activist\.com", r"engagingnetworks\.app"]),
    ("Drip",                 [r"dripemail\d?\.com", r"X-Drip-Sendingaccount"]),
    ("Unisender (RU)",      [r"unisender"]),
    ("SendPulse",           [r"sendpulse"]),
    ("GetResponse",         [r"getresponse"]),
    ("ActiveCampaign",      [r"activehosted|activecampaign"]),
]

# Message class heuristics -> (label, regexes on subject/body)
CLASS_SIGS = [
    ("doi_confirm",   [r"\bconfirm\b", r"\bbekr[aä]fta\b", r"double opt", r"verify your (email|subscription)",
                       r"\bbest[aä]tig", r"confirme[rz]?\b", r"activa(r|te) (tu|your)",
                       r"\u041f\u043e\u0434\u0442\u0432\u0435\u0440\u0434", r"\u043f\u043e\u0434\u043f\u0438\u0441\u043a",
                       r"patvirtin", r"bevestig", r"potvrd", r"megerosit", r"\u786e\u8ba4", r"\ud655\uc778"]),
    ("form_autoreply",[r"thank you for your (inquiry|enquiry|request|submission|message)",
                       r"we (have )?receiv(ed|e) your", r"your (request|inquiry) has been"]),
    ("welcome",       [r"\bwelcome\b", r"v[aä]lkommen", r"boas-vindas", r"bienvenu", r"willkommen",
                       r"benvenut", r"bienvenido"]),
    ("newsletter",    [r"newsletter", r"nyhetsbrev", r"nieuwsbrief", r"nyhedsbrev", r"newsletra",
                       # date-stamped subject = recurring periodical issue (daily/weekly digest)
                       r"\((mon|tue|wed|thu|fri|sat|sun)[a-z]*,?\s+\w{3,9}\s+\d{1,2},?\s+\d{4}\)",
                       r"\b(daily|weekly|monthly)\b.*\b(digest|round-?up|brief|bulletin|edition)\b",
                       r"\b(digest|round-?up|bulletin)\b.*\d{4}"]),
    ("account_created",[r"account (has been )?created", r"your new account", r"registration complete"]),
    ("promo_winback",  [r"\d{1,2}\s?%(\s?(off|rabatt|sleva|korting|descuento|sconto|remise|popust|rabat))?",
                        r"\bdiscount\b", r"\bcoupon\b", r"\bsitewide\b", r"\bs\.o\.s\b",
                        r"come back", r"still (thinking|interested)", r"don'?t miss", r"your cart",
                        r"\bpromo(tion)?\s?code\b", r"\brabatt\b", r"\bkod\b.*\brabat",
                        # promo/sale keywords across the languages seen in this corpus
                        r"\bpopust", r"\bupola\b", r"\bcene\b", r"\bsale\b", r"\bslev[ay]\b",
                        r"\bausverkauf\b", r"\bsaldi\b", r"\brebajas\b", r"\bwyprzeda", r"\boferta\b",
                        r"\bsem=?nak\b", r"\bpromocj"]),
]

CCTLD_LANG = {
    "se": "sv", "no": "no", "dk": "da", "fi": "fi", "de": "de", "at": "de", "ch": "de",
    "fr": "fr", "es": "es", "it": "it", "pt": "pt", "br": "pt", "nl": "nl", "be": "nl",
    "pl": "pl", "cz": "cs", "ru": "ru", "jp": "ja", "cn": "zh", "kr": "ko", "tr": "tr",
}

MULTI_PART_TLDS = {"co.uk", "com.br", "com.au", "co.jp", "co.nz", "com.mx", "co.za", "com.tr"}


def org_domain(domain: str) -> str:
    if not domain:
        return ""
    parts = domain.lower().strip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_PART_TLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain.lower()


def defang(s: str) -> str:
    if not s:
        return s
    s = re.sub(r"https?://", lambda m: m.group(0).replace("://", "[://]").replace("http", "hxxp"), s)
    try:
        ipaddress.ip_address(s)
        return s.replace(".", "[.]")
    except ValueError:
        pass
    return re.sub(r"\.(?=[a-zA-Z0-9])", "[.]", s)


def _auth_results(raw: str):
    """Collect every Authentication-Results value (Proton emits several)."""
    out = {"spf": None, "dkim": None, "dmarc": None, "dmarc_policy": None, "remote_ip": None}
    for m in re.finditer(r"^Authentication-Results:(.*?)(?=^\S|\Z)", raw, re.M | re.S | re.I):
        blob = " ".join(m.group(1).split())
        if s := re.search(r"\bspf=(\w+)", blob):
            out["spf"] = s.group(1)
        if s := re.search(r"\bdkim=(\w+)", blob):
            out["dkim"] = s.group(1)
        if s := re.search(r"\bdmarc=(\w+)", blob):
            out["dmarc"] = s.group(1)
        if s := re.search(r"\(p=(\w+)", blob):
            out["dmarc_policy"] = s.group(1)
        if s := re.search(r"smtp\.remote-ip=([0-9a-fA-F:.]+)", blob):
            out["remote_ip"] = s.group(1)
    return out


def detect_esp(raw: str) -> str:
    for label, sigs in ESP_SIGS:
        if any(re.search(p, raw, re.I) for p in sigs):
            return label
    return "unknown"


def classify(subject: str, body: str) -> str:
    hay = f"{subject}\n{body}".lower()
    for label, sigs in CLASS_SIGS:
        if any(re.search(p, hay, re.I) for p in sigs):
            return label
    return "unclassified"


def guess_lang(from_domain: str, subject: str) -> str:
    tld = from_domain.rsplit(".", 1)[-1].lower() if "." in from_domain else ""
    if tld in CCTLD_LANG:
        return CCTLD_LANG[tld]
    # crude: non-ASCII in decoded subject hints non-English
    return "non-en?" if any(ord(c) > 127 for c in subject) else "en?"


def parse(raw: str, src: str = "-") -> dict:
    msg = email.message_from_string(raw, policy=email.policy.default)

    def h(name):
        v = msg.get(name)
        return str(v).strip() if v else ""

    from_hdr = h("From")
    disp, addr = email.utils.parseaddr(from_hdr)
    from_domain = addr.split("@")[-1].lower() if "@" in addr else ""

    rp = h("Return-Path").strip("<>")
    bounce_domain = rp.split("@")[-1].lower() if "@" in rp else ""

    subject = h("Subject")

    # body: prefer text, fall back to raw tail
    body = ""
    try:
        part = msg.get_body(preferencelist=("plain", "html"))
        if part:
            body = part.get_content()
    except Exception:
        body = raw[raw.find("\n\n"):] if "\n\n" in raw else ""

    auth = _auth_results(raw)

    recv = ""
    if d := h("Date"):
        try:
            recv = email.utils.parsedate_to_datetime(d).astimezone(timezone.utc).isoformat()
        except Exception:
            pass

    helo = ""
    if m := re.search(r"^Received:\s*from\s+(\S+)", raw, re.M | re.I):
        helo = m.group(1)

    # DKIM t= is the true generation time; Received is delivery. Gap = queue delay.
    dkim_ts, delay = "", None
    if m := re.search(r"[;\s]t=(\d{10})\b", raw):
        gen = datetime.fromtimestamp(int(m.group(1)), timezone.utc)
        dkim_ts = gen.isoformat()
        if r := re.search(r"by\s+\S*protonmail\.ch.*?;\s*(.+?\(UTC\))", raw, re.S | re.I):
            try:
                delay = int((email.utils.parsedate_to_datetime(
                    r.group(1).replace("(UTC)", "").strip()) - gen).total_seconds())
            except Exception:
                pass

    # Only true form-submitter headers. ESP self-reporting headers (X-Mailgun-Sending-Ip,
    # X-SES-Outgoing, ...) name the provider's own relay and must never be treated as
    # attacker attribution — including them would fabricate operator "clusters".
    submit_ip = ""
    for hdr in ("X-Ip", "Form-Sub", "X-Originating-IP", "X-SourceIP", "X-Sender-IP"):
        if v := h(hdr):
            if mm := re.search(r"(?:ip4=)?((?:\d{1,3}\.){3}\d{1,3})", v):
                submit_ip = mm.group(1); break
    # Defensive: if it equals this message's own relay IP, it's infrastructure, not a submitter.
    if submit_ip and submit_ip == (auth["remote_ip"] or ""):
        submit_ip = ""

    unsub = h("List-Unsubscribe")
    spamscore = h("X-Pm-Spamscore") or h("X-PM-Spamscore")

    return {
        "msg_hash": hashlib.sha256((h("Message-Id") or raw[:4096]).encode()).hexdigest()[:16],
        "message_id": h("Message-Id").strip("<>"),
        "received_utc": recv,
        "from_display": disp,
        "from_addr": addr,
        "from_domain": from_domain,
        "org_domain": org_domain(from_domain),
        "return_path": rp,
        "bounce_domain": bounce_domain,
        "reply_to": email.utils.parseaddr(h("Reply-To"))[1],
        "subject": subject,
        "subject_lang": guess_lang(from_domain, subject),
        "remote_ip": auth["remote_ip"] or "",
        "submit_ip": submit_ip,
        "helo_host": helo,
        "esp": detect_esp(raw),
        "spf": auth["spf"] or "",
        "dkim": auth["dkim"] or "",
        "dmarc": auth["dmarc"] or "",
        "dmarc_policy": auth["dmarc_policy"] or "",
        "has_unsub": int(bool(unsub)),
        "unsub_oneclick": int("one-click" in h("List-Unsubscribe-Post").lower()),
        "list_id": h("List-Id"),
        "msg_class": classify(subject, body),
        "dkim_ts": dkim_ts,
        "delay_sec": delay,
        "spamscore": int(spamscore) if spamscore.isdigit() else None,
        "spam_action": h("X-Pm-Spam-Action"),
        "tracking_pixel": int(bool(re.search(r'<img[^>]+(width="?1"?|height="?1"?)', body, re.I))),
        "src_file": src,
        "ingested_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.executescript(SCHEMA)
    return con


def cmd_ingest(args):
    con = db()
    raws = []
    if args.stdin:
        raws.append((sys.stdin.read(), "<stdin>"))
    for p in args.paths:
        raws.append((Path(p).read_text(errors="replace"), Path(p).name))

    new = dup = 0
    for raw, src in raws:
        rec = parse(raw, src)
        cols = ",".join(rec)
        ph = ",".join("?" * len(rec))
        try:
            con.execute(f"INSERT INTO messages ({cols}) VALUES ({ph})", tuple(rec.values()))
            new += 1
            print(f"[+] {rec['org_domain']:<28} {rec['esp']:<18} {rec['msg_class']:<16} {rec['received_utc']}")
        except sqlite3.IntegrityError:
            dup += 1
    con.commit()
    print(f"\n{new} new, {dup} duplicate. Corpus: {con.execute('SELECT count(*) FROM messages').fetchone()[0]}")


def cmd_stats(args):
    con = db()
    total = con.execute("SELECT count(*) FROM messages").fetchone()[0]
    if not total:
        return print("Empty corpus.")
    print(f"\n=== CORPUS: {total} messages ===\n")

    for title, sql in [
        ("ESP",            "SELECT esp AS k, count(*) c FROM messages GROUP BY k ORDER BY c DESC"),
        ("Message class",  "SELECT msg_class AS k, count(*) c FROM messages GROUP BY k ORDER BY c DESC"),
        ("DMARC policy",   "SELECT COALESCE(NULLIF(dmarc_policy,''),'(none)') AS k, count(*) c FROM messages GROUP BY k ORDER BY c DESC"),
        ("Language guess", "SELECT subject_lang AS k, count(*) c FROM messages GROUP BY k ORDER BY c DESC"),
        ("Unsubscribable", "SELECT CASE has_unsub WHEN 1 THEN 'yes' ELSE 'NO - form autoreply?' END AS k, count(*) c FROM messages GROUP BY k ORDER BY c DESC"),
    ]:
        print(f"--- {title} ---")
        for r in con.execute(sql):
            print(f"  {r['k']:<28} {r['c']:>4}  {'█' * min(r['c'], 40)}")
        print()

    # Gap-aware clustering: a single min/max/rate summary silently corrupts if one
    # message arrives hours/days after the rest — averages a tight burst with an
    # outlier and reports a misleading span. Split into clusters on any gap > 3h.
    times = []
    for r in con.execute("SELECT received_utc, org_domain, msg_class FROM messages "
                         "WHERE received_utc != '' ORDER BY received_utc"):
        try:
            times.append((datetime.fromisoformat(r["received_utc"]), r["org_domain"], r["msg_class"]))
        except Exception:
            pass
    if times:
        GAP = timedelta(hours=3)
        clusters = [[times[0]]]
        for t in times[1:]:
            if t[0] - clusters[-1][-1][0] > GAP:
                clusters.append([])
            clusters[-1].append(t)
        print("--- Timing ---")
        if len(clusters) == 1:
            span = clusters[0][-1][0] - clusters[0][0][0]
            rate = len(clusters[0]) / max(span.total_seconds() / 3600, .01)
            print(f"  Single burst: {len(clusters[0])} msgs, {clusters[0][0][0]} -> {clusters[0][-1][0]} "
                  f"(span {span}, {rate:.1f} msg/hr)\n")
        else:
            print(f"  {len(clusters)} SEPARATE clusters detected (gap > 3h) — do NOT average across them, "
                  f"they may be unrelated events:\n")
            # DOI/confirm mail requires a NEW form submission -> a real second wave.
            # promo/welcome/drip mail can fire days later from the ORIGINAL list-adds.
            FRESH_SUBMIT = {"doi_confirm", "form_autoreply", "account_created"}
            DELAYED_OK = {"promo_winback", "welcome", "newsletter", "unclassified"}
            burst_end = clusters[0][-1][0]
            seen_domains = set()
            for i, c in enumerate(clusters, 1):
                span = c[-1][0] - c[0][0]
                cluster_doms = [d for _, d, _ in c]
                cluster_classes = {cl for _, _, cl in c}
                doms_display = ", ".join(cluster_doms[:4]) + (", ..." if len(cluster_doms) > 4 else "")
                repeats = sorted(set(cluster_doms) & seen_domains)
                new_only = sorted(set(cluster_doms) - seen_domains)
                classes_display = ", ".join(sorted(cluster_classes))
                print(f"  [{i}] {len(c)} msg(s), {c[0][0]} -> {c[-1][0]} (span {span})")
                print(f"      {doms_display}")
                print(f"      classes: {classes_display}")
                if i > 1:
                    fresh = cluster_classes & FRESH_SUBMIT
                    if repeats and not new_only:
                        print(f"      -> REPEAT sender(s) from an earlier cluster: {', '.join(repeats)}. "
                              f"Automated drip/onboarding follow-up from an already-abused service, not a new "
                              f"event — low priority.")
                    elif fresh:
                        print(f"      -> NEW sender(s) sending {sorted(fresh)}-class mail. Confirmation/signup "
                              f"mail requires a FRESH form submission, so this suggests a genuine SECOND WAVE "
                              f"(or a signup you made yourself). Investigate.")
                    elif new_only and cluster_classes <= DELAYED_OK:
                        days_out = (c[0][0] - burst_end).total_seconds() / 86400
                        is_periodical = "newsletter" in cluster_classes and days_out > 3
                        if is_periodical:
                            print(f"      -> NEW sender(s) {', '.join(new_only)}, {classes_display}-class, "
                                  f"{days_out:.0f} days after the burst. TWO possibilities, can't decide from "
                                  f"headers alone: (a) a list you genuinely subscribed to, arriving on its normal "
                                  f"schedule; or (b) a SINGLE-OPT-IN form (Sendy/self-hosted) the bomber hit — "
                                  f"those add you with NO confirmation email, so the next scheduled issue just "
                                  f"arrives with no welcome/DOI. The tell: if you know you never signed up, (b) is "
                                  f"likely and this IS burst-related, just via a form that skipped confirmation. "
                                  f"Either way not dangerous; unsubscribe if unwanted.")
                        elif days_out <= 7:
                            print(f"      -> NEW sender(s) {', '.join(new_only)}, all {classes_display}-class "
                                  f"(promo/welcome/drip — NOT confirmation mail), {days_out:.0f} days out. "
                                  f"These fire on a delay from the ORIGINAL list-adds, so a new domain here does "
                                  f"NOT imply a new attack. Most likely burst fallout. Low priority.")
                        else:
                            print(f"      -> NEW sender(s) {', '.join(new_only)}, {classes_display}-class, "
                                  f"{days_out:.0f} DAYS after the burst. Drip/promo automation does not fire this "
                                  f"late, so 'delayed fallout' is NOT a good explanation here. More likely: the "
                                  f"address was added to a SINGLE-OPT-IN list during the burst (no confirmation "
                                  f"step, so mail simply starts arriving on the list's own schedule), OR the "
                                  f"address is now circulating on sold/scraped lists — a known downstream effect "
                                  f"of being bombed. Not an active attack; unsubscribe and note the sender.")
                    else:
                        print(f"      -> MIXED: repeats {', '.join(repeats) or 'none'}; new {', '.join(new_only) or 'none'}. "
                              f"Review the {classes_display} classes individually.")
                seen_domains |= set(cluster_doms)
            gaps = [(clusters[i][0][0] - clusters[i-1][-1][0]) for i in range(1, len(clusters))]
            print(f"\n  Largest gap between clusters: {max(gaps)}.\n")

    aligned = con.execute("SELECT count(*) c FROM messages WHERE spf='pass' AND dkim='pass' AND dmarc='pass'").fetchone()["c"]
    nodmarc = con.execute("SELECT count(*) c FROM messages WHERE spf='pass' AND dkim='pass' AND dmarc='none'").fetchone()["c"]
    # 'none' means absent, not failed — only genuine failures count as spoof risk.
    real_fail = con.execute("""SELECT count(*) c FROM messages WHERE
          dmarc IN ('fail','quarantine','reject')
       OR spf  IN ('fail','softfail','permerror','temperror')
       OR dkim IN ('fail','permerror','policy')""").fetchone()["c"]
    unsigned = con.execute("SELECT count(*) c FROM messages WHERE dkim='none' OR dkim=''").fetchone()["c"]
    print("--- Auth ---")
    print(f"  SPF+DKIM+DMARC aligned pass:        {aligned}/{total}")
    print(f"  SPF+DKIM pass, no DMARC record:     {nodmarc}/{total}  (spoofable domains, not spoofed mail)")
    print(f"  unsigned (no DKIM at all):          {unsigned}/{total}  (posture gap, not tampering)")
    print(f"  genuine auth failures (spoof risk): {real_fail}/{total}")
    if real_fail == 0:
        print("  -> every sender is authentic. Legit senders abused by a bombing tool; no spoofing.\n")
    else:
        print("  -> some messages genuinely fail auth. Triage those individually with eml_triage.py.\n")


def cmd_list(args):
    con = db()
    sql = "SELECT * FROM messages WHERE 1=1"
    p = []
    if args.esp:
        sql += " AND esp LIKE ?"; p.append(f"%{args.esp}%")
    if args.no_unsub:
        sql += " AND has_unsub=0"
    sql += " ORDER BY received_utc"
    print(f"{'RECEIVED':<26} {'DOMAIN':<26} {'ESP':<18} {'CLASS':<16} UNSUB")
    for r in con.execute(sql, p):
        print(f"{r['received_utc'][:25]:<26} {defang(r['org_domain']):<26} {r['esp']:<18} "
              f"{r['msg_class']:<16} {'y' if r['has_unsub'] else 'N'}")


def cmd_timeline(args):
    con = db()
    key = "received_utc" if args.delivery else "COALESCE(NULLIF(dkim_ts,''), received_utc)"
    label = "DELIVERY time" if args.delivery else "SIGNUP time (DKIM t=, falls back to Received)"
    print(f"Hourly volume by {label}:\n")
    for r in con.execute(f"""SELECT substr({key},1,13) h, count(*) c FROM messages
                             WHERE {key} != '' GROUP BY h ORDER BY h"""):
        print(f"  {r['h']}:00Z  {r['c']:>3}  {'█' * r['c']}")
    lag = con.execute("SELECT count(*) c, max(delay_sec) m FROM messages WHERE delay_sec > 3600").fetchone()
    if lag["c"]:
        print(f"\n  ! {lag['c']} msg queued >1h (max {lag['m']//3600}h). Delivery time != signup time.")


def _coarsened(ip):
    """Heuristic: EU ESPs anonymize submitter IPs for GDPR by zeroing trailing octets.
    A .0 or .0.0 ending almost never occurs on a real client host."""
    o = ip.split(".")
    if len(o) == 4:
        if o[2:] == ["0", "0"]:
            return "/16 (last 2 octets zeroed — GDPR anonymized; only network + ASN usable)"
        if o[3] == "0":
            return "/24 (last octet zeroed — GDPR anonymized; cluster by /24)"
    return ""


def _net(ip, bits):
    o = ip.split(".")
    if len(o) != 4:
        return ip
    keep = bits // 8
    return ".".join(o[:keep] + ["0"] * (4 - keep)) + f"/{bits}"


def cmd_attribution(args):
    con = db()
    rows = con.execute("SELECT submit_ip, org_domain, esp FROM messages WHERE submit_ip != ''").fetchall()
    if not rows:
        return print("No form-submission IPs logged in any sample yet.\n"
                     "(Only some ESPs record them: CleverReach X-Ip/Form-Sub, Mandrill Form-Sub, a few others.)")

    print("=== FORM-SUBMISSION IPs (attacker source / proxy) ===\n")
    exact = {}
    for r in rows:
        exact.setdefault(r["submit_ip"], []).append((r["org_domain"], r["esp"]))
    for ip, hits in sorted(exact.items(), key=lambda x: -len(x[1])):
        note = _coarsened(ip)
        print(f"  {defang(ip):<20} {len(hits)} sample(s){'   <- ' + note if note else ''}")
        for dom, esp in hits:
            print(f"      abused via {esp}: {defang(dom)}")

    # Tier 1: /24 — meaningful only between two full-precision IPs.
    nets24 = {}
    for r in rows:
        if not _coarsened(r["submit_ip"]):
            nets24.setdefault(_net(r["submit_ip"], 24), set()).add((r["submit_ip"], r["org_domain"]))
    shared24 = {n: v for n, v in nets24.items() if len(v) > 1}

    # Tier 2: /16 — the only resolution possible once GDPR coarsening is involved.
    # Catches: one ESP logs 193.233.0.0 (anonymized), another logs 193.233.203.141
    # (full) — different exact values, SAME underlying operator network.
    nets16 = {}
    for r in rows:
        nets16.setdefault(_net(r["submit_ip"], 16), set()).add((r["submit_ip"], r["org_domain"]))
    shared16 = {n: v for n, v in nets16.items() if len({ip for ip, _ in v}) > 1}

    if shared24:
        print("\n  --- /24 clusters (exact-precision IPs, same operator) ---")
        for n, v in shared24.items():
            print(f"  {defang(n)}:")
            for ip, dom in sorted(v):
                print(f"      {defang(ip):<20} abused {defang(dom)}")

    if shared16:
        print("\n  --- /16 clusters (survives GDPR anonymization — WEAK: a /16 is usually split across several ASNs) ---")
        for n, v in shared16.items():
            print(f"  {defang(n)}:")
            for ip, dom in sorted(v):
                tag = " (coarsened)" if _coarsened(ip) else ""
                print(f"      {defang(ip):<20}{tag} abused {defang(dom)}")
            if n not in shared24:
                print(f"      *** {len({ip for ip,_ in v})} distinct submit IPs, "
                      f"{len({d for _,d in v})} unrelated senders, SAME /16. A lead, not attribution: "
                      f"look up the origin ASN of each full-precision IP before calling it one operator. ***")

    if not shared24 and not shared16:
        print("\n  No cross-sample clustering yet — each submission IP so far is isolated.")

    print("\n  A submit IP (or /24, or /16, or ASN) recurring across UNRELATED abused senders")
    print("  is one operator driving the campaign — your primary pivot. EU ESPs often GDPR-")
    print("  anonymize these to /16. Registries delegate space in much smaller blocks, so")
    print("  confirm a /16 match with the origin ASN (bgp.tools, RIPEstat) before relying on it.\n")
    total = con.execute("SELECT count(*) c FROM messages").fetchone()["c"]
    print(f"  ({len(rows)}/{total} samples exposed a submission IP.)")


def cmd_iocs(args):
    con = db()
    print("# Defanged indicators (senders are victims/abused infra, NOT malicious)\n")
    print("## Sending IPs")
    for r in con.execute("SELECT DISTINCT remote_ip FROM messages WHERE remote_ip != '' ORDER BY remote_ip"):
        print(f"  {defang(r['remote_ip'])}")
    print("\n## Sender org domains")
    for r in con.execute("SELECT DISTINCT org_domain FROM messages WHERE org_domain != '' ORDER BY org_domain"):
        print(f"  {defang(r['org_domain'])}")
    print("\n## Form-submission IPs (ATTACKER source — highest-value pivot)")
    for r in con.execute("SELECT DISTINCT submit_ip FROM messages WHERE submit_ip != '' ORDER BY submit_ip"):
        print(f"  {defang(r['submit_ip'])}")
    print("\n## Bounce domains (block candidates)")
    for r in con.execute("SELECT DISTINCT bounce_domain FROM messages WHERE bounce_domain != '' ORDER BY bounce_domain"):
        print(f"  {defang(r['bounce_domain'])}")


def cmd_export(args):
    con = db()
    rows = con.execute("SELECT * FROM messages ORDER BY received_utc").fetchall()
    if not rows:
        return print("Empty corpus.")
    with open(args.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(dict(r) for r in rows)
    print(f"Wrote {len(rows)} rows -> {args.out}")


def main():
    ap = argparse.ArgumentParser(description="Subscription bombing corpus builder")
    sub = ap.add_subparsers(dest="cmd", required=True)

    i = sub.add_parser("ingest"); i.add_argument("paths", nargs="*")
    i.add_argument("--stdin", action="store_true"); i.set_defaults(fn=cmd_ingest)

    s = sub.add_parser("stats"); s.set_defaults(fn=cmd_stats)

    l = sub.add_parser("list"); l.add_argument("--esp"); l.add_argument("--no-unsub", action="store_true")
    l.set_defaults(fn=cmd_list)

    t = sub.add_parser("timeline"); t.add_argument("--delivery", action="store_true",
        help="chart arrival time instead of true signup time")
    t.set_defaults(fn=cmd_timeline)
    o = sub.add_parser("iocs"); o.set_defaults(fn=cmd_iocs)
    at = sub.add_parser("attribution"); at.set_defaults(fn=cmd_attribution)
    e = sub.add_parser("export"); e.add_argument("out", nargs="?", default="corpus.csv"); e.set_defaults(fn=cmd_export)

    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
