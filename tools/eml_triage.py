#!/usr/bin/env python3
"""
eml_triage.py - Forensic triage of a single email message.

Parses headers, evaluates authentication, walks the Received chain, extracts
and defangs IOCs, flags spoofing/social-engineering indicators, and emits a
scored verdict.

The score is a triage aid, not a verdict. A fully-authenticated message from a
compromised legitimate account scores near zero and can still be the real
attack. Always read the FINDINGS, not just the number.

Usage:
    ./eml_triage.py msg.eml
    ./eml_triage.py --stdin < msg.eml
    ./eml_triage.py msg.eml --json
    ./eml_triage.py msg.eml --no-defang      # only for tooling handoff
"""

import argparse
import email
import email.policy
import email.utils
import ipaddress
import json
import re
import sys
from datetime import timezone
from email.header import decode_header, make_header
from pathlib import Path

# ---------------------------------------------------------------- defanging

def defang(s):
    if not s:
        return s
    s = re.sub(r"\bhttps?://", lambda m: m.group(0).replace("http", "hxxp").replace("://", "[://]"), s)
    s = re.sub(r"\bftp://", "fxp[://]", s)
    s = re.sub(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b", r"\1[.]\2[.]\3[.]\4", s)
    s = re.sub(r"(?<=[\w\)\]])\.(?=[a-zA-Z]{2,24}\b)", "[.]", s)
    s = s.replace("@", "[@]")
    return s

# ---------------------------------------------------------------- indicators

# Free / disposable mail providers — a "corporate" sender here is a mismatch.
FREEMAIL = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com",
            "mail.com", "gmx.com", "yandex.ru", "proton.me", "protonmail.com",
            "icloud.com", "zoho.com", "tutanota.com"}

DISPOSABLE = {"mailinator.com", "guerrillamail.com", "10minutemail.com", "temp-mail.org",
              "throwawaymail.com", "yopmail.com", "sharklasers.com", "trashmail.com"}

# Lures. Each is weak alone; clusters are what matter.
LURES = [
    (r"\b(urgent|immediate(ly)?|asap|right away|time.?sensitive)\b",      "urgency"),
    (r"\b(verify|confirm|validate|re-?activate)\s+(your\s+)?(account|identity|password|details)", "credential lure"),
    (r"\b(suspend|suspended|deactivat|terminat|clos(e|ed|ing)|lock(ed)?|restrict)", "account-threat lure"),
    (r"\b(wire|transfer|payment|invoice|remittance|ach|swift|iban|routing)\b", "payment/BEC theme"),
    (r"\b(gift.?card|itunes|steam card|bitcoin|btc|crypto|usdt|wallet address)\b", "untraceable-payment lure"),
    (r"\b(are you (available|at your desk)|quick (favor|task|question)|need you to)\b", "BEC pretext opener"),
    (r"\b(do not (tell|inform|discuss)|keep (this )?confidential|between us)\b", "secrecy pressure"),
    (r"\b(click here|open the attachment|enable (macros|content|editing)|download now)\b", "action lure"),
    (r"\b(password (will )?expir|mfa|2fa|one.?time (code|password)|otp)\b", "MFA/credential theme"),
    (r"\b(payroll|direct deposit|bank details? (change|update))\b", "payroll-diversion (BEC)"),
    (r"\b(tax|irs|hmrc|refund|customs|delivery fee|package (held|pending))\b", "authority/parcel lure"),
]

# Attachments that execute, script, or commonly carry payloads.
DANGEROUS_EXT = {
    "exe","scr","com","pif","cpl","msi","msix","bat","cmd","ps1","psm1","vbs","vbe",
    "js","jse","wsf","wsh","hta","jar","lnk","reg","chm","iso","img","vhd","vhdx",
    "docm","xlsm","pptm","dotm","xlam","xll","xla","one","svg","url","settingcontent-ms",
}
ARCHIVE_EXT = {"zip","rar","7z","gz","tar","cab","ace","arj","z","bz2","lzh"}

# URL shorteners / open-redirect-friendly hosts worth calling out.
SHORTENERS = {"bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","is.gd","buff.ly","cutt.ly",
              "rebrand.ly","shorturl.at","rb.gy","tiny.cc","lnkd.in","t.ly","short.io"}

# Legit ESP click-trackers. Their presence is NOT suspicious by itself — but the
# final destination behind them is unknown until resolved.
TRACKERS = {"sendgrid.net","mailchimp.com","list-manage.com","mandrillapp.com","sparkpostmail.com",
            "hubspotlinks.com","exct.net","click.email","cl.exct.net","mkt.com","sendinblue.com",
            "klclick.com","awstrack.me","clicks.mlsend.com","email.mg","brevo.com"}

MULTI_TLD = {"co.uk","com.br","com.au","co.jp","co.nz","com.mx","co.za","com.tr","co.in","com.sg"}

SCRIPTS = {
    "latin":    [(0x0041, 0x024F)],
    "cyrillic": [(0x0400, 0x04FF), (0x0500, 0x052F)],
    "greek":    [(0x0370, 0x03FF)],
    "armenian": [(0x0530, 0x058F)],
    "fullwidth":[(0xFF00, 0xFFEF)],
}
INVISIBLE = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x202E, 0x202D, 0x00AD}


def org_domain(d):
    if not d:
        return ""
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", d):   # IP literal: not a domain, don't truncate
        return d
    p = d.lower().strip(".").split(".")
    if len(p) >= 3 and ".".join(p[-2:]) in MULTI_TLD:
        return ".".join(p[-3:])
    return ".".join(p[-2:]) if len(p) >= 2 else d.lower()


def is_private(ip):
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def robust_addr(decoded_val):
    """email.utils.parseaddr() breaks when a sender's malformed header wraps the
    entire 'Display Name <addr>' in a single RFC 2047 encoded-word (invalid per
    RFC 2047 sec 5, but real mail scripts do it). Python's own header parser then
    treats the whole blob as one quoted display name with no address field, and
    parseaddr's address slot ends up holding the whole string, garbage in any
    downstream domain-splitting. Fall back to a direct regex for a real address
    wherever parseaddr's result doesn't look like one."""
    name, addr = email.utils.parseaddr(decoded_val or "")
    if addr and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", addr.strip().rstrip(">").strip()):
        return name, addr
    if m := re.search(r"<\s*([^@\s<>]+@[^@\s<>]+\.[^@\s<>]+)\s*>", decoded_val or ""):
        return name, m.group(1)
    if m := re.search(r"\b([^@\s<>\"]+@[^@\s<>\"]+\.[^@\s<>\"]+)\b", decoded_val or ""):
        return name, m.group(1)
    return name, ""


def dec(v):
    if not v:
        return ""
    try:
        return str(make_header(decode_header(str(v))))
    except Exception:
        return str(v)


def scripts_in(tok):
    found = set()
    for c in tok:
        if not c.isalpha():   # punctuation like « » © ° lives in Latin-1 and is script-neutral
            continue
        for name, ranges in SCRIPTS.items():
            if any(lo <= ord(c) <= hi for lo, hi in ranges):
                found.add(name)
    return found


def mixed_script(s):
    """A wholly-Cyrillic name is just Russian. Latin+Cyrillic in ONE word is an attack.

    Returns the offending tokens, or [] if every token is single-script."""
    bad = []
    for tok in re.split(r"[\s@.,:;/\\()\[\]<>\"'|_+-]+", s):
        if len(tok) > 1 and len(scripts_in(tok)) > 1:
            bad.append(tok)
    return bad


def invisible_chars(s):
    return [hex(ord(c)) for c in s if ord(c) in INVISIBLE]

# ---------------------------------------------------------------- parsing

def parse_auth(raw):
    """Proton and others emit multiple Authentication-Results lines; merge them all."""
    a = {"spf": None, "dkim": [], "dmarc": None, "dmarc_policy": None,
         "remote_ip": None, "compauth": None, "arc": None}
    for m in re.finditer(r"^Authentication-Results:(.*?)(?=^\S|\Z)", raw, re.M | re.S | re.I):
        b = " ".join(m.group(1).split())
        if x := re.search(r"\bspf=(\w+)", b):
            a["spf"] = x.group(1)
        for x in re.finditer(r"\bdkim=(\w+)[^;]*?header\.d=([\w.\-]+)", b):
            a["dkim"].append((x.group(1), x.group(2)))
        if not a["dkim"]:
            if x := re.search(r"\bdkim=(\w+)", b):
                a["dkim"].append((x.group(1), ""))
        if x := re.search(r"\bdmarc=(\w+)", b):
            a["dmarc"] = x.group(1)
        if x := re.search(r"\(p=(\w+)", b):
            a["dmarc_policy"] = x.group(1)
        if x := re.search(r"smtp\.remote-ip=([0-9a-fA-F:.]+)", b):
            a["remote_ip"] = x.group(1)
        if x := re.search(r"compauth=(\w+)", b):
            a["compauth"] = x.group(1)
        if x := re.search(r"\barc=(\w+)", b):
            a["arc"] = x.group(1)
    return a


def parse_received(raw):
    """Received headers are prepended, so index 0 = last hop (your MX). Reverse for origin-first.

    Postfix/sendmail local injection uses 'by HOST (..., from userid N) id ...' with NO
    real 'from HOST' clause — that's local process metadata (which Unix account ran the
    mail command), not a network hop. Treated as a distinct, non-network hop so it isn't
    misread as a hostname literally named "userid"."""
    hops = []
    for m in re.finditer(r"^Received:(.*?)(?=^\S|\Z)", raw, re.M | re.S | re.I):
        blob = " ".join(m.group(1).split())
        ips = re.findall(r"[\[\(]((?:\d{1,3}\.){3}\d{1,3})[\]\)]", blob)
        uid_m = re.search(r"\bfrom\s+userid\s+(\d+)", blob, re.I)
        envfrom_m = re.search(r"envelope-from\s+<([^>]+)>", blob, re.I)
        if uid_m:
            frm = f"(local injection, uid={uid_m.group(1)})"
        elif frm := (re.search(r"\bfrom\s+([\w.\-]+)", blob, re.I) or [None, ""])[1]:
            pass
        elif envfrom_m:
            frm = f"(internal queue injection, envelope-from: {envfrom_m.group(1)})"
        else:
            frm = ""
        hops.append({
            "raw": blob[:300],
            "from": frm,
            "by": (re.search(r"\bby\s+([\w.\-]+)", blob, re.I) or [None, ""])[1],
            "ip": ips[0] if ips else "",
            "all_ips": ips,
            "tls": bool(re.search(r"TLS(v?\d|_\d)|STARTTLS|ESMTPS|cipher=", blob, re.I)),
            "local_injection": bool(uid_m),
        })
    return list(reversed(hops))


def get_bodies(msg, raw):
    text = html = ""
    try:
        for part in msg.walk():
            ct = part.get_content_type()
            if part.get_filename():
                continue
            if ct == "text/plain" and not text:
                text = part.get_content()
            elif ct == "text/html" and not html:
                html = part.get_content()
    except Exception:
        pass
    if not text and not html:
        text = raw.split("\n\n", 1)[1] if "\n\n" in raw else ""
    return text, html


def get_attachments(msg):
    out = []
    try:
        for part in msg.walk():
            fn = part.get_filename()
            if not fn:
                continue
            fn = dec(fn)
            ext = fn.rsplit(".", 1)[-1].lower() if "." in fn else ""
            payload = part.get_payload(decode=True) or b""
            out.append({
                "filename": fn,
                "ext": ext,
                "content_type": part.get_content_type(),
                "size": len(payload),
                "dangerous": ext in DANGEROUS_EXT,
                "archive": ext in ARCHIVE_EXT,
                "double_ext": bool(re.search(r"\.(pdf|doc|docx|xls|jpg|png|txt)\.\w{2,4}$", fn, re.I)),
                "rtlo": "\u202e" in fn,
            })
    except Exception:
        pass
    return out


def extract_urls(text, html):
    urls = set(re.findall(r'https?://[^\s"\'<>\)\]]+', text))
    for m in re.finditer(r'href=["\']?(https?://[^"\'\s>]+)', html, re.I):
        urls.add(m.group(1))
    return sorted(u.rstrip('.,;') for u in urls)


def mismatched_anchors(html):
    """<a href="evil.com">paypal.com</a> — classic display/target mismatch."""
    out = []
    for m in re.finditer(r'<a\s[^>]*href=["\']?(https?://([^/"\'\s>]+))[^>]*>(.*?)</a>', html, re.I | re.S):
        href_dom = org_domain(m.group(2))
        shown = re.sub(r"<[^>]+>", "", m.group(3)).strip()
        # full host: one-or-more labels then a TLD, so "www.paypal.com" isn't cut to "www.paypal"
        if sm := re.search(r'\b((?:[\w\-]+\.)+[a-z]{2,24})\b', shown, re.I):
            shown_dom = org_domain(sm.group(1))
            if shown_dom and href_dom and shown_dom != href_dom and "." in shown_dom:
                out.append({"displayed": shown_dom, "actual": href_dom, "href": m.group(1)})
    return out

# ---------------------------------------------------------------- analysis

# Headers that record the IP which SUBMITTED a form (i.e. potentially the attacker).
# Deliberately excludes ESP self-reporting headers like X-Mailgun-Sending-Ip, which
# name the provider's own outbound relay — including those would attribute the ESP's
# infrastructure to the attacker and pollute cross-sample clustering.
SUBMIT_IP_HEADERS = ["X-Ip", "X-Originating-IP", "X-SourceIP", "X-Source-IP",
                     "X-Sender-IP", "X-Remote-IP", "Form-Sub"]

# Known ESP "this is our own sending IP" headers — explicitly NOT submitter IPs.
RELAY_SELF_HEADERS = ["X-Mailgun-Sending-Ip", "X-SES-Outgoing", "X-Ses-Outgoing",
                      "X-Virtual-MTA", "X-Virtual-Mta", "X-SG-EID"]


def extract_submit_ip(raw, msg_get):
    """Some ESPs log the IP that submitted the signup/contact form. In a bombing
    campaign that is the ATTACKER's source (or their proxy) — the one artifact that
    points forward instead of at an abused sender. Worth its weight in gold."""
    ips = []
    for hdr in SUBMIT_IP_HEADERS:
        v = msg_get(hdr)
        if not v:
            continue
        for m in re.finditer(r"(?:ip4=|ip6=|\b)((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{4,}:[0-9a-fA-F:]*)", str(v)):
            cand = m.group(1)
            try:
                ipaddress.ip_address(cand)
                ips.append((hdr, cand))
            except ValueError:
                pass
    seen, out = set(), []
    for hdr, ip in ips:
        if ip not in seen:
            seen.add(ip); out.append((hdr, ip))
    return out


def analyze(raw, src="-"):
    msg = email.message_from_string(raw, policy=email.policy.default)
    h = lambda n: str(msg.get(n)).strip() if msg.get(n) else ""

    from_disp, from_addr = robust_addr(dec(h("From")))
    from_dom = from_addr.split("@")[-1].lower() if "@" in from_addr else ""
    _, reply_addr = robust_addr(dec(h("Reply-To")))
    reply_dom = reply_addr.split("@")[-1].lower() if "@" in reply_addr else ""
    rp = h("Return-Path").strip("<>")
    rp_dom = rp.split("@")[-1].lower() if "@" in rp else ""
    subject = dec(h("Subject"))

    auth = parse_auth(raw)
    hops = parse_received(raw)
    submit_ips = extract_submit_ip(raw, h)
    text, html = get_bodies(msg, raw)
    atts = get_attachments(msg)
    urls = extract_urls(text, html)
    anchors = mismatched_anchors(html)
    body = f"{text}\n{re.sub(r'<[^>]+>', ' ', html)}"

    findings = []       # (severity, category, detail)  severity: HIGH|MED|LOW|INFO
    F = findings.append

    # --- authentication ---
    if auth["spf"] and auth["spf"] not in ("pass", "neutral", "none"):
        F(("HIGH", "auth", f"SPF {auth['spf']} — sending IP not authorized by the From domain."))
    dkim_res = [r for r, _ in auth["dkim"]]
    has_ed25519 = bool(re.search(r"a=ed25519-sha256", raw))
    non_pass = [r for r in dkim_res if r not in ("pass",)]
    if non_pass and "pass" in dkim_res and has_ed25519 and len(auth["dkim"]) >= 2:
        F(("LOW", "auth", f"DKIM {'/'.join(dkim_res)} across {len(auth['dkim'])} signatures, one of them "
                          f"ed25519. At least one RSA signature passed. A permerror/'0-bit key' alongside a "
                          f"passing signature, with ed25519 dual-signing present (RFC 8463 — a recommended "
                          f"key-rotation practice), is a known verifier-compatibility artifact rather than "
                          f"tampering: many validators misparse ed25519 key length using RSA-style logic. "
                          f"Not itself a spoofing indicator."))
    elif any(r in ("fail", "permerror", "policy") for r in dkim_res):
        F(("HIGH", "auth", f"DKIM {'/'.join(dkim_res)} — a signature WAS present and did not verify. "
                           f"Body or signed headers were altered in transit, or the signature is forged."))
    elif dkim_res == ["none"] or not auth["dkim"]:
        F(("LOW", "auth", "DKIM none — the message is simply unsigned. Sender identity rests on SPF alone. "
                          "A posture gap (common for small/self-hosted senders), NOT evidence of tampering."))
    elif dkim_res and "pass" not in dkim_res:
        F(("MED", "auth", f"DKIM {'/'.join(dkim_res)} — non-pass result, investigate."))
    if auth["dmarc"] == "none":
        F(("LOW", "auth", f"DMARC none — the From domain ({defang(from_dom)}) publishes no DMARC record. "
                          f"It is spoofable and can't be verified via DMARC, but this is a posture gap, "
                          f"NOT evidence this message is spoofed. Common for small orgs."))
    elif auth["dmarc"] in ("fail", "quarantine", "reject"):
        F(("HIGH", "auth", f"DMARC {auth['dmarc']} (p={auth['dmarc_policy'] or '?'}) — a published policy was "
                           f"violated: SPF/DKIM alignment failed. Likely spoofed From."))
    elif auth["dmarc"] and auth["dmarc"] not in ("pass", "none"):
        F(("MED", "auth", f"DMARC {auth['dmarc']} (p={auth['dmarc_policy'] or '?'}) — non-pass result, investigate."))
    if auth["compauth"] and auth["compauth"] != "pass":
        F(("MED", "auth", f"Microsoft compauth={auth['compauth']} — composite auth failure."))
    if all([auth["spf"] == "pass", "pass" in dkim_res, auth["dmarc"] == "pass"]):
        F(("INFO", "auth", "SPF+DKIM+DMARC all pass. Sender domain is authentic — which does NOT mean the "
                           "message is safe. Consider: compromised account, lookalike domain, or abused legit service."))
    elif auth["spf"] == "pass" and "pass" in dkim_res and auth["dmarc"] == "none":
        F(("INFO", "auth", "SPF and DKIM pass but the domain has no DMARC record. The envelope/signing "
                           "infrastructure checks out; the From domain just isn't DMARC-protected. Typical of a "
                           "legitimate small sender via an ESP — weigh the rest of the message on its merits."))

    # DKIM d= alignment: a pass for an unrelated domain is not the From domain vouching for itself.
    has_aligned = any(res == "pass" and d and from_dom and org_domain(d) == org_domain(from_dom)
                      for res, d in auth["dkim"])
    if not has_aligned:
        for res, d in auth["dkim"]:
            if res == "pass" and d and from_dom and org_domain(d) != org_domain(from_dom):
                F(("LOW", "auth", f"DKIM d={defang(d)} does not align with From {defang(from_dom)} "
                                  f"(third-party/ESP signing; the From domain itself did not sign)."))
                break

    # --- identity / spoofing ---
    for field, val in (("display name", from_disp), ("From domain", from_dom), ("subject", subject)):
        if val and (bad := mixed_script(val)):
            F(("HIGH", "identity", f"Mixed-script token(s) in {field} — homoglyph spoofing: {bad!r}. "
                                   f"(A wholly non-Latin name is normal; Latin+Cyrillic in ONE word is not.)"))
        if val and (inv := invisible_chars(val)):
            F(("HIGH", "identity", f"Invisible/bidi control chars in {field}: {inv} — text is not what it renders as."))
    if from_dom.startswith("xn--") or ".xn--" in from_dom:
        F(("HIGH", "identity", f"Punycode From domain {defang(from_dom)} — decode it before trusting; IDN homograph."))
    if em := re.search(r'([\w.+\-]+@[\w.\-]+\.\w+)', from_disp):
        if em.group(1).lower() != from_addr.lower():
            F(("HIGH", "identity", f"Display name embeds a DIFFERENT address ({defang(em.group(1))}) than the "
                                   f"real sender ({defang(from_addr)}). Classic display-name spoof."))
    if reply_dom and from_dom and org_domain(reply_dom) != org_domain(from_dom):
        sev = "HIGH" if org_domain(reply_dom) in FREEMAIL or org_domain(reply_dom) in DISPOSABLE else "MED"
        F((sev, "identity", f"Reply-To ({defang(reply_dom)}) differs from From ({defang(from_dom)}). "
                            f"Replies leave the apparent org — hallmark of BEC and thread hijacking."))
    if rp_dom and from_dom and org_domain(rp_dom) != org_domain(from_dom):
        F(("LOW", "identity", f"Return-Path ({defang(rp_dom)}) differs from From ({defang(from_dom)}) — "
                              f"routine for ESPs, notable for 'internal' mail."))
    if org_domain(from_dom) in DISPOSABLE:
        F(("HIGH", "identity", f"Sender uses a disposable mail provider: {defang(from_dom)}"))
    if from_disp and org_domain(from_dom) in FREEMAIL and re.search(
            r"\b(support|security|admin|billing|it ?desk|helpdesk|no-?reply|payroll|hr|ceo|cfo)\b", from_disp, re.I):
        F(("HIGH", "identity", f"Authority/role display name {from_disp!r} on a freemail account. Impersonation."))

    # --- routing ---
    ext = [x for x in hops if x["ip"] and not is_private(x["ip"])]
    origin_ip = ext[0]["ip"] if ext else ""
    connect_ip = auth["remote_ip"] or (ext[-1]["ip"] if ext else "")
    if ext:
        o = ext[0]
        F(("INFO", "routing", f"True origin hop: {defang(o['from'] or '?')} [{defang(o['ip'])}] "
                              f"-> {defang(o['by'] or '?')}"))
    if origin_ip and connect_ip and origin_ip != connect_ip:
        F(("INFO", "routing", f"Message was relayed: origin {defang(origin_ip)} != IP that connected to your "
                              f"MX {defang(connect_ip)}. Normal when a gateway/ESP/hosting relay sits between "
                              f"the true sender and you. Geolocate the ORIGIN, not the relay."))
    # Drop any "submit IP" that is actually the sending infrastructure's own address.
    infra_ips = {origin_ip, connect_ip} | {x["ip"] for x in hops if x["ip"]}
    relay_self = [(h_, i_) for h_, i_ in submit_ips if i_ in infra_ips]
    submit_ips = [(h_, i_) for h_, i_ in submit_ips if i_ not in infra_ips]
    for hdr, ip in relay_self:
        F(("INFO", "routing", f"{hdr} reports {defang(ip)}, which matches this message's own sending "
                              f"infrastructure — that's the ESP's relay identifying itself, NOT the IP that "
                              f"submitted any signup form. Not attribution data; excluded from clustering."))
    for hdr, ip in submit_ips:
        priv = is_private(ip)
        F(("MED" if not priv else "LOW", "attribution",
           f"Form-submission IP {defang(ip)} logged in {hdr}. This is the source that submitted the signup/"
           f"contact form — in a bombing campaign, the ATTACKER's own IP or proxy, not the sender's. "
           f"Geolocate it, check it against abuse lists, and cluster it across your other samples: a repeated "
           f"IP/subnet is the single best pivot to attribute the campaign."))
    if len(hops) == 1:
        F(("LOW", "routing", "Single Received hop — direct-to-MX delivery. Common for scripted/bulk senders."))
    if any(not x["tls"] for x in ext):
        F(("LOW", "routing", "One or more external hops without TLS."))
    if re.search(r"with\s+ESMTPSA\b", raw, re.I) and re.search(r"\bAUTH\b", raw):
        F(("INFO", "routing", "Message was submitted via authenticated SMTP (ESMTPSA/AUTH) to the sender "
                              "domain's own mail infrastructure — i.e. sent with a real username/password, "
                              "not an open relay. Meaningfully different trust posture than anonymous "
                              "relaying, though it does NOT by itself fix an SPF failure (that's a DNS "
                              "record issue on the domain, separate from how the sender authenticated)."))
    # A header naming an attachment with no corresponding MIME part: either benign
    # mailer bookkeeping (e.g. a logo referenced by URL elsewhere) or a gateway
    # stripped a real attachment and left stale metadata. Worth a look either way.
    for hdr in ("X-Attached", "X-Attachment", "X-Attachments"):
        if (claimed := h(hdr)) and not atts:
            F(("LOW", "attachment", f"{hdr} header claims a file ({claimed!r}) but no MIME attachment part "
                                    f"is present. Could be benign mailer metadata (e.g. a logo referenced by "
                                    f"URL/CID rather than attached), or a gateway stripped a real attachment "
                                    f"— can't distinguish without the file. Note if the body references it."))

    if h("X-Mailer") and re.search(r"(php|mailer|script|swift|zend|bulk)", h("X-Mailer"), re.I):
        F(("LOW", "routing", f"X-Mailer suggests a script, not a mail client: {h('X-Mailer')}. Normal for web-app "
                             f"transactional mail; notable if the message claims to be from a person."))
    if (aw := h("X-Authentication-Warning")) or re.search(r"\(from (apache|www-data|nobody|httpd)@localhost\)", raw, re.I):
        F(("INFO", "routing", f"Mail was generated by the WEB SERVER process (PHP mail()/sendmail -f), not an "
                              f"authenticated mail user{': ' + aw if aw else ''}. This is the signature of a "
                              f"website form submission. Legitimate for signup/contact forms — but the same "
                              f"fingerprint appears when a compromised CMS is used to relay spam."))
    if not h("Message-Id"):
        F(("MED", "routing", "No Message-ID. Real MTAs always add one; often absent in crude spoofing tools."))
    elif from_dom and (mid_dom := h("Message-Id").split("@")[-1].strip("<> ").lower()):
        if org_domain(mid_dom) != org_domain(from_dom) and "." in mid_dom:
            F(("LOW", "routing", f"Message-ID domain ({defang(mid_dom)}) != From domain ({defang(from_dom)})."))

    # Date skew: generation vs delivery. Big gaps = queueing, backdating, or clock games.
    if (dk := re.search(r"[;\s]t=(\d{10})\b", raw)) and h("Date"):
        try:
            gen = int(dk.group(1))
            hdr = email.utils.parsedate_to_datetime(h("Date")).astimezone(timezone.utc).timestamp()
            if abs(gen - hdr) > 3600:
                F(("LOW", "routing", f"Date header and DKIM timestamp differ by {abs(gen-hdr)/3600:.1f}h — "
                                     f"backdating or long queue delay. Trust DKIM t= as the true send time."))
        except Exception:
            pass

    # --- attachments ---
    for a in atts:
        if a["rtlo"]:
            F(("HIGH", "attachment", f"Filename contains RTLO override (U+202E) — masks the real extension: {a['filename']!r}"))
        if a["double_ext"]:
            F(("HIGH", "attachment", f"Double extension: {a['filename']!r}"))
        if a["dangerous"]:
            F(("HIGH", "attachment", f"Executable/scriptable attachment: {a['filename']!r} ({a['content_type']})"))
        elif a["archive"]:
            F(("MED", "attachment", f"Archive attachment {a['filename']!r} — contents unknown; detonate in a VM, "
                                    f"never on the analysis host."))
        if a["ext"] == "html":
            F(("MED", "attachment", f"HTML attachment {a['filename']!r} — common credential-harvesting page carrier."))

    # --- links ---
    for a in anchors:
        F(("HIGH", "link", f"Anchor text shows {defang(a['displayed'])} but links to {defang(a['actual'])}."))
    seen = set()
    for u in urls:
        d = org_domain(re.sub(r"^https?://", "", u).split("/")[0].split(":")[0])
        if d in seen:
            continue
        seen.add(d)
        if d in SHORTENERS:
            F(("MED", "link", f"URL shortener {defang(d)} — destination hidden until resolved."))
        elif d in TRACKERS or any(t in u for t in TRACKERS):
            F(("INFO", "link", f"ESP click-tracker {defang(d)} — real destination is behind the redirect."))
    if re.search(r'https?://(?:\d{1,3}\.){3}\d{1,3}', " ".join(urls)):
        F(("HIGH", "link", "Raw IP address used as a URL host — near-never legitimate in commercial mail."))
    if re.search(r"https?://[^\s]*@", " ".join(urls)):
        F(("HIGH", "link", "URL contains an '@' — userinfo obfuscation; the real host is AFTER the @."))
    if re.search(r"data:text/html|javascript:", html, re.I):
        F(("HIGH", "link", "data: or javascript: URI in body — script execution / local phishing page."))

    # --- content ---
    hits = sorted({lbl for pat, lbl in LURES if re.search(pat, body, re.I) or re.search(pat, subject, re.I)})
    if len(hits) >= 2:  # one weak theme is noise; clusters are signal
        sev = "MED" if len(hits) >= 3 else "LOW"
        F((sev, "content", f"Social-engineering themes ({len(hits)}): {', '.join(hits)}"))
    if re.search(r'<img[^>]+(width=["\']?1["\']?|height=["\']?1["\']?)', html, re.I):
        F(("LOW", "content", "1x1 tracking pixel — confirms your address is live on render. "
                             "Keep remote content blocked."))
    if html and not text:
        F(("LOW", "content", "HTML-only, no plain-text alternative. Typical of bulk/phishing templates."))
    if len(re.sub(r"\s", "", re.sub(r"<[^>]+>", "", html))) < 40 and len(html) > 400:
        F(("MED", "content", "Body is mostly markup with little visible text — image-only or hidden-text evasion."))

    # --- bulk / bombing ---
    # Third-party spam verdicts (the SENDING platform's own filter, not Proton's).
    # Disagreement with Proton's own score is itself informative.
    third_party_spam = []
    for hdr in ("X-Spam", "X-Spam-Flag"):
        v = h(hdr)
        if v and re.match(r"^\s*(yes|true)\s*$", v, re.I):
            third_party_spam.append((hdr, v.strip()))
    if v := h("X-Spam-Status"):
        if re.match(r"^\s*Yes\b", v, re.I):
            third_party_spam.append(("X-Spam-Status", v.split(",")[0].strip()))
    if third_party_spam:
        pm_score = h("X-Pm-Spamscore")
        pm_action = h("X-Pm-Spam-Action")
        agree = pm_action.strip().lower() == "spam" or (pm_score.isdigit() and int(pm_score) >= 5)
        hdrs = ", ".join(f"{k}: {v}" for k, v in third_party_spam)
        if agree:
            F(("MED", "bulk", f"Sending platform's own filter flagged this as spam ({hdrs}), consistent with "
                              f"Proton's own scoring. Two independent filters agreeing raises confidence."))
        else:
            F(("MED", "bulk", f"Sending platform's own filter flagged this as spam ({hdrs}), but Proton's "
                              f"independent scorer disagreed (spamscore={pm_score or '?'}, delivered to "
                              f"{pm_action or 'inbox'}). Worth noting either way: could mean the sender's own "
                              f"filter is stricter/miscalibrated, or that the sending account has a reputation "
                              f"issue Proton hasn't caught yet."))

    unsub = h("List-Unsubscribe")
    bulk = bool(unsub or h("List-Id") or h("Precedence").lower() in ("bulk", "list"))
    if bulk and not unsub:
        F(("LOW", "bulk", "Bulk headers present but no List-Unsubscribe — no opt-out path exists."))
    if re.search(r"thank you for (your )?(inquiry|enquiry|request|registration|signing up|subscribing)|"
                 r"confirm your (subscription|email)|welcome to", body[:2000], re.I) and not atts:
        F(("INFO", "bulk", "Looks like a signup confirmation / form autoresponder. If unsolicited and arriving "
                           "in volume, this is subscription bombing — use subbomb.py to build a corpus."))

    # --- score ---
    W = {"HIGH": 25, "MED": 10, "LOW": 3, "INFO": 0}
    score = min(100, sum(W[s] for s, _, _ in findings))
    verdict = ("MALICIOUS — do not interact" if score >= 60 else
               "SUSPICIOUS — verify out of band" if score >= 30 else
               "LOW SIGNAL — no strong indicators" if score >= 10 else
               "CLEAN — no technical indicators")

    return {
        "source": src,
        "origin_ip": origin_ip,
        "connect_ip": connect_ip,
        "submit_ips": submit_ips,
        "score": score,
        "verdict": verdict,
        "headers": {
            "from_display": from_disp, "from_addr": from_addr, "from_domain": from_dom,
            "reply_to": reply_addr, "return_path": rp, "to": dec(h("To")),
            "subject": subject, "date": h("Date"), "message_id": h("Message-Id").strip("<>"),
        },
        "auth": auth,
        "hops": hops,
        "attachments": atts,
        "urls": urls,
        "anchor_mismatches": anchors,
        "findings": [{"severity": s, "category": c, "detail": d} for s, c, d in findings],
        "iocs": {
            "ips": sorted({x["ip"] for x in hops if x["ip"] and not is_private(x["ip"])}),
            "domains": sorted({d for d in {from_dom, reply_dom, rp_dom} if d} |
                              {org_domain(re.sub(r"^https?://", "", u).split("/")[0].split(":")[0]) for u in urls}),
            "urls": urls,
            "sha256_attachments": [],
            "form_submission_ips": [ip for _, ip in submit_ips],
        },
    }

# ---------------------------------------------------------------- reporting

ORDER = {"HIGH": 0, "MED": 1, "LOW": 2, "INFO": 3}
ICON = {"HIGH": "[!!]", "MED": "[!] ", "LOW": "[~] ", "INFO": "[i] "}


def report(r, fang=True):
    d = (lambda s: s) if not fang else defang
    h = r["headers"]
    out = [
        "=" * 74,
        f" EMAIL TRIAGE — {r['source']}",
        "=" * 74,
        "",
        f"  Verdict     {r['verdict']}   (score {r['score']}/100)",
        "",
        "-- Identity " + "-" * 62,
        f"  From        {h['from_display']} <{d(h['from_addr'])}>",
        f"  Reply-To    {d(h['reply_to']) or '(none)'}",
        f"  Return-Path {d(h['return_path']) or '(none)'}",
        f"  Subject     {h['subject']}",
        f"  Date        {h['date']}",
        "",
        "-- Authentication " + "-" * 56,
        f"  SPF         {r['auth']['spf'] or '(absent)'}",
        f"  DKIM        {', '.join(f'{x}({d(y)})' if y else x for x, y in r['auth']['dkim']) or '(absent)'}",
        f"  DMARC       {r['auth']['dmarc'] or '(absent)'}  policy=p={r['auth']['dmarc_policy'] or '?'}",
        f"  Origin IP   {d(r.get('origin_ip') or '') or '(see path)'}   (first external hop — geolocate THIS)",
        f"  Relay IP    {d(r.get('connect_ip') or '') or '(unknown)'}   (connected to your MX; may = origin)",
        f"  Submit IP   {', '.join(d(ip) for _, ip in r.get('submit_ips', [])) or '(none logged)'}   (who submitted the form <- ATTACKER)",
        "",
        "-- Path (origin first) " + "-" * 51,
    ]
    for i, hop in enumerate(r["hops"]):
        out.append(f"  {i}. {d(hop['from'] or '?'):<38} [{d(hop['ip']) or '-':<21}] -> {d(hop['by'] or '?')}")
    out.append("")

    if r["attachments"]:
        out.append("-- Attachments " + "-" * 59)
        for a in r["attachments"]:
            flag = "DANGEROUS" if a["dangerous"] else "archive" if a["archive"] else ""
            out.append(f"  {a['filename']:<44} {a['size']:>9,}B  {a['content_type']}  {flag}")
        out.append("")

    if r["urls"]:
        out.append(f"-- URLs ({len(r['urls'])}) " + "-" * 57)
        for u in r["urls"][:25]:
            out.append(f"  {d(u)}")
        if len(r["urls"]) > 25:
            out.append(f"  ... and {len(r['urls']) - 25} more")
        out.append("")

    out.append("-- Findings " + "-" * 62)
    fs = sorted(r["findings"], key=lambda x: ORDER[x["severity"]])
    if not fs:
        out.append("  (none)")
    for f in fs:
        out.append(f"  {ICON[f['severity']]} [{f['category']}] {f['detail']}")
    out += ["", "=" * 74,
            "  Score is a triage aid, not a verdict. Authenticated mail from a",
            "  compromised account scores 0 and can still be the real attack.",
            "  Verify anything involving money or credentials out of band.",
            "=" * 74]
    return "\n".join(out)


def batch(paths, fang=True, json_out=False, full_threshold=30, jsonl_path=None):
    """Triage many messages in one pass. Prints a one-line summary per message,
    sorted worst-first, then full detail only for anything >= full_threshold
    (SUSPICIOUS or above) so 100 clean messages don't bury the ones that matter."""
    results = []
    for path in paths:
        try:
            raw = Path(path).read_text(errors="replace")
            results.append(analyze(raw, Path(path).name))
        except Exception as e:
            print(f"  [!] failed to parse {path}: {e}", file=sys.stderr)
    results.sort(key=lambda r: -r["score"])

    if jsonl_path:
        with open(jsonl_path, "w") as f:
            for r in results:
                f.write(json.dumps(r, default=str) + "\n")

    if json_out:
        print(json.dumps(results, indent=2, default=str))
        return results

    d = (lambda x: x) if not fang else defang
    print("=" * 88)
    print(f" BATCH TRIAGE — {len(results)} messages")
    print("=" * 88)
    counts = {}
    for r in results:
        counts[r["verdict"].split(" ")[0]] = counts.get(r["verdict"].split(" ")[0], 0) + 1
    print("  " + "  ".join(f"{k}: {v}" for k, v in counts.items()))
    print()
    print(f"  {'SCORE':<7}{'VERDICT':<14}{'FROM DOMAIN':<32}{'FILE'}")
    print("  " + "-" * 84)
    for r in results:
        dom = d(r["headers"]["from_domain"] or "?")
        verdict_short = r["verdict"].split(" —")[0]
        print(f"  {r['score']:<7}{verdict_short:<14}{dom:<32}{r['source']}")

    flagged = [r for r in results if r["score"] >= full_threshold]
    if flagged:
        print(f"\n{'=' * 88}\n FULL DETAIL — {len(flagged)} message(s) scoring >= {full_threshold}\n{'=' * 88}")
        for r in flagged:
            print()
            print(report(r, fang=fang))
    else:
        print(f"\n  Nothing scored >= {full_threshold} (SUSPICIOUS). No full reports shown — "
              f"rerun with --full-threshold 0 to see every message in detail, or --json for all data.")
    return results


def main():
    p = argparse.ArgumentParser(description="Forensic triage of one or many emails")
    p.add_argument("path", nargs="?", help="single file, or with --batch: a glob/directory")
    p.add_argument("--stdin", action="store_true")
    p.add_argument("--json", action="store_true")
    p.add_argument("--no-defang", action="store_true", help="raw IOCs for tooling handoff")
    p.add_argument("--batch", action="store_true", help="treat PATH as a directory of .eml files")
    p.add_argument("--full-threshold", type=int, default=30,
                   help="in --batch mode, show full report only for scores >= this (default 30)")
    p.add_argument("--jsonl", help="in --batch mode, also write one JSON object per line to this file")
    a = p.parse_args()

    if a.batch:
        if not a.path:
            sys.exit("--batch requires a directory path")
        d = Path(a.path)
        paths = sorted(d.glob("*.eml")) if d.is_dir() else sorted(Path().glob(a.path))
        if not paths:
            sys.exit(f"No .eml files found under {a.path}")
        results = batch(paths, fang=not a.no_defang, json_out=a.json,
                        full_threshold=a.full_threshold, jsonl_path=a.jsonl)
        sys.exit(2 if any(r["score"] >= 60 for r in results) else
                 1 if any(r["score"] >= 30 for r in results) else 0)

    if a.stdin or not a.path:
        raw, src = sys.stdin.read(), "<stdin>"
    else:
        raw, src = Path(a.path).read_text(errors="replace"), Path(a.path).name

    r = analyze(raw, src)
    print(json.dumps(r, indent=2, default=str) if a.json else report(r, fang=not a.no_defang))
    sys.exit(2 if r["score"] >= 60 else 1 if r["score"] >= 30 else 0)


if __name__ == "__main__":
    main()
