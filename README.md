# Subscription-bombing wave analysis: a case study

[![tests](https://github.com/detectivesudo/subbomb-study/actions/workflows/tests.yml/badge.svg)](https://github.com/detectivesudo/subbomb-study/actions/workflows/tests.yml)

On 11 July 2026 a personal mailbox I control received 16 sign-up and newsletter emails from 16 unrelated organizations in 26 minutes, then 5 more list emails through 17 July. Every message came from a legitimate sender, 95% passed SPF and 95% landed in the inbox. This repo is the investigation: how the corpus was built, what it shows, how it compares with published threat intel, and the tools I used, all of which you can rerun.

All indicators in this repo are defanged (`[.]`, `hxxps[://]`). No raw emails are published, and the target address is removed.

> **What this demonstrates**
>
> - **Email forensics:** parsing raw headers for SPF/DKIM/DMARC, Received chains, DKIM `t=` timing and ESP form-submission fields.
> - **Tooling:** three stdlib Python tools (triage, corpus builder, pipeline), with tests and CI on Python 3.12 and 3.13.
> - **Threat intel:** ATT&CK mapping, a Diamond Model summary, an IOC cross-check against 37 published indicators, and ASN-level infrastructure pivoting.
> - **Reproducibility:** every number in this README is recomputed from the published data, and CI fails if the two drift apart.
> - **Safe disclosure:** sanitizing that refuses to publish addresses, defanged output everywhere, and hashes of the raw evidence instead of the evidence itself.
>
> **ATT&CK:** [T1667 Email Bombing](https://attack.mitre.org/techniques/T1667/) (Impact). ATT&CK notes it can precede [T1566.004 Spearphishing Voice](https://attack.mitre.org/techniques/T1566/004/); no follow-on contact was seen here, so nothing beyond T1667 is mapped.

## Contents

- [Summary](#summary)
- [Background](#background-what-subscription-bombing-is-for)
- [Methodology](#methodology)
- [Timeline](#timeline)
- [Findings](#findings)
- [Diamond Model](#diamond-model)
- [IOC cross-reference](#ioc-cross-reference)
- [Indicators](#indicators)
- [Detection and mitigation](#detection-and-mitigation)
- [Limitations](#limitations)
- [Tools used and how to reproduce](#tools-used-and-how-to-reproduce)
- [Sample tool output](#sample-tool-output)
- [Evidence integrity](#evidence-integrity)
- [References](#references)

## Summary

| | |
|---|---|
| **Volume** | 21 messages from 20 organizations on 16 different sending platforms, 11 to 17 July 2026 |
| **Burst** | 16 messages between 20:37:36 and 21:03:45 UTC on 11 July; 7 first contacts in the first 82 seconds |
| **Evasion** | SPF pass 20/21, DKIM pass 19/21, DMARC pass 15/21. The spam filter caught 1 of 21 |
| **Spread** | Subjects in 13 languages; 12 of the 16 burst messages were not in English |
| **Lead** | Mailchimp logged the form-submitting IP, which sits in AlexHost's network (AS200019, Moldova). A second platform's anonymized value falls in the same /16 but can't be tied to it |
| **IOC check** | No overlap with 37 published network IOCs for UNC6692 and related IT-impersonation activity |

The wave was small next to published campaigns, but it had every defining trait of subscription bombing: legitimate senders, clean authentication, a machine-paced burst, and a global spread no real person would sign up for in half an hour.

## Background: what subscription bombing is for

Subscription bombing means an attacker, usually with a bot, enters a victim's address into real web sign-up forms. The inbox then floods with genuine confirmation, welcome and newsletter mail. That mail passes authentication and spam filtering because it is legitimate.

Public research describes three uses:

1. **Hiding alerts.** The flood buries password-reset, "password changed" or transaction notices while the attacker takes over an account or commits fraud ([Proofpoint](https://www.proofpoint.com/uk/blog/email-and-cloud-threats/subscription-bombing-hides-real-cyberattacks); [Payer & Wüest, CACM](https://nebelwelt.net/files/26CACM.pdf)).
2. **A pretext for help-desk impersonation.** The attacker then contacts the overwhelmed victim on Microsoft Teams or by phone as "IT support" offering to fix the spam, and talks them into remote access through Quick Assist or a fake repair tool ([Google Threat Intelligence Group on UNC6692](https://cloud.google.com/blog/topics/threat-intelligence/unc6692-social-engineering-custom-malware); [eSentire on UNC6692](https://www.esentire.com/blog/email-bombing-it-impersonation-quick-assist-and-edgecution-breaking-down-unc6692s-tradecraft)).
3. **A ransomware precursor.** That access is used or sold for ransomware. Zscaler ties the pattern to Payouts King, linked to former Black Basta affiliates ([Zscaler ThreatLabz](https://www.zscaler.com/blogs/security-research/payouts-king-takes-aim-ransomware-throne)), and eSentire names Scattered Spider, Payouts King and UNC6692 as groups using it ([eSentire advisory](https://www.esentire.com/security-advisories/increase-in-email-bombing-and-it-impersonation-campaigns)).

For scale: Payer and Wüest (EPFL and xorlab) measured 24 campaigns averaging 1,957 emails, the largest delivering 4,847 in under two hours. Spamhaus documented the same form abuse in 2016 ([Spamhaus](https://www.spamhaus.org/news/article/734/subscription-bombing-coi-captcha-and-the-next-generation-of-mail-bombs)).

## Methodology

1. **Collection.** Each suspected wave message was exported from the mailbox as a raw `.eml` file.
2. **Corpus build.** Every message got a content hash and one row in a corpus (32 columns), parsed from its headers: received time, From, Return-Path and bounce domain, Reply-To, delivering and form-submitting IPs, HELO host, SPF/DKIM/DMARC results and published DMARC policy, List-Unsubscribe (including one-click) and List-Id. The first build on 13 July had 15 rows; it was rebuilt on 17 July with 21 rows and two timestamp parsing errors fixed. This analysis uses the rebuilt corpus. [`tools/subbomb.py`](tools/subbomb.py) performs the same parsing into SQLite, so you can run it on your own flood.
3. **Enrichment.** Sending platform (ESP) fingerprinted from HELO host, bounce domain and vendor headers; message class (double opt-in confirmation, welcome, newsletter, promo, form auto-reply); subject language; the sender's own spam verdict; tracking pixels; DKIM signing time versus delivery time.
4. **Sanitizing.** [`analysis/sanitize_corpus.py`](analysis/sanitize_corpus.py) dropped every column that could identify the mailbox or a person (Message-ID, addresses, display names, Return-Path, subjects, List-Id), defanged all hosts and IPs, and added a manual language reading. The result is [`data/corpus_sanitized.csv`](data/corpus_sanitized.csv).
5. **Analysis.** Every figure in this README is recomputed by [`analysis/wave_stats.py`](analysis/wave_stats.py), and the test suite fails if the data and the write-up drift apart. Where the automated classifier or language tag was unsure, I read the subject line by hand; those figures are marked as analyst reading.

```mermaid
flowchart LR
  A["Raw .eml export<br/>(private)"] --> H["hash_manifest.py<br/>SHA-256 per file"]
  A --> B["subbomb.py ingest<br/>32-column SQLite corpus"]
  B --> C["sanitize_corpus.py<br/>drop identifiers, defang"]
  C --> D[("corpus_sanitized.csv<br/>(published)")]
  D --> E["wave_stats.py<br/>every README figure"]
  D --> F["ioc_crossref.py<br/>vs 37 published IOCs"]
  E --> G{{"CI: tests fail<br/>if figures drift"}}
  F --> G
```

## Timeline

One tight burst, then a thin tail.

```mermaid
xychart-beta
  title "11 July burst: messages per 5 minutes (UTC)"
  x-axis ["20:35", "20:40", "20:45", "20:50", "20:55", "21:00"]
  y-axis "Messages" 0 --> 8
  bar [7, 0, 1, 1, 2, 5]
```

| Hour (UTC) | Messages | Note |
|---|---|---|
| 11 Jul 20:00 | 11 | Burst starts 20:37:36 (16:37 EDT); 7 messages in 82 s |
| 11 Jul 21:00 | 5 | Burst ends 21:03:45 |
| 13 Jul 13:00 | 2 | Two senders not seen on 11 Jul |
| 13 Jul 21:00 | 1 | Second email from an 11 Jul lead-magnet sign-up |
| 14 Jul 12:00 | 1 | Promotional mail from a new list |
| 17 Jul 00:00 | 1 | Regular newsletter from a new list |

The median gap inside the burst was 27 seconds, with two pauses of 4 to 7 minutes. That rhythm looks like scripted or batched form submission, not a person signing up. The corpus can't tell whether the 13 to 17 July messages came from fresh submissions (a second, smaller wave) or from lists that took the 11 July submissions and mailed on their own schedule.

## Findings

### 1. No attacker-owned mail infrastructure

All 20 sending organizations are real, unrelated businesses, nonprofits and publishers whose public forms were abused. They are victims too. 17 of 21 bounce domains align with the sender's own domain.

| Platform type | Messages | Examples |
|---|---|---|
| Commercial ESP | 13 | SendGrid (3), Mailchimp (2), CleverReach, Mapp, Salesforce Marketing Cloud, Klaviyo, Amazon SES, Stibee, JustClick, Engaging Networks |
| Web host or self-hosted | 7 | PHP `mail()` web apps (3), cPanel/Exim, Aruba, Strato, a self-hosted MTA |
| Microsoft 365 | 1 | Exchange Online |

Senders spread across 8 country-code TLDs (.de ×3, .it, .lt, .se, .gr, .cz, .ru, .rs) plus .com (7) and .org (4).

### 2. Authentication gave the defender nothing to block on

| Check | Pass | Rate |
|---|---|---|
| SPF | 20 / 21 | 95% |
| DKIM | 19 / 21 | 90% |
| DMARC | 15 / 21 | 71% |
| All three | 14 / 21 | 67% |
| Delivered to inbox | 20 / 21 | 95% |

The one SPF failure and both DKIM gaps came from small sites sending through their web host. Only 9 of 20 sending domains publish an enforcing DMARC policy. The mean spam score was 1.1 (maximum 4). The single message filtered to spam also carried an anomalous 19-hour gap between DKIM signing and delivery.

### 3. A spread no real sign-up produces

By analyst reading of subject lines, the 21 messages span 13 languages: English 8, German 2, and one each in Italian, Lithuanian, Swedish, Korean, Greek, Spanish, Polish, Czech, Portuguese, Russian and Serbian. Inside the burst, 12 of 16 were not in English. A mailbox with no tie to these countries receiving them minutes apart is a strong signal on its own. The automated language tagger was confident on only 7 rows, so these counts rest on manual reading.

### 4. Which forms were abused

- **Confirmation required (double opt-in):** 7 of 21 (33%). The classifier tagged 5, and reading subjects found 2 more address-verification mails. These lists never enrolled the address, because nobody clicked.
- **Enrolled without confirmation:** 14 of 21 (67%): newsletters, welcomes, promotions, a lead-magnet delivery and a contact-form auto-reply. These forms accepted a third party's address outright.
- **Unsubscribe support:** only 10 of 21 carried a List-Unsubscribe header, and 9 supported one-click unsubscribe, so cleanup is mostly manual.

### 5. Lead: the form-submission IP sits on a Moldovan hosting provider

Two unrelated platforms, Mailchimp's transactional service and CleverReach, logged the IP that submitted their sign-up form:

| Platform | Logged submitter IP | Origin network |
|---|---|---|
| Mailchimp (Mandrill) | `193[.]233[.]203[.]141` | `193[.]233[.]203[.]0/24`, announced by AS200019 (ALEXHOST SRL, Moldova) |
| CleverReach (DE) | `193[.]233[.]0[.]0` | Coarsened to /16, as EU ESPs often do for GDPR. The real /24 is unknown |

The full-precision submitter is a hosting/VPS address, not a residential or mobile one. That fits a scripted bot or proxy, not a person filling in forms.

**Correction to the first draft.** An earlier version of this write-up treated the shared `193[.]233[.]0[.]0/16` as evidence of one operator behind both submissions. Public BGP data doesn't support that. The /16 is not routed as one block; it is split into smaller prefixes held by different networks (for example, `193[.]233[.]255[.]0/24` is announced by a different AS). The CleverReach value could be AlexHost or an unrelated network in the same /16, so it stays an open lead. `subbomb.py attribution` now labels /16 matches as weak and says to confirm the origin ASN.

### Diamond Model

| Vertex | What the corpus supports |
|---|---|
| Adversary | Unknown. No named actor, and no follow-on contact observed |
| Capability | Automated sign-up form submission across at least 20 third-party forms in 16+ languages ([T1667](https://attack.mitre.org/techniques/T1667/)) |
| Infrastructure | Submitter `193[.]233[.]203[.]141` on AS200019 (AlexHost, MD); delivery rode entirely on the victims' legitimate ESPs |
| Victim | One personal mailbox, plus the 20 organizations whose forms were abused |

Inferred motive is unknown. The research in [Background](#background-what-subscription-bombing-is-for) points to cover for account takeover or a help-desk impersonation pretext, but neither was observed.

### 6. What did not happen

The corpus holds email only. It records no Teams message, call or reset attempt after the flood.

## IOC cross-reference

No overlap. [`analysis/ioc_crossref.py`](analysis/ioc_crossref.py) checks the corpus's 23 IPs and 48 sender, bounce and HELO hostnames against [`data/published_iocs.csv`](data/published_iocs.csv): 37 network IOCs from the eSentire advisory (16), the eSentire UNC6692 report (17) and Google's UNC6692 report (4). It looks for exact matches, subdomain matches in either direction, and any published IP inside the shared form-submission /16.

```
$ python3 analysis/ioc_crossref.py data/corpus_sanitized.csv data/published_iocs.csv
Corpus: 21 messages, 23 IPs (1 form-submission /16s), 48 hostnames
IOCs:   37 network indicators -> esentire-advisory-2026-04 16, esentire-unc6692-2026-07 17, gtig-unc6692-2026-04 4
Result: no overlap (exact, subdomain, or /16 containment)
```

That is the expected result. Published IOCs describe the follow-on stage (Teams tenants, C2 hosts, S3 payload buckets, attacker source IPs), while the flood itself rides on innocent third-party senders. The useful pivot is the form-submitting IP and its ASN, not the senders. The /16 containment check is deliberately broad, so a hit there would only be a prompt to look closer. An earlier comparison against IOCs from STXRAT and ZiChatBot campaigns I had tracked also found no overlap; that check was not repeated here.

## Indicators

These are the only indicators in the corpus that point at the operator rather than at abused senders. Everything else in [`data/corpus_sanitized.csv`](data/corpus_sanitized.csv) is legitimate infrastructure and should not be blocklisted.

| Type | Indicator | Context |
|---|---|---|
| IPv4 | `193[.]233[.]203[.]141` | Submitted a sign-up form on a Mailchimp-hosted list, 11 Jul 2026 20:38 UTC |
| ASN | AS200019 | ALEXHOST SRL (Moldova), originates `193[.]233[.]203[.]0/24` |
| IPv4 (coarsened) | `193[.]233[.]0[.]0` | Submitted a sign-up form on a CleverReach-hosted list, 11 Jul 2026 20:38 UTC. /16 only, so not tied to a specific network |

Don't blocklist the whole /16 on this evidence: it spans multiple unrelated networks.

## Detection and mitigation

**For individuals and help desks**

- During any sudden flood, check bank, email and identity-provider accounts first. The flood may be hiding a reset or transaction alert. Don't mass-delete before you've looked.
- Treat any unsolicited "IT support" call or Teams message that follows a flood as hostile until verified through a known channel.
- Restrict external Teams contact, and require approval for Quick Assist and other remote-access tools.
- Keep the address used for 2FA, recovery and financial logins off every website and newsletter. Per-service aliases make a leak attributable and revocable, and moving 2FA to TOTP, passkeys or hardware keys removes the inbox as a single point of failure.

**For mail and security teams**

- Alert on bursts of first-time senders with confirmation-style subjects (for example, 5 or more in 10 minutes). Don't rely on SPF, DKIM or DMARC, which these messages pass. A starting point:

  ```
  first_time_sender AND subject_or_class IN (confirm, verify, welcome, subscription, newsletter)
  | bucket by recipient, 10m window | where count >= 5 AND distinct(sender_org_domain) >= 5
  ```

- During an active flood, divert bulk and first-time-sender mail to a separate folder while keeping known transactional senders (banks, identity providers) in the inbox.
- Use delivery-time versus DKIM `t=` signing time to find the real submission window. Queue delays of many hours happen, as the 19-hour outlier here shows.
- Report the top ESPs with the exported corpus attached. ESPs act on list-bombing because it damages their sending reputation, which is more effective than contacting each brand.
- Bulk-unsubscribe through one-click List-Unsubscribe where offered. Leave double opt-in confirmations alone: no click means no subscription.

**For organizations that run sign-up forms**

- Use double opt-in and a CAPTCHA together. Spamhaus found confirmation alone insufficient.
- Rate-limit submissions per IP and network, and never send marketing mail before the address is confirmed.

## Limitations

- **Small sample.** 21 messages from one mailbox. Campaigns in the research above run to thousands, so this may have been a test, a cheap service, or a partial capture.
- **Collection completeness unknown.** The corpus holds what was exported; other wave messages may have been missed or deleted.
- **Heuristic labels.** Message class and language partly rely on manual reading of subjects.
- **Partly verified lead.** The origin ASN for `193[.]233[.]203[.]141` comes from public BGP data checked in December 2026, not at the time of the wave, and hosting space changes hands. The CleverReach value is assumed to be a coarsened address rather than a placeholder. To recheck (run from research infrastructure, not your home connection):

  ```bash
  ip=$(echo '193[.]233[.]203[.]141' | sed 's/\[\.\]/./g')
  whois "$ip" | grep -iE 'inetnum|netname|org-name|country|origin'
  whois -h whois.cymru.com " -v $ip"   # origin ASN and prefix
  ```

- **Data anomaly.** One row's 19-hour signing-to-delivery delay was not investigated.
- **No attribution.** Nothing in the corpus ties the wave to a named actor.

## Tools used and how to reproduce

| Path | What it does |
|---|---|
| [`tools/eml_triage.py`](tools/eml_triage.py) | Single-message or batch triage: auth results, Received chain, defanged URLs and IOCs, attachment inspection, social-engineering scoring. Exit code 0 clean, 1 suspicious, 2 malicious. |
| [`tools/subbomb.py`](tools/subbomb.py) | Corpus builder: `ingest`, `stats`, `timeline` (by DKIM signing time), `attribution` (form-submission IP clustering), `iocs`, `list --no-unsub`, `export`. |
| [`tools/run_bombing_analysis.sh`](tools/run_bombing_analysis.sh) | One-command pipeline over a folder of `.eml`, an `.mbox` or a `.zip`. |
| [`analysis/sanitize_corpus.py`](analysis/sanitize_corpus.py) | Strips identifying columns and defangs before anything is published. Refuses to write if an email address survives. |
| [`analysis/wave_stats.py`](analysis/wave_stats.py) | Recomputes every figure in this README. |
| [`analysis/ioc_crossref.py`](analysis/ioc_crossref.py) | Published-IOC overlap check (exact, subdomain, /16 containment). |
| [`analysis/hash_manifest.py`](analysis/hash_manifest.py) | SHA-256 manifest of the raw `.eml` files, and `--verify` to match files against it. No content leaves the machine. |
| [`docs/indicators.md`](docs/indicators.md) | Reference notes on header indicators behind the triage scoring. |

Everything is Python 3 standard library, with no network calls during ingestion.

```bash
git clone https://github.com/detectivesudo/subbomb-study.git && cd subbomb-study

# Reproduce the figures and the IOC check from the published data
python3 analysis/wave_stats.py data/corpus_sanitized.csv
python3 analysis/ioc_crossref.py data/corpus_sanitized.csv data/published_iocs.csv

# Run the tests (synthetic .eml fixtures, no real mail)
python3 -m unittest discover -s tests -v

# Analyze your own flood
./tools/run_bombing_analysis.sh ~/mail-export ./bombing-analysis
```

**Safety.** Never open suspect `.eml` files in a mail client; ingest them with the tools. Detonate attachments only in a disposable VM. Treat every URL as live infrastructure: visiting it confirms your address is active.

## Sample tool output

Both runs use the synthetic fixtures in [`tests/fixtures/`](tests/fixtures/) (RFC 5737 documentation IPs, `example` domains), so you can reproduce them exactly.

**Attribution clustering** — one full-precision and one GDPR-coarsened submitter IP:

```
$ export SUBBOMB_DB=/tmp/demo.db
$ python3 tools/subbomb.py ingest tests/fixtures/*.eml
$ python3 tools/subbomb.py attribution
=== FORM-SUBMISSION IPs (attacker source / proxy) ===

  198[.]51[.]100[.]23  1 sample(s)
      abused via Mailchimp: example[.]com
  198[.]51[.]0[.]0     1 sample(s)   <- /16 (last 2 octets zeroed — GDPR anonymized; only network + ASN usable)
      abused via CleverReach (DE): example[.]de

  --- /16 clusters (survives GDPR anonymization — WEAK: a /16 is usually split across several ASNs) ---
  198[.]51[.]0[.]0/16:
      198[.]51[.]0[.]0     (coarsened) abused example[.]de
      198[.]51[.]100[.]23  abused example[.]com
      *** 2 distinct submit IPs, 2 unrelated senders, SAME /16. A lead, not attribution: look up the origin ASN of each full-precision IP before calling it one operator. ***
```

**Single-message triage** (trimmed):

```
$ python3 tools/eml_triage.py tests/fixtures/01_confirm_mailchimp.eml
  Verdict     CLEAN — no technical indicators   (score 9/100)

-- Authentication --------------------------------------------------------
  SPF         pass
  DKIM        pass(example[.]com)
  DMARC       pass  policy=p=?
  Submit IP   198[.]51[.]100[.]23   (who submitted the form <- ATTACKER)

-- Findings --------------------------------------------------------------
  [~]  [attribution] Form-submission IP 198[.]51[.]100[.]23 logged in Form-Sub. ...
  [~]  [routing] Single Received hop — direct-to-MX delivery. Common for scripted/bulk senders.
  [i]  [auth] SPF+DKIM+DMARC all pass. Sender domain is authentic — which does NOT mean the message is safe. ...
  [i]  [bulk] Looks like a signup confirmation / form autoresponder. If unsolicited and arriving in volume, this is subscription bombing — use subbomb.py to build a corpus.
```

A clean verdict on a bombing message is the point: every check passes, and only the volume and the form-submission field give it away.

## Evidence integrity

The raw messages stay private, but their hashes can be published. [`analysis/hash_manifest.py`](analysis/hash_manifest.py) writes the SHA-256, size and delivery time of each raw `.eml`, with no addresses or content:

```bash
python3 analysis/hash_manifest.py ~/mail-export/*.eml > data/evidence_manifest.csv
python3 analysis/hash_manifest.py --verify data/evidence_manifest.csv ~/mail-export/*.eml
```

Anyone later given a raw file (an ESP abuse desk, a reviewer) can hash it and match it to a row. A signed release tag pins the manifest, corpus and write-up together at one point in time.

Related work: [CT-log typosquat monitor](https://github.com/detectivesudo/CT-log-typosquat), which watches Certificate Transparency logs for lookalike domains of brands you protect.

## References

- Mathias Payer and Candid Wüest, [Subscription Bombing: Email Under Attack](https://nebelwelt.net/files/26CACM.pdf), Communications of the ACM, 2026.
- Proofpoint, [The inbox avalanche: how subscription bombing hides the real attack](https://www.proofpoint.com/uk/blog/email-and-cloud-threats/subscription-bombing-hides-real-cyberattacks), December 2025.
- Google Threat Intelligence Group, [How UNC6692 Employed Social Engineering to Deploy a Custom Malware Suite](https://cloud.google.com/blog/topics/threat-intelligence/unc6692-social-engineering-custom-malware), April 2026.
- eSentire TRU, [Email Bombing, IT Impersonation, Quick Assist, and Edgecution: Breaking Down UNC6692's Tradecraft](https://www.esentire.com/blog/email-bombing-it-impersonation-quick-assist-and-edgecution-breaking-down-unc6692s-tradecraft), July 2026.
- eSentire, [Increase in Email Bombing and IT Impersonation Campaigns](https://www.esentire.com/security-advisories/increase-in-email-bombing-and-it-impersonation-campaigns), April 2026.
- Zscaler ThreatLabz, [Payouts King Takes Aim at the Ransomware Throne](https://www.zscaler.com/blogs/security-research/payouts-king-takes-aim-ransomware-throne), April 2026.
- The Spamhaus Project, [Subscription Bombing: COI, CAPTCHA, and the Next Generation of Mail Bombs](https://www.spamhaus.org/news/article/734/subscription-bombing-coi-captcha-and-the-next-generation-of-mail-bombs), September 2016.

## License

MIT. See [LICENSE](LICENSE). Research and tooling by detectivesudo.
