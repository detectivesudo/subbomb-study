# Indicators reference

Detail behind the triage engine's findings, plus the manual checks it can't fully automate. Read the section relevant to what you're seeing rather than the whole file.

## Contents
1. Authentication (SPF, DKIM, DMARC, ARC, alignment)
2. The Received chain
3. Identity and spoofing
4. Attachments
5. Links and URLs
6. Social engineering and body analysis
7. Header cross-checks
8. Attack patterns in depth

---

## 1. Authentication

**SPF** checks whether the connecting IP is authorized to send for the `Return-Path` (envelope-from) domain. `pass` means the IP is listed; it says nothing about the visible `From:`. `softfail` (`~all`) is "probably not authorized"; `fail` (`-all`) is "explicitly not." SPF breaks on forwarding, so a lone SPF fail is weak evidence.

**DKIM** is a cryptographic signature over selected headers and the body. `pass` proves the signing domain (`d=`) vouched for the content and it wasn't altered in transit. The critical follow-up: **does `d=` align with the `From:` domain?** A DKIM pass for `sendgrid[.]net` on a message from `yourbank[.]com` is a third party signing — normal for ESP mail, meaningless as a statement from the bank.

**DMARC** ties it together. It passes when SPF **or** DKIM passes *and* that passing identifier is **aligned** with the `From:` domain. This is the check that actually resists `From:` spoofing. Policy matters for interpreting a fail:
- `p=reject` — domain owner wants failing mail rejected. A fail that still arrived is unusual.
- `p=quarantine` — spam-folder it.
- `p=none` — monitor only; the owner hasn't committed to enforcement, so spoofing their domain is easy.

**ARC** preserves upstream auth results across intermediaries (lists, gateways). `arc=pass` lets a receiver trust that a forwarder saw a clean result even if SPF/DKIM now fail. Absence is normal.

**compauth** (Microsoft) is a composite verdict; `compauth=fail reason=...` is worth surfacing.

**The reasoning move that matters:** authentication answers "is the From domain real," never "is this safe." Compromised accounts, attacker-owned lookalikes, and abused legitimate services all authenticate. See the prime directive in SKILL.md.

## 2. The Received chain

`Received:` headers are **prepended** by each hop, so the topmost is the last hop (your MX) and the bottommost is the origin. Read bottom-up to trace from sender to recipient. The engine reverses them so index 0 is the origin.

What to check:
- **Origin IP** — the first external (non-private) hop. Geolocate it and compare against the claimed sender. "Microsoft security alert" originating from a VPS in an unrelated country is a tell.
- **Forgery below the trust boundary.** Only hops added by infrastructure you trust (your provider) are reliable. An attacker can fabricate `Received:` lines *below* the first genuine one to invent a plausible origin. The first hop stamped by your own provider is the earliest you can trust; treat everything below it as claims.
- **Hop count and coherence.** Legitimate mail usually traverses several hops with consistent forward/reverse DNS. A single direct-to-MX hop suggests a script or bulk tool. Timestamps should increase smoothly bottom to top; large jumps mean queueing (or manipulation).
- **HELO/PTR mismatch.** The HELO name, the PTR of the connecting IP, and the sender domain telling three unrelated stories is suspicious (routine for some ESPs, so weigh it).

## 3. Identity and spoofing

**Display-name spoofing** — the friendly name says one thing, the actual address another. The highest-signal variant embeds a whole fake address in the display name: `From: "PayPal <service@paypal[.]com>" <billing@attacker[.]top>`. Many clients show only the display name.

**Homoglyph / IDN homograph** — Unicode characters that look like Latin. The discriminator is **mixed scripts within a single token**: `pаypal` where `а` is Cyrillic U+0430. A *wholly* non-Latin name (a Russian sender with a Russian name) is not an attack — don't flag it. Punycode (`xn--`) domains must be decoded before judging.

**Invisible / bidi controls** — zero-width spaces (U+200B) splitting a keyword to beat filters; RTLO (U+202E) reversing text so `annexe.scr` renders as `annexe.rcs`-ish or, in filenames, hides the real extension.

**Cousin / lookalike domains** — `rnicrosoft[.]com` (rn≈m), `paypal-support[.]com`, `.top`/`.xyz`/`.icu` variants of a real brand. These authenticate fine because the attacker owns them.

**Reply-To divergence** — replies routed to a different domain than `From:`, especially freemail. Routine for ESP campaigns; a hallmark of BEC when the mail claims to be internal or from a known contact.

## 4. Attachments

Highest risk first:
- **Executable/scripting extensions:** `.exe .scr .com .pif .cpl .msi .bat .cmd .ps1 .vbs .js .jse .wsf .hta .jar .lnk .reg .chm .iso .img .vhd`. `.iso`/`.img` mount as drives and bypass mark-of-the-web.
- **Macro-enabled Office:** `.docm .xlsm .pptm .dotm .xlam .xll`. "Enable macros/content to view" is the payload trigger.
- **Double extension:** `Invoice.pdf.scr` — relies on hidden extensions.
- **RTLO in filename** — see §3.
- **Archives:** `.zip .rar .7z .iso .cab`, especially **password-protected with the password in the email body** — deliberate evasion of scanners.
- **HTML attachments** — self-contained credential-harvest pages that never touch a flagged URL.
- **SVG** — can carry embedded script; increasingly used as a phishing carrier.

Never open on the host. Hash (SHA-256) and submit to a sandbox/multi-scanner, or detonate in a throwaway VM.

## 5. Links and URLs

- **Anchor/href mismatch** — visible text says `paypal[.]com`, `href` points elsewhere. High signal.
- **Raw IP hosts** — `hxxp[://]45[.]83[.]122[.]19/login` — almost never legitimate commercial mail.
- **Userinfo obfuscation** — `hxxps[://]paypal[.]com@attacker[.]top/` — the real host is after the `@`.
- **Shorteners** — `bit.ly`, `t.co`, etc. hide the destination; resolve before judging.
- **ESP click-trackers** — `sendgrid[.]net`, `list-manage[.]com`, `awstrack[.]me`. Their presence is *not* suspicious, but the true destination sits behind the redirect and is unknown until resolved. Don't call these malicious on sight; don't call them safe either.
- **`data:` / `javascript:` URIs** — inline script or local phishing pages.
- **Punycode and lookalikes in the host** — apply §3.
- **Excessive subdomain nesting** — `secure.login.account-verify.attacker.top` puts a trusted-looking word leftmost; the org domain is always the rightmost two (or three) labels.

Resolve shorteners and inspect destinations with tooling, not by clicking. Visiting confirms the address is live and may be logged by the operator.

## 6. Social engineering and body analysis

Individually weak, meaningful in clusters:
- **Urgency / deadlines** — "within 24 hours," "immediately."
- **Authority** — impersonating IT, security, a bank, a tax authority, an executive.
- **Fear** — suspension, legal action, unauthorized-charge scare.
- **Account/credential lures** — "verify," "confirm your password," "re-activate."
- **Payment themes** — wire, invoice, ACH, gift cards, crypto wallet addresses (BEC).
- **Secrecy** — "don't discuss this," "keep confidential" (isolates the victim from someone who'd catch the fraud).
- **Action prompts** — "click here," "open the attachment," "enable macros."

Also: HTML-only with no text alternative; body that's almost entirely markup with little visible text (image-only or hidden-text evasion); 1×1 tracking pixels (confirm the address is live on render).

Generic greetings, brand-inconsistent formatting, and off register/grammar are supporting evidence, not proof — LLM-written lures are now clean, so their *absence* proves nothing.

## 7. Header cross-checks

- **Message-ID** — legitimate MTAs always add one; its domain usually matches the sender. Absent or mismatched is a (weak) tell.
- **Date skew** — compare the `Date:` header against `DKIM t=` (true generation time) and Received timestamps. Large gaps mean queueing, backdating, or clock manipulation. In bombing analysis this separates the real signup burst from delivery lag.
- **X-Mailer / User-Agent** — `PHPMailer`, `swift`, bulk-mailer strings suggest scripted sending rather than a mail client.
- **X-Originating-IP** — sometimes reveals the true client IP behind webmail.
- **List-Unsubscribe / List-Id / Precedence: bulk** — mark bulk mail. Their *absence* on something claiming to be a newsletter is odd; on a form autoreply it just means no opt-out exists.

## 8. Attack patterns in depth

**Credential phishing.** Goal: harvest a login. Look for auth failure or a lookalike domain, an urgency+threat body, and a link to a login page whose host is not the brand. The landing page often authenticates its *own* domain fine.

**BEC / CEO fraud.** Goal: trick a person into a payment or data disclosure. Frequently no links or attachments at all, so URL/attachment checks come up empty. Signals live in identity and content: freemail or lookalike sender, `Reply-To` divergence, a display name matching a real executive or vendor, a payment/payroll-change/gift-card pretext, and secrecy pressure. Authentication often *passes* (attacker's own domain or a compromised mailbox). The mitigation is always out-of-band verification, never a reply.

**Thread hijacking.** Attacker (often from a compromised account in the real thread) replies into an existing conversation with a malicious link or attachment. `In-Reply-To`/`References` point to genuine prior messages, which lends false credibility. Compare the sending domain and origin IP against earlier legitimate messages in the same thread.

**Malware delivery.** Goal: execute code. Archive or double-extension attachment, macro documents, "enable content" instructions, password-protected archive with the password in the body. Body is often terse — "see attached invoice."

**Subscription / mail bombing.** Goal: bury a real transactional email (or simply harass). A flood of *legitimate* opt-in and form-autoreply mail from unrelated brands across many countries and ESPs. Every individual message authenticates because every sender is real. Handle per SKILL.md: find the buried signal first, establish the true window via `DKIM t=`, then filter. `doi_confirm` messages need no action at all.

**Spoofing (direct).** Forged `From:` with no domain control. `DMARC=fail`, mixed-script tokens, embedded fake address in the display name, missing Message-ID, scripted X-Mailer. The crudest and easiest to catch; increasingly rare against domains with `p=reject`.
