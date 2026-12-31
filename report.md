# Phishing Analysis Report

Analyst: Visal Sattar
Date: 2 November 2026

## Method

Samples 1 and 2 were downloaded from Gmail as raw `.eml` files ("Show original" → "Download original") and opened as plain text in VS Code. They were not rendered for the analysis, so no remote images or tracking pixels loaded, and no link was clicked. The three extra copies of Sample 1 were only available as Gmail prints, so only their visible fields were compared.

For Samples 1 and 2 I:

1. Read the routing headers: `From`, `Sender`, `Return-Path`, `Reply-To`, `Received` and `Authentication-Results`.
2. Checked whether the domains that passed SPF and DKIM match the visible `From` domain (DMARC alignment), and whether the `From` domain exists at all (IANA root zone list).
3. Extracted every `href` from the HTML body and found each link's true root domain by reading the hostname right to left.
4. Did not visit or scan any phishing URL. Link targets were analysed from the source only, and per-victim tracking parameters were identified and removed before any URL went into this report.
5. Listed the pressure phrases in the visible text and mapped each to a psychological trigger.
6. Looked for hidden content: HTML comments, invisible text, fake headers added by the sender.

Only headers above Google's own `Received: ... by mx.google.com` line are trusted. Anything below that line was written by the sender and can be forged.

**Verdict rules**

- **Malicious:** the visible sender is forged or impossible (domain does not exist, or authentication fails for the `From` domain) **and** the email asks for credentials, payment or a file download.
- **Suspicious:** sender anomalies or pressure tactics are present, but there is no confirmed request for credentials or payment, or the destination cannot be checked.
- **Safe:** SPF or DKIM passes for a domain aligned with `From`, DMARC passes, the sender is expected, and there is no unusual request.

---

## Sample 1: "Failure Notice" (fake cloud storage billing alert)

Received 9 Oct 2026, filtered to Spam by Gmail.

### Headers

| Field | Value | Notes |
|---|---|---|
| From (display name) | `[inbox-a-user]` | The recipient's own username. Makes the message look like a system notice about the user's own account. |
| From (address) | `alert-634-33173@qxpwe[.]gwv` | `.gwv` is not a real top-level domain (absent from the IANA root zone list, version 2026110100). The address cannot exist, cannot receive replies and cannot publish SPF or DMARC records. It is forged. |
| Sender | `[inbox-a-user]@634.33173.57Xw.sb051.jardinfrais.my[.]id` | The real sending domain. Long, machine-generated subdomain under `jardinfrais.my[.]id` (a zone under Indonesia's `.id` ccTLD). Unrelated to the From domain. |
| Return-Path | `634-33173@sb051.jardinfrais.my[.]id` | Bounces go to the attacker's domain, not to the From domain. Same infrastructure as Sender. |
| Reply-To | none | Replies would go to the non-existent `.gwv` address. The attacker does not want replies; the goal is the click. |
| To | `me@aol.com` | Not the recipient. The real recipient was blind-copied, which points to a bulk campaign. |
| SPF | pass for `sb051.jardinfrais.my[.]id` (IP 46.105.89.225) | Proves only that the attacker's own domain allows this server. Says nothing about the From domain. The server's reverse DNS (`verbenet.inria.fr`) does not match its HELO name (`sb051[.]store`). |
| DKIM | pass, `d=634.33173.57Xw.sb051.jardinfrais.my[.]id`, `a=rsa-sha1` | Signed by the attacker's domain, not the From domain. Uses rsa-sha1, which RFC 8301 deprecates for DKIM signing. |
| DMARC | no result | No DMARC check was possible: the From domain does not exist, so there is no policy to look up. The two "pass" results never get tied to the visible sender. |

### Links

| Link text shown | Real URL | True root domain | Sandbox result |
|---|---|---|---|
| Whole email body (every pixel is wrapped in one link), including the "Verify Payment Details" button | `hxxps://storage.googleapis[.]com/obsidianly/obsidianly.html?act=cl&pid=...&uid=...&vid=...&cid=...` | `googleapis.com` (Google Cloud Storage, public bucket `obsidianly`) | Not visited and not scanned: the analysis was done offline from the raw file. Hosting phishing pages on public Google Cloud Storage buckets is a publicly documented technique (Check Point, 2020; Gridinsoft). |
| "To unsubscribe, click here" | Same page, `act=un` | `googleapis.com` | Same page as the main link. "Unsubscribe" is a second bait link. |
| `List-Unsubscribe` header | `hxxp://bBx5xNt[.]gwv/LEAVE=To` | `.gwv` (does not exist) | Dead by design. Present only so the message looks like legitimate bulk mail. |

The `uid`, `vid` and `cid` parameters are per-victim tracking IDs. Opening the link tells the attacker which address is live.

### Keywords and psychological triggers

| Phrase | Trigger |
|---|---|
| "Storage Subscription Requires Attention" | Urgency |
| "your billing information could not be verified" | Fear |
| "Action Required" | Urgency / authority |
| "ensure uninterrupted access to your storage space" | Fear of loss |
| "protect and synchronize your files, photos, videos and important documents" | Fear (loss of personal data) |
| "Reference: CST-94837265", "Automated Notification" | Authority (fake legitimacy) |

### Red flags

1. **Impossible From domain:** `qxpwe[.]gwv` uses a TLD that does not exist → the visible sender is fabricated.
2. **Sender mismatch:** From is `.gwv`, while Sender, Return-Path, SPF and DKIM all point to `jardinfrais.my[.]id` → the real sender is hiding behind a fake address.
3. **Authentication passes but does not align:** SPF and DKIM pass only for the attacker's own domain, and DMARC is absent → "pass" here proves nothing about who the email claims to be from.
4. **Display name is the victim's own username** → designed to look like an internal account notice.
5. **Forged headers below Google's entry point:** a fake `Received: from efianalytics.com` line (with tracking parameters as its "id"), `X-Google-Sender-Delegation: ... Trusted Sender`, `X-Original-Sender` and a fake `Delivered-To: me@gmail.com` all appear after the real `Received ... by mx.google.com` line → the sender wrote them to look trusted. Google did not add them.
6. **Malformed MIME:** `Content-Transfer-Encoding: 2l1KBY9xeG` is not a valid encoding, and `multipart/digest` is an odd type for a notice → likely an attempt to confuse filters that parse the body.
7. **Hidden filler content:** an HTML comment containing a French cover-letter template, random fake tags, a leftover "Voter Information" table, and an invisible `opacity:0` text block reading "This message was sent from a trusted sender" → hash-busting and filter poisoning: the junk text makes each copy unique and dilutes the phishing words that content filters score.
8. **No brand named:** just "Storage" and "Cloud Services" → the lure fits anyone who uses any cloud storage, and avoids brand-impersonation detection.
9. **Phishing page on trusted cloud hosting:** the link points to `storage.googleapis.com`, a Google domain with a clean reputation and valid HTTPS → domain-reputation and URL filters are likely to let it through.
10. **Every part of the email is a link, including "unsubscribe"** → any click, even an attempt to opt out, lands on the phishing page.

### Why it's unsafe

The email pressures the user into "verifying payment details" to avoid losing their files. The link opens an attacker-controlled page hosted on Google Cloud Storage that very likely collects card details or account credentials (the page was not visited). Even opening it confirms to the attacker, through the tracking IDs, that this address is active and worth targeting again.

### Verdict and action

**Malicious** → Block and escalate.

- Block the sending domain `jardinfrais.my[.]id`, the sending IP `46.105.89.225`, and the fake domain `qxpwe[.]gwv` at the mail gateway.
- Block the URL `storage.googleapis[.]com/obsidianly/` (path-level, since blocking all of `storage.googleapis.com` would break legitimate Google Cloud use).
- Report the bucket to Google Cloud abuse.
- Search all mailboxes for the same `Return-Path` domain and purge matching messages.
- Check proxy logs for any visit to `storage.googleapis[.]com/obsidianly/`. Anyone who visited should reset passwords and monitor their card.

### Campaign correlation: the same lure in a second inbox

Three more "Failure Notice" emails arrived in a second Gmail account (Inbox B) on 12, 25 and 27 October 2026. Only the rendered views were available (Gmail print-to-PDF), so no headers or link targets could be checked. The visible fields alone tie them to Sample 1:

| Date | Display name | From address | To |
|---|---|---|---|
| 9 Oct (Sample 1, Inbox A) | Inbox A's username | `alert-634-33173@qxpwe[.]gwv` | `me@aol.com` |
| 12 Oct (Inbox B) | Inbox B's username | `alert-490-532716@baijr[.]yzk` | `me@81za9[.]el` |
| 25 Oct (Inbox B) | Inbox B's username | `alert-490-532716@xqjxy[.]asb` | `me@w8lqz[.]tm` |
| 27 Oct (Inbox B) | Inbox B's username | `alert-490-532716@jjgcx[.]tyt` | `me@tid2v[.]lc` |

None of the From TLDs (`.gwv`, `.yzk`, `.asb`, `.tyt`) exist in the IANA root zone list (version 2026110100). The To addresses are random as well; the real recipient is always blind-copied.

**What this shows:**

- **One campaign, one template.** Every copy uses the subject "Failure Notice", the address pattern `alert-<number>-<number>@<5 random letters>.<3 random letters>`, and the victim's own username as display name. The Inbox B copies are identical down to the subscription ID `CLDSTRG-92837465`.
- **The numbers in the address are campaign IDs, not random.** In Sample 1, `634-33173` matches the `lid=634` and `cid=33173` tracking parameters in the phishing link. Inbox B's `490-532716` stays fixed across all three copies, which suggests the number pair identifies the target or the list it came from.
- **Domain rotation.** The fake From domain changes with every send, so a blocklist built from one copy never matches the next. Blocking on the template (subject + address pattern + display name equal to the recipient's username) catches them all; blocking on the domain does not.
- **Repeat targeting.** Inbox B received the lure three times in 15 days. Not clicking once does not end it; the campaign keeps retrying with slightly different text ("Payment failed for your Cloud storage renewal" vs Sample 1's "Storage Subscription Requires Attention").

**Detection rule this suggests:** flag any message whose display name equals the recipient's own mailbox name while the address is external, especially if the From domain's TLD does not exist.

---

## Sample 2: "Security alert" from Google (legitimate control)

Received 22 Oct 2026 in the Inbox of a third account (Inbox C), category Updates. Chosen as a control because it is the kind of email phishers copy: an account security alert with a "Check activity" button.

### Headers

| Field | Value | Notes |
|---|---|---|
| From (display name) | `Google` | Matches the address. |
| From (address) | `no-reply@accounts.google.com` | Real Google subdomain. |
| Return-Path | `3nozaagg...@gaia.bounces.google.com` | Looks random, but the root domain is `google.com`, so it aligns with From. The random-looking part is a bounce-tracking address (VERP): addresses (including the recipient's) encoded with a simple Caesar shift of 3 (`jrrjoh.frp` = `google.com`). |
| Reply-To | none | Normal for a no-reply notification. |
| To | the recipient's real address | Not blind-copied, unlike Sample 1. |
| SPF | pass for `gaia.bounces.google.com` (IP 209.85.220.73, `mail-sor-f73.google.com`) | Server name and IP both belong to Google. |
| DKIM | pass, `d=accounts.google.com`, `a=rsa-sha256` | Signed by the exact From domain, with a current algorithm. |
| DMARC | **pass** (`p=REJECT`) for `accounts.google.com` | Aligned. And because Google's policy is reject, a forged `@accounts.google.com` sender would be refused outright. |

### Links

| Link text shown | Real URL | True root domain | Sandbox result |
|---|---|---|---|
| "Check activity" | `hxxps://accounts.google[.]com/AccountChooser?Email=...&continue=hxxps://myaccount.google[.]com/alert/nt/...` | `google.com` | Not needed: first-party Google domain. |
| "Google Account" | `hxxps://accounts.google[.]com/AccountChooser?...continue=hxxps://myaccount.google[.]com/connections/...` | `google.com` | First-party. |
| Plain-text URL | `hxxps://myaccount.google[.]com/notifications` | `google.com` | First-party. |

### Keywords and psychological triggers

| Phrase | Trigger |
|---|---|
| "someone else may be trying to access your Google Account data" | Fear (mild) |
| "Take a moment now to check your account activity" | Mild urgency, no deadline or threat |

### Red flags

None that hold up:

1. The pressure is mild: no deadline, no threat of loss, no request for a password, payment or reply.
2. The email describes an action the user actually took (connecting an app to their Gmail), so it is expected.
3. It even gives a non-clickable way to check: visit `myaccount.google.com/notifications` directly.

### Why it's safe

Every routing domain resolves to `google.com`, DKIM is signed by the exact From domain, and DMARC passes under a reject policy, so this sender cannot be forged at Gmail. All links go to first-party Google domains. Compare with Sample 1: there, SPF and DKIM also said "pass", but for an unrelated domain, and DMARC had nothing to check.

### Verdict and action

**Safe** → Close. (If the user did *not* connect that app, the email is genuine but the event is not: they should follow it, revoke the app and change their password.)

---

## Attacker's view: bypassing each check

| Red flag defenders look for | How an attacker avoids it | What still catches it |
|---|---|---|
| SPF / DKIM fail | Send from a domain the attacker owns (as in Sample 1). Both pass easily. | DMARC alignment: the passing domain must match the visible `From`. |
| `From` domain mismatch | Register a lookalike domain (`micros0ft-billing.com`) and give it valid SPF, DKIM and DMARC. Everything aligns. | Domain age (registered days ago), lookalike detection, users reading the full address. |
| Suspicious link domain | Host the page on trusted platforms: Google Cloud Storage (Sample 1), SharePoint, Google Docs, Dropbox. | Path-level URL scanning, sandbox detonation of the landing page, blocking unknown public buckets. |
| Any phishing link at all | Callback phishing (TOAD): no link, just a phone number to call. Or a QR code the user scans with an unmanaged phone. | User training ("call the number you already know, not the one in the email"), QR-code scanning at the gateway. |
| Brand-impersonation detection | Use no brand at all ("Storage", "Cloud Services"), as in Sample 1. | Intent-based content analysis: payment request + urgency + unknown sender. |
| Content filters scoring phishing words | Hash-busting: hidden junk text, HTML comments, random tags, invisible divs. | Rendering-based analysis (score what the user actually sees), detecting hidden-text tricks. |
| MFA protects stolen passwords | Adversary-in-the-middle kits (e.g. Evilginx) proxy the real login page and steal the session cookie after MFA. | Phishing-resistant MFA (FIDO2 / passkeys), which is bound to the real domain. |
| Sender reputation | Send from a compromised real account (thread hijacking). SPF, DKIM and DMARC all pass because the email really is from that account. | Out-of-band verification for any payment or credential request, anomaly detection on sending behaviour. |

## Conclusion

Five emails were analysed: four copies of one cloud-storage billing phishing campaign received in two inboxes over three weeks, and one legitimate Google security alert as a control.

1. **"Pass" is not "safe".** The phishing email passed both SPF and DKIM, for the attacker's own domain. Only DMARC ties those results to the visible sender, and the attacker avoided it by using a From domain that does not exist. The control email differs on exactly that point: DMARC passed and aligned with the sender. Checking alignment, not just the word "pass", separates the two.
2. **The attacker's infrastructure is chosen to borrow trust.** The phishing page sits on `storage.googleapis.com`, so URL reputation sees Google. The display name is the victim's own username, so the reader sees "their" account. No brand is named, so brand-impersonation filters have nothing to match.
3. **Filters are attacked as deliberately as people.** Forged headers ("Trusted Sender"), invalid MIME encodings, hidden junk text and a fresh fake domain on every send are all aimed at automated defences, not at the human reader.
4. **Campaigns repeat.** One inbox received the same lure three times in 15 days. Detection based on the template (subject, address pattern, display name equal to the recipient's username) catches every copy; blocking individual domains catches none.

For a non-technical employee, the checklist reduces all of this to a few questions any user can answer: does the full address make sense, is it asking for payment or a login, is it pushing urgency, and does the link go where it claims. For the security team, the decision tree starts where this analysis did: does the visible sender pass DMARC alignment?
