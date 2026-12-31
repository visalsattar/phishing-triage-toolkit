# Phishing Triage Toolkit

Analysis of real phishing and legitimate emails, with a non-expert triage checklist, a decision tree, and how attackers bypass each check. Built as Project 3 of the DecodeLabs Cybersecurity internship.

## What it is

A worked phishing triage of emails from my own inboxes, done from the raw message source rather than the rendered email. It produces two things: a one-page checklist an employee with no security background can use in under two minutes, and a decision tree a SOC analyst can follow to reach Safe / Suspicious / Malicious with a defined action for each.

## Samples and how I got them

All samples came from Gmail accounts I control. Each was saved with "Show original" → "Download original" (or printed from Gmail where only the rendered view was kept) and read as plain text. No links were clicked, no attachments opened, and no remote images loaded. Account names and email addresses are redacted as Inbox A / B / C.

| # | Type | Source | Verdict |
|---|---|---|---|
| 1 | Fake cloud-storage billing alert ("Failure Notice"), full headers | Inbox A, Spam | Malicious |
| 1b | Same campaign, 3 more copies (12, 25, 27 Oct) | Inbox B, Spam | Malicious (correlated to #1) |
| 2 | Google "Security alert" (legitimate control) | Inbox C, Inbox | Safe |

## Findings summary

- **SPF and DKIM passed on the phishing email**, but only for the attacker's own domain (`jardinfrais.my[.]id`). The visible From domain (`qxpwe[.]gwv`) uses a TLD that does not exist, so DMARC had nothing to check. The legitimate control passed DMARC, aligned with its From domain under a reject policy. Alignment, not the word "pass", is what separated them.
- **The phishing link points to `storage.googleapis.com`**, a Google domain, so URL-reputation filters see a trusted host.
- **The sender forged trust signals inside the headers** (`X-Google-Sender-Delegation: Trusted Sender`, a fake `Received` line) and padded the body with hidden junk text to defeat content filters.
- **The campaign rotates a fake domain on every send** (`.gwv`, `.yzk`, `.asb`, `.tyt`) and used each victim's own username as the display name. Blocking by domain misses every new copy; blocking by template catches all of them.

Full analysis: [report.md](report.md)

## Triage checklist and decision tree

- Checklist for employees: [checklist.md](checklist.md)
- Decision tree (source: [decision-tree.mmd](decision-tree.mmd)):

```mermaid
flowchart TD
    A[Incoming suspicious email] --> Q1{Does the From domain exist<br/>and pass DMARC, aligned<br/>with SPF or DKIM?}
    Q1 -->|No| Q2{Does it ask for credentials,<br/>payment, a call-back or a download,<br/>or link to an unknown page?}
    Q1 -->|Yes| Q3{Any red flag anyway?<br/>Unexpected request, urgency,<br/>lookalike or new domain,<br/>link to an unrelated domain}
    Q2 -->|Yes| M[Malicious]
    Q2 -->|No| S[Suspicious]
    Q3 -->|Yes| Q4{Does the link or attachment<br/>flag in a sandbox or threat intel?}
    Q3 -->|No| OK[Safe]
    Q4 -->|Yes| M
    Q4 -->|No / can't check| S
    OK --> C[Close]
    S --> W[Warn user and verify out-of-band]
    M --> B[Block domain/URL, purge from all inboxes, escalate]
```

## How attackers bypass these checks

Every check in the checklist has a known bypass. The main ones, with what still catches them (full table in [report.md](report.md#attackers-view-bypassing-each-check)):

| Defender check | Attacker bypass | What still catches it |
|---|---|---|
| SPF / DKIM must pass | Send from a domain you own; both pass | DMARC alignment with the visible From |
| Suspicious link domain | Host the page on Google Cloud, SharePoint, Dropbox | Path-level URL scanning, landing-page sandboxing |
| Any link at all | Callback phishing (phone number only) or QR codes | Training: use known numbers; QR scanning at the gateway |
| MFA stops stolen passwords | Adversary-in-the-middle kits steal the session after MFA | Phishing-resistant MFA (FIDO2 / passkeys) |
| Sender reputation | Send from a compromised real account | Out-of-band verification of payment and credential requests |

## Security choices

- **Raw source only:** the first phishing email and the Google control were read as plain text in VS Code, not rendered, so tracking pixels and scripts never loaded. The three extra campaign copies were only available as Gmail prints.
- **No clicks, no scans that leak identity:** link targets were extracted from the HTML source. Per-victim tracking parameters (`uid`, `vid`, `cid`) were identified and removed before any URL appears in the report.
- **Defanged indicators:** all malicious domains and URLs are written as `hxxps://example[.]com` so they can't be clicked by accident.
- **Redaction:** real names and addresses replaced with Inbox A / B / C. Unredacted originals stay in `samples/raw/`, which is gitignored.

## Known limits

- Small sample: one phishing campaign plus one control. It does not cover attachment-based malware, callback (TOAD) or QR-code phishing, BEC from compromised accounts, or lookalike domains with valid DMARC.
- The phishing landing page was not visited or detonated, so what it collects (card details vs credentials) is inferred from the email, not observed.
- Three of the campaign copies were only available as rendered prints, so their headers and links were not checked.
- The checklist depends on users actually checking. It does not replace gateway filtering or phishing-resistant MFA.
