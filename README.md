# bec-triage

Offline triage for Microsoft 365 business email compromise (BEC).

You give it the Unified Audit Log and Entra ID sign-in exports you already pull during a BEC case. It returns a ranked list of accounts, every indicator it found with the evidence behind it, a merged timeline, and the containment steps for each account, all in a single HTML file you can open anywhere.

- **One file, no installs.** Python 3.9+ standard library only. No network calls, no telemetry, nothing to `pip install` on a jump box.
- **Correlation is the core.** Sign-in anomalies flag IPs and open time windows. Mailbox, OAuth and MFA activity tied to those IPs or windows is escalated. One inbox rule on its own is a lead. The same rule created from a replayed session's IP twenty minutes after a risky sign-in is a story.
- **Honest about gaps.** The Coverage tab shows which detections could run on the data you gave it, and why some could not. Common reasons are a missing non-interactive sign-in export, no `MailItemsAccessed` records, and audit and sign-in exports that don't overlap in time.
- **Evidence-friendly.** Inputs are read-only and hashed (SHA-256) in the report. Every finding links back to the raw records. Attacker-controlled strings such as rule names and subjects are rendered as text, never as HTML.

![Overview](docs/report-overview.png)

> **Status: v0.1, early.** The detections are heuristics tuned against synthetic data and public BEC tradecraft. Treat findings as leads for an analyst to verify, not conclusions.

## Quick start

```bash
python3 bec_triage.py samples -o demo-report --case "Demo (synthetic data)"
# open demo-report/report.html
```

The `samples/` folder holds a fictional tenant (`harborline.example`) with an adversary-in-the-middle BEC, an MFA-fatigue attempt, a password spray that lands on a service account, and benign activity that should stay quiet. Every IP address is from the RFC 5737 documentation ranges. `samples/make_samples.py` regenerates the dataset.

On a real case:

```bash
python3 bec_triage.py ./evidence -o ./INC-1042-report \
    --case "INC-1042 Contoso AP" --home-country US --tenant-domain contoso.com \
    --ioc-ips known_bad_ips.txt
```

Pass files or folders. Each file is identified from its contents, so names don't matter, except that "NonInteractive" in a sign-in file name marks those rows as non-interactive when the export has no such column.

## Getting the data

| Source | How | Notes |
|---|---|---|
| Unified Audit Log | Purview portal → **Audit** → search → **Export** (CSV) | The `AuditData` column is parsed. Older `UserIds` / `Operations` headers work too. |
| Unified Audit Log | `Search-UnifiedAuditLog` → `Export-Csv` | Times are taken from `AuditData.CreationTime` (UTC), not the localised `CreationDate`. |
| Unified Audit Log | JSON / JSONL from collection tools such as Microsoft-Extractor-Suite | Arrays of AuditData objects, or records with an `AuditData` field (string or object). |
| Entra sign-ins | Entra admin center → **Sign-in logs** → **Download** (CSV or JSON) | Download **both** user (interactive) and non-interactive sign-ins. Token replay mostly shows up in non-interactive. |
| Entra sign-ins | Graph `auditLogs/signIns` JSON | `value` wrappers and JSONL are handled. The beta schema adds `sessionId`, ASN and user agent. |

A minimal PowerShell pull for one mailbox:

```powershell
Connect-ExchangeOnline
$sid = [guid]::NewGuid().ToString(); $all = @()
do {
  $batch = Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-90) -EndDate (Get-Date) `
           -UserIds victim@contoso.com -SessionId $sid -SessionCommand ReturnLargeSet -ResultSize 5000
  $all += $batch
} while ($batch.Count -gt 0)
$all | Export-Csv ual.csv -NoTypeInformation -Encoding UTF8
```

If no sign-in export is loaded, `UserLoggedIn` / `UserLoginFailed` records from the audit log are used instead. These have no location, ASN or risk data, so geography-based checks do not run, and the report says so. Overlapping exports are de-duplicated by record ID.

## What it detects

| Rule | Detects | ATT&CK |
|---|---|---|
| `SI-SESSION` | One session ID used from more than one country (AiTM / cookie replay) | T1550.004, T1557 |
| `SI-RISK` | Entra ID risk level or risk events on a successful sign-in | T1078.004 |
| `SI-TRAVEL` | Impossible travel between successful sign-ins (coordinates when present, otherwise a country change within 2 h) | T1078.004 |
| `SI-RARE-COUNTRY` | Success from a country outside `--home-country` that appears on <30% of the account's active days. Downgraded when the device is a known compliant one. | T1078.004 |
| `SI-HOSTING` | Success from a hosting/VPS ASN (DigitalOcean, OVH, M247, Contabo and others; extend with `--hosting-asn`) | T1078.004 |
| `SI-UNUSUAL-UA` | Success with a scripted (python-requests, axios, Go, curl and others) or obsolete (MSIE, Windows 7) user agent | T1078.004 |
| `SI-LEGACY` | Legacy-protocol success. Low when routine from the account's usual address, high from a new or flagged one. | T1078.004 |
| `SI-SPRAY` / `SI-BRUTE` | ≥5 accounts failing from one IP within 60 min / ≥10 failures on one account within 30 min | T1110.003 / .001 |
| `SI-SPRAY-SUCCESS` | Any success from a spraying or guessing IP | T1110 |
| `SI-MFA-FATIGUE` | ≥3 denied MFA prompts within 60 min. Critical if a success from the same IP follows. | T1621 |
| `SI-IOC` | Success from an address in `--ioc-ips` | |
| `MBX-INBOX-RULE` | Rules scored on hiding folders (RSS, Conversation History, Archive and others), delete, mark-as-read, external forward, payment/security keywords, meaningless names and sender targeting. Covers `New-`/`Set-InboxRule` and Outlook's `UpdateInboxRules`. | T1564.008, T1114.003 |
| `MBX-FORWARDING` | `Set-Mailbox` forwarding (critical when external) | T1114.003 |
| `MBX-TRANSPORT` | Transport rules that BCC, redirect or add recipients | T1114.003 |
| `MBX-DELEGATION` | FullAccess / SendAs / SendOnBehalf grants; Default or Anonymous rights on folders | T1098.002 |
| `MBX-SEARCH` | `SearchQueryPerformed` for invoice, wire, bank and similar terms | T1114.002 |
| `MBX-MASS-DELETE` | ≥25 items deleted within 60 min | T1070.008 |
| `MBX-FLAGGED-IP` | Everything the attacker's IPs did in the mailbox and files: items read, messages sent, files touched | T1114.002, T1534 |
| `ID-CONSENT` | OAuth consent. High for mail scopes, critical for apps reported in BEC intrusions (starter list; extend with `--abused-app`). | T1528 |
| `ID-MFA-CHANGE` | Security info registered, changed or deleted | T1556.006 |
| `ID-ROLE` / `ID-APP-CREDS` | Directory role assignment; secrets or certificates added to an app | T1098.003 / .001 |
| `SP-ANON-LINK` | Anyone-links created from a flagged IP or inside a suspicious window (phishing lures hosted in the victim's OneDrive) | |
| `MBX-RULE-REMOVED` | Rule removal or disable (informational: remediation or attacker cleanup) | |

**Correlation.** Any sign-in finding of medium severity or higher flags its IP and opens a 24-hour window (`--window-hours`). Every later successful sign-in from a flagged IP opens a new window too, so activity on day two is tied to the attacker's return rather than to the first alert. Audit-log findings that fall on a flagged IP or inside a window go up one severity level and record why.

**Scoring.** Each finding adds points: critical 40, high 25, medium 12, low 5, info 0, capped at 100. A score of 60 or more is *Likely compromised*, 25 or more is *Suspicious*, and anything above 0 is *Review*. Password-spray findings belong to the source IP, not to the accounts targeted, so they don't inflate scores.

## Output

| File | Contents |
|---|---|
| `report.html` | Self-contained report with Overview, Findings, Accounts (verdict, suggested response with copyable PowerShell, sign-in profile), Timeline, IP addresses and Coverage tabs. Prints cleanly to PDF. Light and dark themes. |
| `findings.json` | Findings, per-account verdicts and actions, run metadata |
| `findings.csv` | One row per finding, for tickets and spreadsheets |
| `timeline.csv` | Every event, with flagged rows and linked finding IDs |

![Accounts](docs/report-accounts.png)

## Options

```
--case NAME            case title on the report
--home-country CC      repeatable; default US
--tenant-domain DOM    repeatable; otherwise inferred from the data (shown in Coverage)
--ioc-ips FILE         one IP per line, # comments allowed
--hosting-asn N=Name   extra hosting ASN, repeatable
--abused-app NAME      extra OAuth app name to treat as known-abused, repeatable
--since / --until      UTC date or date-time bounds
--window-hours N       correlation window after a suspicious sign-in (default 24)
--no-html              JSON/CSV only
```

Detection thresholds live in the `DEFAULTS` block at the top of `bec_triage.py`.

## Limitations

- Heuristics, not verdicts. Expect false positives from travel, corporate VPN egress in other countries, and users who really do file mail into Archive. Expect misses from attackers who use residential proxies in the victim's own city.
- Visibility depends on licensing and settings. `MailItemsAccessed` and `SearchQueryPerformed` need Audit Premium or Microsoft's expanded logging. Entra keeps sign-ins for 30 days (P1/P2) or 7 days (free).
- Location, ASN and risk come from Entra's own enrichment. The tool does no IP lookups of its own.
- Timestamps without a time zone are treated as UTC.
- The hosting-ASN and abused-app lists are starting points. Check them against your own threat intel.

## Roadmap

- Live collection through Microsoft Graph and Exchange Online (app-only, read-only) alongside the offline path
- Message trace ingest, to list the external recipients of fraudulent mail
- Message-level exposure listing from `MailItemsAccessed`, for notification decisions
- Allowlists for known VPN egress and travel, plus a config file
- More rules: `Set-CASMailbox` protocol changes, junk-mail trusted senders, device registration, OWA policy changes
- Hunting-query export (KQL) for each finding

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The tests cover the sample scenario end to end, portal CSV and Graph JSON sign-ins, UAL CSV, JSON and JSONL, the UAL-only fallback, de-duplication, time filters, and HTML escaping of hostile content.

## License

MIT. See [LICENSE](LICENSE). This project is not affiliated with Microsoft. Use it only on data you are authorised to investigate.
