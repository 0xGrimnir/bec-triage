# BecTriage and BecCollect

Collection and offline triage for Microsoft 365 business email compromise (BEC), as two PowerShell 7 modules:

- **BecCollect** gathers the evidence read-only (Entra ID and Exchange Online logs and configuration) into one folder, with every file hashed into a manifest. See [docs/collector.md](docs/collector.md).
- **BecTriage** analyses that folder: findings, scored accounts, posture gaps and a response plan per account.
- **MCP server** (part of BecTriage) lets an AI assistant such as Claude investigate cases through read-only tools, with optional pseudonymisation of addresses, IPs and names. See [docs/mcp.md](docs/mcp.md).

```powershell
Connect-BecTenant -TenantId contoso.onmicrosoft.com
Invoke-BecCollection -UserPrincipalName dana@contoso.com -StartDate (Get-Date).AddDays(-30) -OutputPath .\INC-1042
Invoke-BecTriage .\INC-1042 -OutputPath .\INC-1042-report
```

## BecTriage

Point it at the evidence you collected: the Unified Audit Log, Entra ID sign-in and directory audit logs, message trace, and configuration snapshots. It returns a ranked list of accounts with a response plan for each, every indicator with the evidence behind it, tenant posture gaps, and a merged timeline, all in one HTML file you can open anywhere.

It reads [Microsoft-Extractor-Suite](https://github.com/invictus-ir/Microsoft-Extractor-Suite) output as is, as well as hand exports from the Purview and Entra portals. Files are identified by their content, so folder layout and names don't matter.

- **Correlation is the core.** Sign-in anomalies and Identity Protection detections flag IPs and open time windows. Mailbox, OAuth, MFA, directory and outbound-mail activity tied to those IPs or windows is escalated. One inbox rule on its own is a lead. The same rule, created from a replayed session's IP twenty minutes after a risky sign-in, is part of the attack.
- **Events and state together.** The audit log shows what happened during the window. The snapshots show what is still in place, such as a forwarding rule created months earlier, a consent grant nobody revoked, or a mailbox with audit bypass turned on.
- **Says what it couldn't see.** The Coverage tab lists which detections ran, which were partial and why: no non-interactive sign-ins, no `MailItemsAccessed`, lossy exports, or logs that don't overlap in time.
- **Safe with evidence.** Inputs are read-only and their SHA-256 hashes appear in the report. It makes no network calls. Attacker-controlled text such as rule names and subjects is rendered as plain text, never as HTML.

![Overview](docs/report-overview.png)

> **Status: v0.2, early.** The detections are heuristics tuned against synthetic data and public BEC tradecraft. Treat findings as leads for an analyst to verify, not conclusions. v0.1 was a Python prototype; it is preserved on the `python-prototype` branch.

## Requirements

PowerShell 7.2 or later on Windows, Linux or macOS. BecTriage needs nothing else and makes no network calls. BecCollect needs `Microsoft.Graph.Authentication` and `ExchangeOnlineManagement`.

## Quick start

```powershell
git clone https://github.com/0xGrimnir/bec-triage
Import-Module ./bec-triage/BecTriage/BecTriage.psd1

Invoke-BecTriage ./bec-triage/samples -OutputPath ./demo -Case 'Demo (synthetic data)'
# open ./demo/report.html
```

`samples/` holds a fictional tenant (`harborline.example`) in Extractor-Suite's folder layout. It contains an adversary-in-the-middle BEC with OAuth persistence, inbox rules, forwarding, a phishing burst and fraudulent payment emails. It also has an MFA-fatigue attempt, a password spray that lands on an MFA-excluded service account, an old forwarding rule on a shared mailbox, and benign activity that should stay quiet. All IP addresses are from the RFC 5737 documentation ranges. `samples/make_samples.py` regenerates the data and is only used during development.

On a real case:

```powershell
Invoke-BecTriage -Path .\Output -OutputPath .\INC-1042 -Case 'INC-1042 Contoso AP' `
    -HomeCountry US -TenantDomain contoso.com, contoso.onmicrosoft.com -IocFile .\bad-ips.txt
```

The command returns a summary object (report path, counts, accounts with score and verdict). Use `-PassThru` to get the full report object instead.

```powershell
Import-BecEvidence .\Output | Select-Object -ExpandProperty Inputs   # what was recognised, record counts, hashes
Get-BecTriageRule                                                     # the detection catalogue
```

## Inputs

| Source | Microsoft-Extractor-Suite output | Hand export |
|---|---|---|
| Unified Audit Log | `Get-UAL` (CSV, JSON, JSONL, SOF-ELK), `Get-UALGraph`, `Get-AdminAuditLog`, `Get-MailboxAuditLog` | Purview **Audit** export; `Search-UnifiedAuditLog \| Export-Csv` |
| Entra sign-ins | `Get-GraphEntraSignInLogs` | Entra **Sign-in logs** download (CSV or JSON), interactive and non-interactive |
| Entra directory audit | `Get-GraphEntraAuditLogs` | Graph `auditLogs/directoryAudits` JSON |
| Message trace | `Get-MessageTraceLog` | `Get-MessageTraceV2 \| Export-Csv` |
| Inbox rules | `Get-MailboxRules`, `Get-MailboxRulesGraph` | `Get-InboxRule \| Export-Csv` |
| Transport rules | `Get-TransportRules` | `Get-TransportRule \| Export-Csv` |
| OAuth grants | `Get-OAuthPermissionsGraph` | |
| MFA status | `Get-MFA` | |
| Risky users / risk detections | `Get-RiskyUsers`, `Get-RiskyDetections` | |
| Conditional Access | `Get-ConditionalAccessPolicies` | |
| Mailbox permissions / audit status | `Get-MailboxPermissions`, `Get-MailboxAuditStatus` | |
| Users, roles, devices | `Get-Users`, `Get-AdminUsers`, `Get-Roles`, `Get-Devices` | |
| Mailbox forwarding | | BecCollect `MailboxConfig` |
| Security alerts | `Get-SecurityAlerts` | |

Things worth knowing about the inputs:
- Extractor-Suite's JSON output appends one JSON array per page, so its files aren't single valid JSON documents. BecTriage reads them as they are.
- **Avoid `Get-UAL -AuditDataOnly -Output CSV`.** `Export-Csv` flattens the nested fields to `System.Object[]`, which loses rule parameters, consent scopes and MFA detail. BecTriage warns when it sees that format.
- When no sign-in export is loaded, sign-ins are rebuilt from the audit log's `UserLoggedIn` records. Those have no location, ASN or risk data, and the Coverage tab says so.
- Overlapping exports are de-duplicated. Directory changes that appear in both the audit log and the Entra audit export are counted once.

[docs/input-formats.md](docs/input-formats.md) lists every recognised format, column by column. Works with Microsoft-Extractor-Suite v4.1.0 output.

## What it detects

**Indicators** are scored against accounts:

| Rule | Detects | ATT&CK |
|---|---|---|
| `SI-SESSION` | One session ID used from more than one country (AiTM / cookie replay) | T1550.004, T1557 |
| `SI-RISK` | Entra ID risk level or risk events on a successful sign-in | T1078.004 |
| `SI-TRAVEL` | Impossible travel (coordinates when present, otherwise a country change within 2 h) | T1078.004 |
| `SI-RARE-COUNTRY` | Success from a country outside `-HomeCountry` that appears on <30% of the account's active days. Downgraded on a known compliant device. | T1078.004 |
| `SI-HOSTING` | Success from a hosting/VPS ASN (extend with `-HostingAsn`) | T1078.004 |
| `SI-UNUSUAL-UA` | Success with a scripted (python-requests, axios, Go, curl…) or obsolete (MSIE, Windows 7) user agent | T1078.004 |
| `SI-LEGACY` | Legacy-protocol success. Low when routine from the usual address, high from a new or flagged one. | T1078.004 |
| `SI-SPRAY` / `SI-BRUTE` / `SI-SPRAY-SUCCESS` | Password spray, password guessing, and any success from those IPs | T1110 |
| `SI-MFA-FATIGUE` | ≥3 denied MFA prompts within 60 min. The password is known; critical if a success follows. | T1621 |
| `SI-IOC` | Success from an address in `-IocFile` | |
| `ID-RISK-DETECTION` / `ID-RISKY-USER` | Identity Protection detections, and accounts still at risk when collected | T1078.004 |
| `MBX-INBOX-RULE` | Rules scored on hiding folders, delete, mark-as-read, external forward, payment/security keywords, meaningless names and sender targeting. Covers audit events (`New-`/`Set-InboxRule`, `UpdateInboxRules`) and the rules snapshot. | T1564.008, T1114.003 |
| `MBX-FORWARDING` | `Set-Mailbox` forwarding (critical when external) | T1114.003 |
| `MBX-TRANSPORT` | Transport rules that BCC, redirect or add recipients, or set SCL -1 | T1114.003 |
| `MBX-DELEGATION` | FullAccess / SendAs / SendOnBehalf grants; Default or Anonymous rights on the Inbox | T1098.002 |
| `MBX-SEARCH` | `SearchQueryPerformed` for invoice, wire, bank and similar terms | T1114.002 |
| `MBX-MASS-DELETE` | ≥25 items deleted within 60 min | T1070.008 |
| `MBX-FLAGGED-IP` | Everything the attacker's IPs did in the mailbox and files | T1114.002, T1534 |
| `MAIL-BURST` | One sender reaching ≥30 recipients within 60 min (phishing from a compromised mailbox) | T1534, T1566 |
| `MAIL-FRAUD-RCPT` | External recipients of mail sent inside suspicious windows. Subjects matching attacker-sent mail are confirmed, and replies are listed. | T1534 |
| `ID-CONSENT` | OAuth consent events and live delegated grants. High for mail scopes, critical for apps reported in BEC intrusions (`-AbusedApp` extends the list). | T1528 |
| `ID-MFA-CHANGE` | Security info registered, changed or deleted | T1556.006 |
| `ID-ROLE` / `ID-APP-CREDS` | Directory role assignment; secrets or certificates added to an app | T1098.003 / .001 |
| `ID-CA-CHANGE` | Conditional Access policy added, changed or deleted (weakening raises severity) | T1556.009 |
| `ID-FEDERATION` | Domain authentication or federation changed | T1484.002 |
| `ID-USER-CREATED` | Accounts created during the investigated period | T1136.003 |
| `SP-ANON-LINK` | Anyone-links created from a flagged IP or inside a suspicious window | |
| `EXT-ALERT` | Microsoft security alerts naming the account | |

**Posture** findings cover tenant configuration and are not scored: no MFA registered, legacy authentication not blocked, accounts excluded from Conditional Access, mailbox auditing off or bypassed, applications with tenant-wide mail permissions, and devices registered during the period.

**Correlation.** Any sign-in finding of medium severity or higher, and any medium or high risk detection, flags its IP and opens a 24-hour window (`-WindowHours`). Every later successful sign-in from a flagged IP opens a new window, so day-two activity is tied to the attacker's return. Audit and directory findings on a flagged IP or inside a window go up one severity level and record why.

**Scoring.** Each finding adds points: critical 40, high 25, medium 12, low 5, info 0, capped at 100. A score of 60 or more is *Likely compromised*, 25 or more is *Suspicious*, and anything above 0 is *Review*. Thresholds, keyword lists, hosting ASNs and the abused-app list are all in `BecTriage/Data/Reference.psd1`.

**Response plan.** Each account gets ordered steps with copyable PowerShell: revoke sessions, revoke OAuth grants, review MFA methods, remove rules and forwarding, warn fraud recipients, recover deleted items, check the mailboxes the account could open. Each step accounts for what the snapshots show: whether the password was already changed, whether a rule was already removed, and whether a grant is still live.

![Accounts](docs/report-accounts.png)

## Output

| File | Contents |
|---|---|
| `report.html` | Self-contained report with Overview, Findings, Accounts, Posture, Timeline, IP addresses and Coverage tabs. Light and dark themes; prints to PDF. |
| `findings.json` | Findings, per-account verdicts and response plans, run metadata |
| `findings.csv` | One row per finding, for tickets and spreadsheets |
| `timeline.csv` | Every event across all sources, with flagged rows and linked finding IDs |

## Performance

About 1,200 records a second in testing (33,500 audit and sign-in records in 27 s). A typical BEC case, a few mailboxes over 90 days, finishes in well under a minute. A whole-tenant UAL pull of a million records would take roughly 15 minutes. Most of the time goes to JSON parsing; filter your collection to the accounts and dates under investigation where you can.

## Limitations

- Heuristics, not verdicts. Expect false positives from travel and corporate VPN egress. Expect misses from attackers using residential proxies near the victim.
- Visibility depends on licensing and settings. `MailItemsAccessed` and `SearchQueryPerformed` need Audit Premium or Microsoft's expanded logging. Entra keeps sign-ins for 30 days (P1/P2) or 7 days (free).
- Conditional Access exports without grant controls can't show whether a policy actually blocks, so the legacy-authentication check asks the analyst to confirm.
- Location, ASN and risk come from Entra's own enrichment. The module does no IP lookups.
- Timestamps without a time zone are treated as UTC.
- The hosting-ASN and abused-app lists are starting points. Check them against your own threat intel.

## AI assistant (MCP)

```powershell
pwsh -NoProfile -File ./mcp/bectriage-mcp.ps1 -CaseRoot D:\Cases -Redact
```

Add that command to Claude Desktop, Claude Code or another MCP client. The assistant can then list cases, read findings and response plans, query the timeline, sign-ins, raw audit records and message trace, and check each claim against the evidence. [docs/mcp.md](docs/mcp.md) covers configuration, the tools, and what `-Redact` does and doesn't cover.

## Roadmap

- Audit log collection through the Graph audit search API as an alternative to `Search-UnifiedAuditLog`
- Multi-tenant collection runs for MSSPs (one app registration per client, one command)
- An investigation agent built on the MCP tools that pivots across accounts and proposes follow-up collection
- Message-level exposure listing from `MailItemsAccessed`, for notification decisions
- Allowlists for known VPN egress and travel
- More rules: `Set-CASMailbox` protocol changes, junk-mail trusted senders, device registration correlated to sign-ins, OWA policy changes
- KQL hunting queries generated per finding
- PowerShell Gallery release

## Tests

```powershell
Install-Module Pester -MinimumVersion 5.5 -Scope CurrentUser
Invoke-Pester ./tests
```

The MCP server is tested as a running process driven over stdio: protocol handshake, every tool, error codes, and redaction including pseudonyms passed back as arguments.

BecCollect is tested against a fake tenant (`tests/FakeTenant.ps1`) built from the sample data: paging, audit-search sessions, failure isolation, read-only calls, hash verification, and a collect-then-analyse run that must reach the same verdicts.

The tests cover the sample scenario end to end, every input path (Purview CSV, Extractor-Suite CSV, concatenated JSON, JSONL, portal CSV sign-ins, the UAL-logon fallback, lossy AuditData-only CSV), de-duplication, time filters, and HTML escaping of hostile content. GitHub Actions runs them on Windows and Linux.

## Citing

If you use BecTriage in research, reports or publications, please cite it. GitHub's **Cite this repository** button (from [CITATION.cff](CITATION.cff)) gives APA and BibTeX:

```bibtex
@software{jones_bectriage_2026,
  author  = {Jones, Tyler Lee},
  title   = {BecTriage and BecCollect: collection and offline triage of Microsoft 365 business email compromise},
  year    = {2026},
  version = {0.3.0},
  url     = {https://github.com/0xGrimnir/bec-triage}
}
```

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). You may use, modify and redistribute the software, including commercially; redistributed and modified versions must keep the attribution in NOTICE crediting the original software and its author, Tyler Lee Jones.

Not affiliated with Microsoft or Invictus Incident Response. Use only on data you are authorised to investigate.
