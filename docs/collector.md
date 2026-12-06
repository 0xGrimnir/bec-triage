# BecCollect: collection guide

BecCollect gathers read-only evidence for a Microsoft 365 BEC investigation into one folder that BecTriage analyses directly. It only uses Microsoft Graph GET requests and Exchange Online `Get-*` / `Search-*` cmdlets, so nothing in the tenant is changed.

## Install

```powershell
Install-Module Microsoft.Graph.Authentication, ExchangeOnlineManagement -Scope CurrentUser
Import-Module ./BecCollect/BecCollect.psd1
```

Only the Graph authentication module is needed, not the full Graph SDK. Requests go through `Invoke-MgGraphRequest`.

## Connect

**Interactive (analyst account):**

```powershell
Connect-BecTenant -TenantId contoso.onmicrosoft.com            # browser sign-in
Connect-BecTenant -TenantId contoso.onmicrosoft.com -UseDeviceCode
```

The account needs the Entra **Global Reader** role plus audit log search rights: the Purview **Audit Reader** role, or the Exchange **View-Only Audit Logs** role. On first use, consent to the delegated Graph scopes listed below.

**App-only (certificate):** this suits collecting repeatedly across client tenants, and it is what you would run unattended.

1. Register an application in the tenant and upload a certificate. Client secrets are deliberately not supported.
2. Grant these **application** permissions on Microsoft Graph and give admin consent: `AuditLog.Read.All`, `Directory.Read.All`, `IdentityRiskEvent.Read.All`, `IdentityRiskyUser.Read.All`, `Policy.Read.All`, `UserAuthenticationMethod.Read.All`, `SecurityAlert.Read.All`, `Application.Read.All`, `RoleManagement.Read.Directory`.
3. On **Office 365 Exchange Online**, grant `Exchange.ManageAsApp` and assign the app an Entra role that can read Exchange configuration and search the audit log.
4. Connect:

```powershell
Connect-BecTenant -TenantId contoso.onmicrosoft.com -AppId <app id> -CertificateThumbprint <thumbprint> -Organization contoso.onmicrosoft.com
```

Role names and the permissions behind them change over time. Before a real case, run `Test-BecCollectorAccess`: it makes one minimal read per source and reports **OK**, **Denied** or the error, without collecting anything.

## Collect

```powershell
Invoke-BecCollection -UserPrincipalName dana@contoso.com, ap@contoso.com `
    -StartDate (Get-Date).AddDays(-30) -OutputPath .\INC-1042 -Case 'INC-1042 Contoso AP'

Invoke-BecTriage .\INC-1042 -OutputPath .\INC-1042-report -Case 'INC-1042 Contoso AP'
```

| Source | What is collected | Scope |
|---|---|---|
| `SignIns` | Interactive and non-interactive sign-ins (Graph beta, which adds session ID, ASN and user agent) | The accounts, plus tenant-wide password and MFA failures so sprays and fatigue runs are visible |
| `DirectoryAudit` | Entra directory audit log | Tenant-wide |
| `RiskDetections`, `RiskyUsers` | Identity Protection | Tenant-wide |
| `Domains` | The tenant's domains. BecTriage uses the verified ones to tell internal addresses from external. | Tenant-wide |
| `Users`, `AdminRoles`, `MFA`, `Devices` | Directory state: password-change dates, role members, MFA registration, registered devices | Tenant-wide |
| `OAuth` | Delegated grants, and application permissions held by third-party apps | Tenant-wide |
| `ConditionalAccess` | Policies, including grant controls | Tenant-wide |
| `Alerts` | Microsoft security alerts (alerts_v2) in the window | Tenant-wide |
| `AuditLog` | Unified Audit Log | The accounts, plus tenant-wide `ExchangeAdmin` records (admin changes to the accounts' mailboxes are logged under the admin's ID) |
| `InboxRules`, `MailboxPermissions` | Inbox rules; FullAccess, SendAs, SendOnBehalf and Inbox permissions | The accounts plus every shared mailbox (`-AllMailboxes` for all) |
| `MailboxConfig` | Forwarding and audit settings, audit bypass | Every mailbox |
| `TransportRules` | Transport rules | Tenant-wide |
| `MessageTrace` | Mail sent and received by the accounts | Last 90 days (service limit) |

Use `-Include` / `-Exclude` to choose sources, and `Get-BecCollectionSource` to list them. `-TenantWide` removes the account filter from sign-ins and the audit log. That can be very large.

**Service limits handled for you:**
- The audit log search is cut into one-day slices. Any slice that reaches the 50,000-record session cap is split and searched again.
- Each slice is checked against the number of records the search said it had. A slice that comes back short is searched again in a new session, up to three times. If records are still missing, the `AuditLog` source is marked `partial`, the note says how many, and `collection.log` lists the times to collect again. BecTriage repeats that note on its Coverage tab.
- Message trace runs in 10-day queries and pages back through results 5,000 rows at a time.
- Graph paging and throttling (429 / 503 with `Retry-After`) are retried.
- A source that fails is recorded and the rest carry on.

## Output and chain of custody

```
INC-1042/
  collection.json          manifest: tool version, case, window, accounts, operator, tenant, verified domains, per-source status, SHA-256 of every file
  collection.json.sha256   SHA-256 of the manifest itself
  collection.log           timestamped log of every step
  UnifiedAuditLog/UAL.jsonl
  EntraID/SignInLogs/*.jsonl, EntraID/AuditLogs/DirectoryAudits.jsonl, EntraID/**/*.csv
  Exchange/InboxRules.jsonl, Exchange/*.csv
  MessageTrace/<account>-MTL.jsonl
```

Logs are written as JSON lines, so nested fields survive. So are message trace and inbox rules, whose subjects and rule names are free text written by other people. The remaining snapshots are CSV. Each new collection needs an empty folder.

`Invoke-BecCollection` returns the manifest's SHA-256 as `ManifestSha256` and writes it to `collection.json.sha256`. **Record that value in your case notes when the collection finishes.** The file hashes show that nothing changed since the manifest was written; the value in your notes is what shows the manifest itself is the one written at collection.

When BecTriage reads a collection folder, it checks every file against `collection.json` and the manifest against `collection.json.sha256`. The report shows who collected the evidence, when, the manifest hash, and the result of the check. Files that changed, are missing, or sit in the folder without being in the manifest are called out. Keep report output out of the collection folder.

## Testing

`tests/FakeTenant.ps1` stands in for Graph and Exchange Online with data built from `samples/`. The tests collect from it, check paging, session handling, failure isolation and that only read operations are issued, then analyse the collected folder with BecTriage and check the verdicts.
