# Input formats

Formats BecTriage recognises, by content rather than file name. Works with Microsoft-Extractor-Suite v4.1.0 output and with hand exports.

## Unified Audit Log — `Get-UAL` (folder `UnifiedAuditLog`, files `UAL-<session>.<ext>`, merged `UAL-Combined.*`)

| `-Output` | Shape | Notes |
|---|---|---|
| CSV (default) | `Search-UnifiedAuditLog` objects: `RecordType, CreationDate, UserIds, Operations, AuditData (JSON string), ResultIndex, ResultCount, Identity, IsValid, ObjectState` | Same as a hand-run `Search-UnifiedAuditLog \| Export-Csv` |
| CSV + `-AuditDataOnly` | AuditData objects flattened by `Export-Csv` | **Lossy**: nested arrays (`Parameters`, `ModifiedProperties`, `ExtendedProperties`) become `System.Object[]`. Rules, consent and MFA detail are lost. Warn the user. |
| JSON | Each batch appended as its own JSON array (`[...]` `[...]` …), wrapper objects with `AuditData` as an object | File is **concatenated JSON documents**, not one valid document |
| JSON + `-AuditDataOnly` | AuditData JSON strings, one per line | JSONL in practice |
| JSONL | Wrapper objects, compressed, one per line; `AuditData` is a string | |
| SOF-ELK | AuditData objects, compressed, one per line | |

`Get-UALGraph` (Graph `security/auditLog/queries`): CSV columns `id, createdDateTime, auditLogRecordType, operation, organizationId, userType, userId, service, objectId, userPrincipalName, clientIp, administrativeUnits, auditData (JSON string)`; JSON/JSONL of `auditData` objects.

Purview portal export: `RecordId, CreationDate, RecordType, Operation, UserId, AuditData, AssociatedAdminUnits, AssociatedAdminUnitsNames`.

## Entra sign-ins — `Get-GraphEntraSignInLogs`

Graph **beta** `auditLogs/signIns`, filtered by `signInEventTypes` (interactiveUser, nonInteractiveUser, both, servicePrincipal, managedIdentity).
Files: `<date>-<eventType>-SignInLogs.json` in per-type folders; merged `SignInLogs-<eventType>-Combined.json`.
JSON output appends one array per page → **concatenated arrays**. SOF-ELK output is JSONL.
Beta records carry `signInEventTypes`, `isInteractive`, `sessionId`, `autonomousSystemNumber`, `userAgent`, `riskEventTypes_v2`.

Portal download (CSV): `Date (UTC), Request ID, User agent, Correlation ID, User ID, User, Username, …, IP address, Location ("City, State, CC"), Status, Sign-in error code, Failure reason, Client app, Device ID, Browser, Operating System, Compliant, Managed, Session ID, Autonomous system number, …`.

## Entra directory audit — `Get-GraphEntraAuditLogs`

Graph v1.0 `auditLogs/directoryAudits`; `<date>-AuditLogs.json` (concatenated arrays) or SOF-ELK JSONL.
Fields: `activityDateTime, activityDisplayName, category, result, resultReason, loggedByService, operationType, initiatedBy.user{userPrincipalName, ipAddress}, initiatedBy.app{displayName, servicePrincipalId}, targetResources[]{type, displayName, userPrincipalName, modifiedProperties[]{displayName, oldValue, newValue}}, additionalDetails[]{key, value}`.

## Snapshots (state at collection time)

| Collector | File | Columns |
|---|---|---|
| `Get-MailboxRules` | `InboxRules.csv` (postfix `MailboxRules`) | `UserName, RuleName, Enabled, Priority, RuleIdentity, StopProcessingRules, CopyToFolder, MoveToFolder, RedirectTo, ForwardTo, ForwardAsAttachmentTo, ApplyCategory, MarkImportance, MarkAsRead, DeleteMessage, SoftDeleteMessage, From, SubjectContainsWords, SubjectOrBodyContainsWords, BodyContainsWords, HasAttachment, Description, InError, ErrorType` (multi-values joined with `, `) |
| `Get-MailboxRulesGraph` | `MailboxRulesGraph` CSV | `UserPrincipalName, RuleName, Sequence, Enabled, ForwardTo, RedirectTo, ForwardAsAttachment, Delete, PermanentDelete, MoveToFolder, StopProcessingRules, MarkAsRead, From, SubjectContains, BodyContains, HasAttachments, IsImportant, RuleId` |
| `Get-TransportRules` | `TransportRules.csv` | `Name, Description, CreatedBy, WhenChanged (UTC), State, Priority, Mode` — actions only in the `Description` text |
| `Get-OAuthPermissionsGraph` | `OAuthPermissions` CSV | `PermissionType (Delegated/Application), AppId, ClientObjectId, AppDisplayName, ResourceObjectId, ResourceDisplayName, Permission, ConsentType, PrincipalObjectId, PrincipalDisplayName, Homepage, PublisherName, ReplyUrls, ExpiryTime, CreatedDateTime, AppOwnerOrganizationId, ApplicationStatus, …` (one row per scope) |
| `Get-MFA` | MFA CSV | `user, MFAstatus, email, fido2, app, password, phone, softwareoath, hellobusiness, temporaryAccessPass, certificateBasedAuthConfiguration, qrcodepin`; plus `userRegistrationDetails` export |
| `Get-RiskyUsers` | RiskyUsers CSV | `Id, IsDeleted, IsProcessing, RiskDetail, RiskLastUpdatedDateTime, RiskLevel, RiskState, UserDisplayName, UserPrincipalName, AdditionalProperties` |
| `Get-RiskyDetections` | RiskyDetections CSV | `Activity, ActivityDateTime, AdditionalInfo, CorrelationId, DetectedDateTime, IPAddress, Id, LastUpdatedDateTime, City, CountryOrRegion, State, RequestId, RiskDetail, RiskEventType, RiskLevel, RiskState, DetectionTimingType, Source, TokenIssuerType, UserDisplayName, UserId, UserPrincipalName, AdditionalProperties` |
| `Get-ConditionalAccessPolicies` | CA CSV | `DisplayName, Id, State, CreatedDateTime, ModifiedDateTime, Description, IncludeUsers, ExcludeUsers, IncludeGroups, ExcludeGroups, IncludeRoles, ExcludeRoles, IncludeApplications, ExcludeApplications, ClientAppTypes, IncludePlatforms, ExcludePlatforms, IncludeLocations, ExcludeLocations, UserRiskLevels, UserActions, SignInRiskLevels, ServicePrincipalRiskLevels, IncludeDeviceStates, ExcludeDeviceStates, DeviceFilter` |
| `Get-MailboxPermissions` | permissions CSV | `UserPrincipalName, DisplayName, RecipientTypeDetails, FullAccessUsers, FullAccessPermissions, SendAsUsers, SendAsPermissions, SendOnBehalfUsers, CalendarUsers, CalendarPermissions, InboxUsers, InboxPermissions, *Count` — users as `Display Name (smtp)` joined with `; ` |
| `Get-MailboxAuditStatus` | audit status CSV | `UserPrincipalName, DisplayName, RecipientTypeDetails, AuditEnabled, AuditBypassEnabled, DefaultAuditSet, OwnerAuditActions(+Count), DelegateAuditActions(+Count), AdminAuditActions(+Count), EffectiveAuditState` |
| `Get-Devices` | devices CSV | `CreatedDateTime, DeviceId, ObjectId, AccountEnabled, DeviceOwnership, DisplayName, EnrollmentType, IsCompliant, IsManaged, IsRooted, ManagementType, DeviceCategory, OperatingSystem, OperatingSystemVersion, Manufacturer, Model, LastSignInDateTime` |
| `Get-Users` | users CSV | `UserPrincipalName, DisplayName, Id, Department, JobTitle, AccountEnabled, CreatedDateTime, LastPasswordChangeDateTime, UserType, OnPremisesSyncEnabled, Mail, LastSignInDateTime, LastNonInteractiveSignInDateTime, IdentityProvider, City, Country, UsageLocation` |
| `Get-AdminUsers` / `Get-Roles` | roles CSVs | `Role, UserName, UserId, DisplayName, …, LastInteractiveSignIn, LastNonInteractiveSignIn`; PIM: `RoleName, UserPrincipalName, DisplayName, AssignmentType, SourceType, SourceName, AssignmentStatus, StartDateTime, EndDateTime, DirectoryScopeId` |
| `Get-SecurityAlerts` | alerts CSV | `Id, Title, Category, Severity, Status, CreatedDateTime, …, AffectedUser, AffectedHost, …` |

## Message trace — `Get-MessageTraceLog`

`Get-MessageTraceV2` objects per user, `<user>-MTL.csv`; `Received` converted to ISO 8601 UTC. Standard columns: `Received, SenderAddress, RecipientAddress, Subject, Status, FromIP, ToIP, Size, MessageId, MessageTraceId`.

BecCollect writes the same fields as JSON lines (`<user>-MTL.jsonl`), and inbox rules as `InboxRules.jsonl` with the `Get-MailboxRules` fields above. Any flat JSON or JSON-lines file whose fields are those of a table on this page is read the same way as the CSV.

## Tenant domains — BecCollect `Domains.csv`

Graph v1.0 `domains`: `Id, IsVerified, IsDefault, IsInitial, AuthenticationType, SupportedServices`. Verified domains become the tenant's own domains when `-TenantDomain` is not given.
