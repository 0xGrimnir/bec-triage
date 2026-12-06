# A fake Microsoft 365 tenant for testing BecCollect without network access.
# Defines global stand-ins for the Graph and Exchange Online commands the collector calls, serving data built
# from samples/. Every call is recorded in $global:FakeCalls so tests can prove the collector only reads.
param([string]$Samples)

$global:FakeCalls = [System.Collections.Generic.List[string]]::new()
$global:FakePageSize = 300          # Graph page size (forces nextLink paging)
$global:FakeUalPage = 5000          # Search-UnifiedAuditLog page size
$global:FakeTracePage = 5000        # Get-MessageTraceV2 page size
$global:FakeFail = @()              # Graph paths that should fail with 403
$global:FakeSessions = @{}
$global:FakeCursor = @{}
$global:FakeUalShort = 0            # how many audit-search sessions come back short (the service reports more than it returns)
$global:FakeUalDrop = 3             # records withheld from a short session
$global:FakeShortSessions = @{}

function global:Read-FakeConcat { param($Path) (Get-Content $Path -Raw) -replace '\]\s*\[', ',' | ConvertFrom-Json }
function global:Split-FakeList { param($s) @("$s" -split '[;,]' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }

$S = $Samples
$users = Import-Csv "$S/EntraID/Users/Users.csv"
$global:FakeGraph = @{
    'auditLogs/signIns'           = @(Read-FakeConcat "$S/EntraID/SignInLogs/SignInLogs-interactiveUser-nonInteractiveUser-Combined.json")
    'auditLogs/directoryAudits'   = @(Read-FakeConcat "$S/EntraID/AuditLogs/AuditLogs-Combined.json")
    'identityProtection/riskDetections' = @(Import-Csv "$S/EntraID/IdentityProtection/RiskyDetections.csv" | ForEach-Object {
        [pscustomobject]@{ id = $_.Id; activity = $_.Activity; activityDateTime = [datetime]$_.ActivityDateTime; detectedDateTime = [datetime]$_.DetectedDateTime
            ipAddress = $_.IPAddress; lastUpdatedDateTime = $_.LastUpdatedDateTime; riskEventType = $_.RiskEventType; riskLevel = $_.RiskLevel
            riskState = $_.RiskState; riskDetail = $_.RiskDetail; detectionTimingType = $_.DetectionTimingType; source = $_.Source
            tokenIssuerType = $_.TokenIssuerType; userDisplayName = $_.UserDisplayName; userId = $_.UserId; userPrincipalName = $_.UserPrincipalName
            correlationId = $_.CorrelationId; requestId = $_.RequestId; additionalInfo = ''
            location = [pscustomobject]@{ city = $_.City; state = $_.State; countryOrRegion = $_.CountryOrRegion } } })
    'identityProtection/riskyUsers' = @(Import-Csv "$S/EntraID/IdentityProtection/RiskyUsers.csv" | ForEach-Object {
        [pscustomobject]@{ id = $_.Id; isDeleted = $false; isProcessing = $false; riskDetail = $_.RiskDetail; riskLastUpdatedDateTime = $_.RiskLastUpdatedDateTime
            riskLevel = $_.RiskLevel; riskState = $_.RiskState; userDisplayName = $_.UserDisplayName; userPrincipalName = $_.UserPrincipalName } })
    'users' = @($users | ForEach-Object {
        [pscustomobject]@{ id = $_.Id; userPrincipalName = $_.UserPrincipalName; displayName = $_.DisplayName; department = $_.Department; jobTitle = $_.JobTitle
            accountEnabled = $true; createdDateTime = $_.CreatedDateTime; lastPasswordChangeDateTime = $_.LastPasswordChangeDateTime; userType = 'Member'
            onPremisesSyncEnabled = $false; mail = $_.Mail; city = $_.City; country = $_.Country; usageLocation = $_.UsageLocation
            identities = @([pscustomobject]@{ issuer = 'harborline.example' })
            signInActivity = [pscustomobject]@{ lastSignInDateTime = $_.LastSignInDateTime; lastNonInteractiveSignInDateTime = $_.LastNonInteractiveSignInDateTime } } })
    'reports/authenticationMethods/userRegistrationDetails' = @(Import-Csv "$S/EntraID/MFA/MFA-AuthenticationMethods.csv" | ForEach-Object {
        $m = @(); if ($_.app -eq 'True') { $m += 'microsoftAuthenticatorPush' }; if ($_.phone -eq 'True') { $m += 'mobilePhone' }
        [pscustomobject]@{ userPrincipalName = $_.user; isMfaRegistered = ($_.MFAstatus -eq 'Enabled'); methodsRegistered = $m; isAdmin = $false; defaultMfaMethod = '' } })
    'devices' = @(Import-Csv "$S/EntraID/Devices/Devices.csv" | ForEach-Object {
        [pscustomobject]@{ id = $_.ObjectId; deviceId = $_.DeviceId; createdDateTime = $_.CreatedDateTime; accountEnabled = $true; deviceOwnership = $_.DeviceOwnership
            displayName = $_.DisplayName; enrollmentType = $_.EnrollmentType; isCompliant = ($_.IsCompliant -eq 'True'); isManaged = ($_.IsManaged -eq 'True')
            isRooted = $false; managementType = $_.ManagementType; deviceCategory = ''; operatingSystem = $_.OperatingSystem
            operatingSystemVersion = $_.OperatingSystemVersion; manufacturer = $_.Manufacturer; model = $_.Model; approximateLastSignInDateTime = $_.LastSignInDateTime } })
    'security/alerts_v2' = @(Import-Csv "$S/EntraID/SecurityAlerts/SecurityAlerts.csv" | ForEach-Object {
        [pscustomobject]@{ id = $_.Id; title = $_.Title; category = $_.Category; severity = $_.Severity; status = $_.Status; createdDateTime = [datetime]$_.CreatedDateTime
            firstActivityDateTime = $_.EventDateTime; lastUpdateDateTime = $_.LastModifiedDateTime; description = $_.Description; detectionSource = $_.DetectionSource
            serviceSource = $_.Provider; classification = $null; assignedTo = $null
            evidence = @([pscustomobject]@{ '@odata.type' = '#microsoft.graph.security.userEvidence'; userAccount = [pscustomobject]@{ userPrincipalName = $_.AffectedUser } }) } })
}
$global:FakeGraph['domains'] = @(
    [pscustomobject]@{ id = 'harborline.example'; isVerified = $true; isDefault = $true; isInitial = $false; authenticationType = 'Managed'; supportedServices = @('Email') }
    [pscustomobject]@{ id = 'harborline.onmicrosoft.example'; isVerified = $true; isDefault = $false; isInitial = $true; authenticationType = 'Managed'; supportedServices = @('Email') }
    [pscustomobject]@{ id = 'pending.example'; isVerified = $false; isDefault = $false; isInitial = $false; authenticationType = 'Managed'; supportedServices = @() }
)
# roles
$roles = @{}
foreach ($r in (Import-Csv "$S/EntraID/Roles/AdminUsers.csv")) {
    if (-not $roles.ContainsKey($r.Role)) { $roles[$r.Role] = [System.Collections.Generic.List[object]]::new() }
    $roles[$r.Role].Add([pscustomobject]@{ '@odata.type' = '#microsoft.graph.user'; id = $r.UserId; userPrincipalName = $r.UserName; displayName = $r.DisplayName
                                           department = $r.Department; jobTitle = $r.JobTitle; accountEnabled = $true; createdDateTime = $r.CreatedDateTime })
}
$global:FakeGraph['directoryRoles'] = @($roles.GetEnumerator() | ForEach-Object { [pscustomobject]@{ id = [guid]::NewGuid().ToString(); displayName = $_.Key; members = @($_.Value) } })
# Conditional Access
$global:FakeGraph['identity/conditionalAccess/policies'] = @(Import-Csv "$S/EntraID/ConditionalAccess/ConditionalAccessPolicy.csv" | ForEach-Object {
    $ex = @([regex]::Matches($_.ExcludeUsers, '([0-9a-f-]{36})') | ForEach-Object { $_.Groups[1].Value })
    [pscustomobject]@{ id = $_.Id; displayName = $_.DisplayName; state = $_.State; createdDateTime = $_.CreatedDateTime; modifiedDateTime = $_.ModifiedDateTime
        conditions = [pscustomobject]@{ clientAppTypes = @(Split-FakeList $_.ClientAppTypes)
            users = [pscustomobject]@{ includeUsers = @(Split-FakeList $_.IncludeUsers); excludeUsers = $ex; includeGroups = @(); excludeGroups = @(); includeRoles = @(); excludeRoles = @() }
            applications = [pscustomobject]@{ includeApplications = @('All'); excludeApplications = @(); includeUserActions = @() } }
        grantControls = [pscustomobject]@{ operator = 'OR'; builtInControls = @(if ($_.DisplayName -match 'Block') { 'block' } else { 'mfa' }) } } })
# OAuth: service principals, delegated grants, application role assignments
$sps = @{}; $grants = [System.Collections.Generic.List[object]]::new(); $assign = @{}
$sp = { param($id, $name, $appId, $owner, $publisher)
    if (-not $sps.ContainsKey($id)) { $sps[$id] = [pscustomobject]@{ id = $id; appId = $appId; displayName = $name; appOwnerOrganizationId = $owner; homepage = ''
        replyUrls = @(); verifiedPublisher = [pscustomobject]@{ displayName = $publisher }; publisherName = $publisher; servicePrincipalType = 'Application'
        accountEnabled = $true; appRoles = [System.Collections.Generic.List[object]]::new() } }
    $sps[$id] }
$msOwner = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a'
foreach ($r in (Import-Csv "$S/EntraID/OAuthPermissions/OAuthPermissions.csv")) {
    $client = & $sp $r.ClientObjectId $r.AppDisplayName $r.AppId $r.AppOwnerOrganizationId $r.PublisherName
    $res = & $sp $r.ResourceObjectId $r.ResourceDisplayName ([guid]::NewGuid().ToString()) $msOwner 'Microsoft'
    if ($r.PermissionType -eq 'Delegated') {
        $existing = $grants | Where-Object { $_.clientId -eq $r.ClientObjectId -and $_.principalId -eq $r.PrincipalObjectId -and $_.resourceId -eq $r.ResourceObjectId } | Select-Object -First 1
        if ($existing) { $existing.scope += " $($r.Permission)" }
        else { $grants.Add([pscustomobject]@{ id = [guid]::NewGuid().ToString(); clientId = $r.ClientObjectId; consentType = $r.ConsentType; principalId = $r.PrincipalObjectId; resourceId = $r.ResourceObjectId; scope = $r.Permission }) }
    }
    else {
        $roleId = [guid]::NewGuid().ToString()
        $res.appRoles.Add([pscustomobject]@{ id = $roleId; value = $r.Permission })
        if (-not $assign.ContainsKey($client.id)) { $assign[$client.id] = [System.Collections.Generic.List[object]]::new() }
        $assign[$client.id].Add([pscustomobject]@{ id = [guid]::NewGuid().ToString(); appRoleId = $roleId; resourceId = $res.id; createdDateTime = $r.CreatedDateTime })
    }
}
$global:FakeGraph['servicePrincipals'] = @($sps.Values)
$global:FakeGraph['oauth2PermissionGrants'] = @($grants)
$global:FakeAppRoleAssignments = $assign

function global:Get-MgContext { [pscustomobject]@{ Account = 'analyst@harborline.example'; ClientId = '14d82eec-204b-4c2f-b7e8-296a70dab67e'; AuthType = 'Delegated'; TenantId = '00000000-0000-0000-0000-00000000fa4e' } }

function global:Invoke-MgGraphRequest {
    [CmdletBinding()]
    param([string]$Method = 'GET', [string]$Uri, $Body, [string]$OutputType, [string]$ContentType)
    $global:FakeCalls.Add("GRAPH $Method $Uri")
    if ($Method -ne 'GET') { throw "fake tenant: unexpected $Method" }
    $u = [uri]$Uri
    $path = $u.AbsolutePath -replace '^/(v1\.0|beta)/', ''
    foreach ($f in $global:FakeFail) { if ($path -like "$f*") { $ex = [System.Net.Http.HttpRequestException]::new('Forbidden: 403 Authorization_RequestDenied'); throw $ex } }
    $q = @{}
    foreach ($pair in $u.Query.TrimStart('?').Split('&', [StringSplitOptions]::RemoveEmptyEntries)) {
        $k, $v = $pair.Split('=', 2); $q[[uri]::UnescapeDataString($k)] = [uri]::UnescapeDataString("$v")
    }
    if ($path -match '^servicePrincipals/([^/]+)/appRoleAssignments$') { $items = @($global:FakeAppRoleAssignments[$Matches[1]]) | Where-Object { $_ } }
    else {
        if (-not $global:FakeGraph.ContainsKey($path)) { throw "fake tenant: no data for $path" }
        $items = @($global:FakeGraph[$path])
    }
    $filter = $q['$filter']
    if ($filter) {
        foreach ($m in [regex]::Matches($filter, '(\w+) (ge|le) (\S+?Z)')) {
            $field = $m.Groups[1].Value; $op = $m.Groups[2].Value; $t = [datetime]::Parse($m.Groups[3].Value, $null, 'AdjustToUniversal')
            $items = @($items | Where-Object { $v = $_.$field; if ($null -eq $v) { return $false }; $d = ([datetime]$v).ToUniversalTime(); if ($op -eq 'ge') { $d -ge $t } else { $d -le $t } })
        }
        if ($filter -match "userPrincipalName eq '([^']+)'") { $who = $Matches[1]; $items = @($items | Where-Object { $_.userPrincipalName -eq $who }) }
        $codes = @([regex]::Matches($filter, 'status/errorCode eq (\d+)') | ForEach-Object { [int]$_.Groups[1].Value })
        if ($codes.Count) { $items = @($items | Where-Object { [int]$_.status.errorCode -in $codes }) }
    }
    $skip = [int]($q['skiptoken'] ?? 0)
    $page = @($items | Select-Object -Skip $skip -First $global:FakePageSize)
    $resp = [ordered]@{ value = $page }
    if ($skip + $global:FakePageSize -lt $items.Count) {
        $base = ($Uri -replace '[&?]skiptoken=\d+', '')
        $resp['@odata.nextLink'] = $base + $(if ($base.Contains('?')) { '&' } else { '?' }) + "skiptoken=$($skip + $global:FakePageSize)"
    }
    [pscustomobject]$resp
}

# ---------------------------------------------------------------- Exchange Online
$global:FakeUal = @(Import-Csv "$S/UnifiedAuditLog/UAL-Combined.csv" | ForEach-Object {
    $ad = $_.AuditData | ConvertFrom-Json
    [pscustomobject]@{ RecordType = $_.RecordType; CreationDate = ([datetime]$ad.CreationTime); UserIds = $_.UserIds; Operations = $_.Operations; AuditData = $_.AuditData; Identity = $ad.Id }
})
$names = @{}; foreach ($u in $users) { $names[$u.UserPrincipalName] = $u.DisplayName }
$global:FakeMailboxes = @(foreach ($u in $users) {
    $dana = $u.UserPrincipalName -like 'dana.*'
    [pscustomobject]@{ UserPrincipalName = $u.UserPrincipalName; PrimarySmtpAddress = $u.UserPrincipalName; DisplayName = $u.DisplayName; RecipientTypeDetails = 'UserMailbox'
        ForwardingSmtpAddress = $(if ($dana) { 'smtp:d.whitfield.remit@mailbox-relay.example' } else { $null }); ForwardingAddress = $null
        DeliverToMailboxAndForward = $dana; GrantSendOnBehalfTo = @(); AuditEnabled = $true
        AuditOwner = @('MailItemsAccessed', 'Send', 'SoftDelete', 'HardDelete', 'UpdateInboxRules'); AuditDelegate = @('SendAs', 'SoftDelete'); AuditAdmin = @('Send', 'SoftDelete')
        DefaultAuditSet = @('Admin', 'Delegate', 'Owner') }
}) + @([pscustomobject]@{ UserPrincipalName = 'ap-shared@harborline.example'; PrimarySmtpAddress = 'ap-shared@harborline.example'; DisplayName = 'AP Shared'
        RecipientTypeDetails = 'SharedMailbox'; ForwardingSmtpAddress = $null; ForwardingAddress = $null; DeliverToMailboxAndForward = $false; GrantSendOnBehalfTo = @()
        AuditEnabled = $true; AuditOwner = @('MailItemsAccessed'); AuditDelegate = @(); AuditAdmin = @(); DefaultAuditSet = @('Admin', 'Delegate', 'Owner') })

function global:Get-ConnectionInformation { [CmdletBinding()] param() $global:FakeCalls.Add('EXO Get-ConnectionInformation'); [pscustomobject]@{ State = 'Connected'; UserPrincipalName = 'analyst@harborline.example'; Organization = 'harborline.onmicrosoft.com' } }

function global:Search-UnifiedAuditLog {
    [CmdletBinding()]
    param([datetime]$StartDate, [datetime]$EndDate, [string[]]$UserIds, [string]$RecordType, [string]$SessionId, [string]$SessionCommand, [int]$ResultSize = 100)
    $global:FakeCalls.Add('EXO Search-UnifiedAuditLog')
    $s = $StartDate.ToUniversalTime(); $e = $EndDate.ToUniversalTime()
    $rows = @($global:FakeUal | Where-Object { $_.CreationDate -ge $s -and $_.CreationDate -lt $e -and (-not $UserIds -or $_.UserIds -in $UserIds) -and (-not $RecordType -or $_.RecordType -eq $RecordType) })
    $off = if ($SessionId) { [int]$global:FakeSessions[$SessionId] } else { 0 }
    $size = [math]::Min($ResultSize, $global:FakeUalPage)
    # a short session reports the full count but stops early, as the real search sometimes does
    $serve = $rows
    if ($SessionId -and $rows.Count -gt $global:FakeUalDrop) {
        if (-not $global:FakeShortSessions.ContainsKey($SessionId)) {
            $global:FakeShortSessions[$SessionId] = ($global:FakeUalShort -gt 0)
            if ($global:FakeUalShort -gt 0) { $global:FakeUalShort-- }
        }
        if ($global:FakeShortSessions[$SessionId]) { $serve = @($rows | Select-Object -First ($rows.Count - $global:FakeUalDrop)) }
    }
    $page = @($serve | Select-Object -Skip $off -First $size)
    if ($SessionId) { $global:FakeSessions[$SessionId] = $off + $page.Count }
    $i = $off
    foreach ($p in $page) { $i++; [pscustomobject]@{ RecordType = $p.RecordType; CreationDate = $p.CreationDate; UserIds = $p.UserIds; Operations = $p.Operations; AuditData = $p.AuditData
        Identity = $p.Identity; ResultIndex = $i; ResultCount = $rows.Count } }
}

function global:Get-EXOMailbox { [CmdletBinding()] param($ResultSize, [string[]]$RecipientTypeDetails, [string[]]$Properties, $Identity)
    $global:FakeCalls.Add('EXO Get-EXOMailbox')
    $all = $global:FakeMailboxes
    if ("$ResultSize" -match '^\d+$') { $all = @($all | Select-Object -First ([int]$ResultSize)) }
    $all }

$global:FakeSamples = $S
function global:Get-InboxRule {
    [CmdletBinding()] param([string]$Mailbox, [switch]$IncludeHidden)
    $global:FakeCalls.Add('EXO Get-InboxRule')
    foreach ($r in (Import-Csv "$($global:FakeSamples)/Rules/InboxRules.csv" | Where-Object { $_.UserName -eq $Mailbox })) {
        [pscustomobject]@{ Name = $r.RuleName; Enabled = ($r.Enabled -eq 'True'); Priority = [int]$r.Priority; RuleIdentity = $r.RuleIdentity
            StopProcessingRules = ($r.StopProcessingRules -eq 'True'); CopyToFolder = $null; MoveToFolder = $(if ($r.MoveToFolder) { $r.MoveToFolder } else { $null })
            RedirectTo = @(); ForwardTo = @(Split-FakeList $r.ForwardTo); ForwardAsAttachmentTo = @(); ApplyCategory = @(); MarkImportance = $null
            MarkAsRead = ($r.MarkAsRead -eq 'True'); DeleteMessage = ($r.DeleteMessage -eq 'True'); SoftDeleteMessage = $false
            From = @(Split-FakeList $r.From); SubjectContainsWords = @(); SubjectOrBodyContainsWords = @(Split-FakeList $r.SubjectOrBodyContainsWords)
            BodyContainsWords = @(); HasAttachment = $false; Description = $r.Description; InError = $false; ErrorType = $null }
    }
}

function global:Get-TransportRule { [CmdletBinding()] param($ResultSize)
    $global:FakeCalls.Add('EXO Get-TransportRule')
    foreach ($r in (Import-Csv "$($global:FakeSamples)/Rules/TransportRules.csv")) {
        [pscustomobject]@{ Name = $r.Name; Description = $r.Description; CreatedBy = $r.CreatedBy; WhenChanged = [datetime]$r.WhenChanged; State = $r.State
            Priority = [int]$r.Priority; Mode = $r.Mode; BlindCopyTo = @(); RedirectMessageTo = @(); AddToRecipients = @(); CopyTo = @()
            SetSCL = $(if ($r.Description -match "SCL\) to '-1'") { -1 } else { $null }) } } }

function global:Get-MailboxAuditBypassAssociation { [CmdletBinding()] param($ResultSize)
    $global:FakeCalls.Add('EXO Get-MailboxAuditBypassAssociation')
    foreach ($m in $global:FakeMailboxes) { [pscustomobject]@{ Name = $m.DisplayName; Identity = $m.UserPrincipalName; AuditBypassEnabled = ($m.UserPrincipalName -like 'svc.scanner*') } } }

$global:FakePerms = @{}
foreach ($r in (Import-Csv "$S/Mailbox/MailboxPermissions.csv")) { $global:FakePerms[$r.UserPrincipalName] = $r }
function global:Get-MailboxPermission { [CmdletBinding()] param([string]$Identity)
    $global:FakeCalls.Add('EXO Get-MailboxPermission')
    [pscustomobject]@{ User = 'NT AUTHORITY\SELF'; AccessRights = @('FullAccess', 'ReadPermission'); IsInherited = $false; Deny = $false; InheritanceType = 'All' }
    $r = $global:FakePerms[$Identity]
    if ($r) { foreach ($u in [regex]::Matches($r.FullAccessUsers, '\(([^)]+@[^)]+)\)')) {
        [pscustomobject]@{ User = $u.Groups[1].Value; AccessRights = @('FullAccess'); IsInherited = $false; Deny = $false; InheritanceType = 'All' } } } }
function global:Get-RecipientPermission { [CmdletBinding()] param([string]$Identity)
    $global:FakeCalls.Add('EXO Get-RecipientPermission')
    [pscustomobject]@{ Trustee = 'NT AUTHORITY\SELF'; AccessRights = @('SendAs'); AccessControlType = 'Allow' } }
function global:Get-MailboxFolderPermission { [CmdletBinding()] param([string]$Identity)
    $global:FakeCalls.Add('EXO Get-MailboxFolderPermission')
    $mbx = $Identity.Split(':')[0]; $r = $global:FakePerms[$mbx]
    [pscustomobject]@{ User = 'Default'; AccessRights = @($(if ($r -and $r.InboxPermissions -match 'Default: (\w+)') { $Matches[1] } else { 'None' })) }
    [pscustomobject]@{ User = 'Anonymous'; AccessRights = @('None') } }

$global:FakeTrace = @(Get-ChildItem "$S/MessageTrace" -Filter *.csv | ForEach-Object { Import-Csv $_.FullName } | ForEach-Object {
    [pscustomobject]@{ Received = [datetime]::Parse($_.Received, $null, 'AdjustToUniversal'); SenderAddress = $_.SenderAddress; RecipientAddress = $_.RecipientAddress
        Subject = $_.Subject; Status = $_.Status; ToIP = $_.ToIP; FromIP = $_.FromIP; Size = [int]$_.Size; MessageId = $_.MessageId; MessageTraceId = $_.MessageTraceId } })
function global:Get-MessageTraceV2 { [CmdletBinding()] param([string]$SenderAddress, [string]$RecipientAddress, [datetime]$StartDate, [datetime]$EndDate, [int]$ResultSize = 1000)
    $global:FakeCalls.Add('EXO Get-MessageTraceV2')
    if (($EndDate - $StartDate).TotalDays -gt 10.001) { throw 'fake tenant: Get-MessageTraceV2 allows at most 10 days per query' }
    $s = $StartDate.ToUniversalTime(); $e = $EndDate.ToUniversalTime()
    @($global:FakeTrace | Where-Object { $_.Received -ge $s -and $_.Received -le $e -and (-not $SenderAddress -or $_.SenderAddress -eq $SenderAddress) -and (-not $RecipientAddress -or $_.RecipientAddress -eq $RecipientAddress) } |
        Sort-Object Received -Descending | Select-Object -First ([math]::Min($ResultSize, $global:FakeTracePage)))
}
