# Microsoft Graph collectors. Every request is a GET (directoryObjects/getByIds is a read-only POST).
# Logs are written as JSON lines (lossless); snapshots as CSV in the columns BecTriage and
# Microsoft-Extractor-Suite use, so either tool's output works with the analyser.

$script:Graph = 'https://graph.microsoft.com'

function Get-BcFilterRange {
    param($Ctx, [string]$Field)
    "$Field ge $(Format-BcIso $Ctx.Start) and $Field le $(Format-BcIso $Ctx.End)"
}

function Get-BcUri {
    param([string]$Version, [string]$Path, [hashtable]$Query = @{})
    $q = @(foreach ($k in $Query.Keys) { if ($null -ne $Query[$k] -and "$($Query[$k])" -ne '') { "$k=$([uri]::EscapeDataString("$($Query[$k])"))" } }) -join '&'
    "$script:Graph/$Version/$Path" + $(if ($q) { "?$q" } else { '' })
}

function Join-BcValues { param($Values) (@($Values) | Where-Object { $null -ne $_ -and "$_" -ne '' }) -join ', ' }

function Get-BcUserMap {
    # id -> user (cached for the run); also used to name principals in OAuth grants and CA exclusions
    param($Ctx)
    if ($Ctx.UserMap) { return $Ctx.UserMap }
    $map = @{}
    $select = 'id,userPrincipalName,displayName,department,jobTitle,accountEnabled,createdDateTime,lastPasswordChangeDateTime,userType,onPremisesSyncEnabled,mail,city,country,usageLocation,signInActivity,identities'
    try { $users = Get-BcGraphAll (Get-BcUri 'v1.0' 'users' @{ '$select' = $select; '$top' = 999 }) }
    catch {
        # signInActivity needs Entra ID P1 and AuditLog.Read.All; retry without it
        $Ctx.Notes.Add('Users collected without sign-in activity (needs Entra ID P1 and AuditLog.Read.All).')
        $users = Get-BcGraphAll (Get-BcUri 'v1.0' 'users' @{ '$select' = ($select -replace ',signInActivity', ''); '$top' = 999 })
    }
    foreach ($u in $users) { $map["$($u.id)"] = $u }
    $Ctx.UserMap = $map
    return $map
}

function Get-BcSignIns {
    param($Ctx)
    $types = "(signInEventTypes/any(t: t eq 'interactiveUser' or t eq 'nonInteractiveUser'))"
    $range = Get-BcFilterRange $Ctx 'createdDateTime'
    $total = 0
    $targets = if ($Ctx.Users.Count) { $Ctx.Users } else { @($null) }
    foreach ($u in $targets) {
        $filter = "$range and $types" + $(if ($u) { " and userPrincipalName eq '$($u -replace "'", "''")'" } else { '' })
        $file = Get-BcPath $Ctx ("EntraID/SignInLogs/SignIns-$(if ($u) { Get-BcSafeName $u } else { 'all-users' }).jsonl")
        $total += Invoke-BcGraphPaged -Uri (Get-BcUri 'beta' 'auditLogs/signIns' @{ '$filter' = $filter; '$top' = 999 }) -OnPage {
            param($page) [void](Add-BcJsonLines $file $page)
        }
    }
    $note = ''
    if ($Ctx.Users.Count) {
        # tenant-wide password and MFA failures: a spray or fatigue run across other accounts gives the targets' sign-ins context
        $fail = "$range and $types and (status/errorCode eq 50126 or status/errorCode eq 50053 or status/errorCode eq 50034 or status/errorCode eq 500121)"
        $file = Get-BcPath $Ctx 'EntraID/SignInLogs/SignIns-failures-all-users.jsonl'
        $nf = Invoke-BcGraphPaged -Uri (Get-BcUri 'beta' 'auditLogs/signIns' @{ '$filter' = $fail; '$top' = 999 }) -OnPage { param($page) [void](Add-BcJsonLines $file $page) }
        $total += $nf; $note = "accounts under investigation, plus $nf tenant-wide password/MFA failures"
    }
    if ($Ctx.Start -lt [datetime]::UtcNow.AddDays(-30)) { $Ctx.Notes.Add('Entra keeps sign-ins for 30 days (P1/P2) or 7 days (free); earlier sign-ins are not available.') }
    return @{ records = $total; note = $note }
}

function Get-BcDirectoryAudit {
    param($Ctx)
    $file = Get-BcPath $Ctx 'EntraID/AuditLogs/DirectoryAudits.jsonl'
    $n = Invoke-BcGraphPaged -Uri (Get-BcUri 'v1.0' 'auditLogs/directoryAudits' @{ '$filter' = (Get-BcFilterRange $Ctx 'activityDateTime'); '$top' = 999 }) -OnPage {
        param($page) [void](Add-BcJsonLines $file $page)
    }
    return @{ records = $n; note = 'tenant-wide' }
}

function Get-BcRiskDetections {
    param($Ctx)
    $file = Get-BcPath $Ctx 'EntraID/IdentityProtection/RiskyDetections.csv'
    $n = Invoke-BcGraphPaged -Uri (Get-BcUri 'v1.0' 'identityProtection/riskDetections' @{ '$filter' = (Get-BcFilterRange $Ctx 'detectedDateTime'); '$top' = 500 }) -OnPage {
        param($page)
        [void](Export-BcCsv $file -Append (@(foreach ($r in $page) {
            [pscustomobject][ordered]@{
                Activity = $r.activity; ActivityDateTime = $r.activityDateTime; AdditionalInfo = $r.additionalInfo; CorrelationId = $r.correlationId
                DetectedDateTime = $r.detectedDateTime; IPAddress = $r.ipAddress; Id = $r.id; LastUpdatedDateTime = $r.lastUpdatedDateTime
                City = $r.location.city; CountryOrRegion = $r.location.countryOrRegion; State = $r.location.state; RequestId = $r.requestId
                RiskDetail = $r.riskDetail; RiskEventType = $r.riskEventType; RiskLevel = $r.riskLevel; RiskState = $r.riskState
                DetectionTimingType = $r.detectionTimingType; Source = $r.source; TokenIssuerType = $r.tokenIssuerType
                UserDisplayName = $r.userDisplayName; UserId = $r.userId; UserPrincipalName = $r.userPrincipalName
            }
        })))
    }
    return @{ records = $n; note = 'tenant-wide; needs Entra ID P2 for full detail' }
}

function Get-BcRiskyUsers {
    param($Ctx)
    $rows = foreach ($r in (Get-BcGraphAll (Get-BcUri 'v1.0' 'identityProtection/riskyUsers' @{ '$top' = 500 }))) {
        [pscustomobject][ordered]@{
            Id = $r.id; IsDeleted = $r.isDeleted; IsProcessing = $r.isProcessing; RiskDetail = $r.riskDetail
            RiskLastUpdatedDateTime = $r.riskLastUpdatedDateTime; RiskLevel = $r.riskLevel; RiskState = $r.riskState
            UserDisplayName = $r.userDisplayName; UserPrincipalName = $r.userPrincipalName
        }
    }
    return @{ records = (Export-BcCsv (Get-BcPath $Ctx 'EntraID/IdentityProtection/RiskyUsers.csv') $rows) }
}

function Get-BcDomains {
    # The tenant's own domains. BecTriage uses the verified ones to tell internal addresses from external.
    param($Ctx)
    $rows = foreach ($d in (Get-BcGraphAll (Get-BcUri 'v1.0' 'domains'))) {
        [pscustomobject][ordered]@{
            Id = $d.id; IsVerified = $d.isVerified; IsDefault = $d.isDefault; IsInitial = $d.isInitial
            AuthenticationType = $d.authenticationType; SupportedServices = (Join-BcValues $d.supportedServices)
        }
    }
    $Ctx.Domains = @($rows | Where-Object { $_.IsVerified -and $_.Id } | ForEach-Object { "$($_.Id)".ToLowerInvariant() } | Sort-Object -Unique)
    return @{ records = (Export-BcCsv (Get-BcPath $Ctx 'EntraID/Domains/Domains.csv') $rows); note = "$($Ctx.Domains.Count) verified" }
}

function Get-BcUsers {
    param($Ctx)
    $map = Get-BcUserMap $Ctx
    $rows = foreach ($u in $map.Values) {
        [pscustomobject][ordered]@{
            UserPrincipalName = $u.userPrincipalName; DisplayName = $u.displayName; Id = $u.id; Department = $u.department
            JobTitle = $u.jobTitle; AccountEnabled = $u.accountEnabled; CreatedDateTime = $u.createdDateTime
            LastPasswordChangeDateTime = $u.lastPasswordChangeDateTime; UserType = $u.userType; OnPremisesSyncEnabled = $u.onPremisesSyncEnabled
            Mail = $u.mail; LastSignInDateTime = $u.signInActivity.lastSignInDateTime
            LastNonInteractiveSignInDateTime = $u.signInActivity.lastNonInteractiveSignInDateTime
            IdentityProvider = (@($u.identities) | Select-Object -First 1).issuer; City = $u.city; Country = $u.country; UsageLocation = $u.usageLocation
        }
    }
    return @{ records = (Export-BcCsv (Get-BcPath $Ctx 'EntraID/Users/Users.csv') ($rows | Sort-Object UserPrincipalName)) }
}

function Get-BcAdminRoles {
    param($Ctx)
    $rows = foreach ($role in (Get-BcGraphAll (Get-BcUri 'v1.0' 'directoryRoles' @{ '$expand' = 'members' }))) {
        foreach ($m in @($role.members)) {
            if ("$($m.'@odata.type')" -notmatch 'user') { continue }
            [pscustomobject][ordered]@{
                Role = $role.displayName; UserName = $m.userPrincipalName; UserId = $m.id; DisplayName = $m.displayName
                Department = $m.department; JobTitle = $m.jobTitle; AccountEnabled = $m.accountEnabled; CreatedDateTime = $m.createdDateTime
            }
        }
    }
    return @{ records = (Export-BcCsv (Get-BcPath $Ctx 'EntraID/Roles/AdminUsers.csv') $rows); note = 'active role members (eligible PIM assignments not included)' }
}

function Get-BcMfa {
    param($Ctx)
    $has = { param($m, [string[]]$names) [bool](@($m) | Where-Object { $_ -in $names }) }
    $rows = foreach ($r in (Get-BcGraphAll (Get-BcUri 'v1.0' 'reports/authenticationMethods/userRegistrationDetails' @{ '$top' = 999 }))) {
        $m = @($r.methodsRegistered)
        [pscustomobject][ordered]@{
            user = $r.userPrincipalName; MFAstatus = if ($r.isMfaRegistered) { 'Enabled' } else { 'Disabled' }
            email = & $has $m 'email'; fido2 = & $has $m 'fido2'
            app = & $has $m @('microsoftAuthenticatorPush', 'microsoftAuthenticatorPasswordless')
            password = $true; phone = & $has $m @('mobilePhone', 'alternateMobilePhone', 'officePhone')
            softwareoath = & $has $m @('softwareOneTimePasscode', 'hardwareOneTimePasscode')
            hellobusiness = & $has $m 'windowsHelloForBusiness'; temporaryAccessPass = & $has $m 'temporaryAccessPass'
            certificateBasedAuthConfiguration = $false; qrcodepin = & $has $m 'qrCodePin'
            methodsRegistered = ($m -join ', '); isAdmin = $r.isAdmin; defaultMfaMethod = $r.defaultMfaMethod
        }
    }
    return @{ records = (Export-BcCsv (Get-BcPath $Ctx 'EntraID/MFA/MFA-AuthenticationMethods.csv') $rows) }
}

function Get-BcOAuth {
    param($Ctx)
    $msTenants = @('f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47')
    $users = Get-BcUserMap $Ctx
    $sps = @{}
    foreach ($sp in (Get-BcGraphAll (Get-BcUri 'v1.0' 'servicePrincipals' @{ '$select' = 'id,appId,displayName,appOwnerOrganizationId,homepage,replyUrls,verifiedPublisher,publisherName,servicePrincipalType,accountEnabled,appRoles'; '$top' = 999 }))) {
        $sps["$($sp.id)"] = $sp
    }
    $row = {
        param($type, $client, $resource, $permission, $consent, $principalId, $created)
        $p = if ($principalId) { $users["$principalId"] } else { $null }
        [pscustomobject][ordered]@{
            PermissionType = $type; AppId = $client.appId; ClientObjectId = $client.id; AppDisplayName = $client.displayName
            ResourceObjectId = $resource.id; ResourceDisplayName = $resource.displayName; Permission = $permission; ConsentType = $consent
            PrincipalObjectId = $principalId; PrincipalDisplayName = if ($p) { $p.displayName } else { '' }
            PrincipalUserPrincipalName = if ($p) { $p.userPrincipalName } else { '' }
            Homepage = $client.homepage; PublisherName = $(if ($client.verifiedPublisher.displayName) { $client.verifiedPublisher.displayName } else { $client.publisherName })
            ReplyUrls = (@($client.replyUrls) -join ', '); ExpiryTime = ''; CreatedDateTime = $created
            AppOwnerOrganizationId = $client.appOwnerOrganizationId; ApplicationStatus = $(if ($client.accountEnabled -eq $false) { 'Disabled' } else { 'Enabled' })
        }
    }
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($g in (Get-BcGraphAll (Get-BcUri 'v1.0' 'oauth2PermissionGrants' @{ '$top' = 999 }))) {
        $client = $sps["$($g.clientId)"]; $res = $sps["$($g.resourceId)"]
        if (-not $client) { continue }
        foreach ($s in ("$($g.scope)".Split(' ', [StringSplitOptions]::RemoveEmptyEntries))) {
            $rows.Add((& $row 'Delegated' $client $res $s $g.consentType $g.principalId ''))
        }
    }
    # application permissions held by third-party service principals
    foreach ($sp in ($sps.Values | Where-Object { "$($_.appOwnerOrganizationId)" -notin $msTenants })) {
        foreach ($a in (Get-BcGraphAll (Get-BcUri 'v1.0' "servicePrincipals/$($sp.id)/appRoleAssignments"))) {
            $res = $sps["$($a.resourceId)"]
            $role = if ($res) { @($res.appRoles) | Where-Object { "$($_.id)" -eq "$($a.appRoleId)" } | Select-Object -First 1 } else { $null }
            $rows.Add((& $row 'Application' $sp $res $(if ($role) { $role.value } else { "$($a.appRoleId)" }) 'AllPrincipals' $null $a.createdDateTime))
        }
    }
    $file = Get-BcPath $Ctx 'EntraID/OAuthPermissions/OAuthPermissions.csv'
    return @{ records = (Export-BcCsv $file $rows); note = "$($sps.Count) service principals reviewed" }
}

function Get-BcConditionalAccess {
    param($Ctx)
    $users = Get-BcUserMap $Ctx
    $name = { param($ids) Join-BcValues (@($ids) | ForEach-Object { if ($users.ContainsKey("$_")) { "$_ ($($users["$_"].displayName))" } else { "$_" } }) }
    $rows = foreach ($p in (Get-BcGraphAll (Get-BcUri 'v1.0' 'identity/conditionalAccess/policies'))) {
        $c = $p.conditions
        [pscustomobject][ordered]@{
            DisplayName = $p.displayName; Id = $p.id; State = $p.state; CreatedDateTime = $p.createdDateTime; ModifiedDateTime = $p.modifiedDateTime
            Description = ''; IncludeUsers = & $name $c.users.includeUsers; ExcludeUsers = & $name $c.users.excludeUsers
            IncludeGroups = Join-BcValues $c.users.includeGroups; ExcludeGroups = Join-BcValues $c.users.excludeGroups
            IncludeRoles = Join-BcValues $c.users.includeRoles; ExcludeRoles = Join-BcValues $c.users.excludeRoles
            IncludeApplications = Join-BcValues $c.applications.includeApplications; ExcludeApplications = Join-BcValues $c.applications.excludeApplications
            ClientAppTypes = Join-BcValues $c.clientAppTypes; IncludePlatforms = Join-BcValues $c.platforms.includePlatforms
            ExcludePlatforms = Join-BcValues $c.platforms.excludePlatforms; IncludeLocations = Join-BcValues $c.locations.includeLocations
            ExcludeLocations = Join-BcValues $c.locations.excludeLocations; UserRiskLevels = Join-BcValues $c.userRiskLevels
            UserActions = Join-BcValues $c.applications.includeUserActions; SignInRiskLevels = Join-BcValues $c.signInRiskLevels
            ServicePrincipalRiskLevels = Join-BcValues $c.servicePrincipalRiskLevels; IncludeDeviceStates = ''; ExcludeDeviceStates = ''
            DeviceFilter = "$($c.devices.deviceFilter.rule)"
            GrantControls = (Join-BcValues (@($p.grantControls.builtInControls) + @(if ($p.grantControls.authenticationStrength) { 'authenticationStrength' }))) +
                            $(if ($p.grantControls.operator) { " ($($p.grantControls.operator))" } else { '' })
        }
    }
    return @{ records = (Export-BcCsv (Get-BcPath $Ctx 'EntraID/ConditionalAccess/ConditionalAccessPolicy.csv') $rows) }
}

function Get-BcDevices {
    param($Ctx)
    $rows = foreach ($d in (Get-BcGraphAll (Get-BcUri 'v1.0' 'devices' @{ '$top' = 999 }))) {
        [pscustomobject][ordered]@{
            CreatedDateTime = $(if ($d.createdDateTime) { $d.createdDateTime } else { $d.registrationDateTime }); DeviceId = $d.deviceId; ObjectId = $d.id
            AccountEnabled = $d.accountEnabled; DeviceOwnership = $d.deviceOwnership; DisplayName = $d.displayName; EnrollmentType = $d.enrollmentType
            IsCompliant = $d.isCompliant; IsManaged = $d.isManaged; IsRooted = $d.isRooted; ManagementType = $d.managementType
            DeviceCategory = $d.deviceCategory; OperatingSystem = $d.operatingSystem; OperatingSystemVersion = $d.operatingSystemVersion
            Manufacturer = $d.manufacturer; Model = $d.model; LastSignInDateTime = $d.approximateLastSignInDateTime
        }
    }
    return @{ records = (Export-BcCsv (Get-BcPath $Ctx 'EntraID/Devices/Devices.csv') $rows) }
}

function Get-BcAlerts {
    param($Ctx)
    $rows = foreach ($a in (Get-BcGraphAll (Get-BcUri 'v1.0' 'security/alerts_v2' @{ '$filter' = (Get-BcFilterRange $Ctx 'createdDateTime'); '$top' = 500 }))) {
        $upns = @(@($a.evidence) | ForEach-Object { $_.userAccount.userPrincipalName } | Where-Object { $_ } | Sort-Object -Unique)
        $hosts = Join-BcValues (@($a.evidence) | ForEach-Object { $_.hostName } | Sort-Object -Unique)
        foreach ($u in $(if ($upns.Count) { $upns } else { @('') })) {
            [pscustomobject][ordered]@{
                Id = $a.id; Title = $a.title; Category = $a.category; Severity = $a.severity; Status = $a.status
                CreatedDateTime = $a.createdDateTime; EventDateTime = $a.firstActivityDateTime; LastModifiedDateTime = $a.lastUpdateDateTime
                AssignedTo = $a.assignedTo; Description = $a.description; DetectionSource = $a.detectionSource; AffectedUser = $u
                AffectedHost = $hosts; Provider = $a.serviceSource; Classification = $a.classification
            }
        }
    }
    return @{ records = (Export-BcCsv (Get-BcPath $Ctx 'EntraID/SecurityAlerts/SecurityAlerts.csv') $rows) }
}
