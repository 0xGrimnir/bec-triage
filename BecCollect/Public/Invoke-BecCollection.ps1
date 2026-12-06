$script:Sources = [ordered]@{
    # name           = @(service, description)
    SignIns          = @('Graph', 'Entra sign-ins, interactive and non-interactive (beta API)')
    DirectoryAudit   = @('Graph', 'Entra directory audit log (tenant-wide)')
    RiskDetections   = @('Graph', 'Identity Protection risk detections')
    RiskyUsers       = @('Graph', 'Identity Protection risky users')
    Domains          = @('Graph', 'Tenant domains (verified domains mark addresses as internal)')
    Users            = @('Graph', 'Users with password-change and sign-in activity')
    AdminRoles       = @('Graph', 'Directory role members')
    MFA              = @('Graph', 'MFA registration details')
    OAuth            = @('Graph', 'Delegated and application permission grants')
    ConditionalAccess = @('Graph', 'Conditional Access policies with grant controls')
    Devices          = @('Graph', 'Registered devices')
    Alerts           = @('Graph', 'Microsoft security alerts (alerts_v2)')
    AuditLog         = @('Exchange', 'Unified Audit Log for the accounts, plus tenant-wide Exchange admin actions')
    InboxRules       = @('Exchange', 'Inbox rules for the accounts and all shared mailboxes')
    TransportRules   = @('Exchange', 'Transport rules')
    MailboxConfig    = @('Exchange', 'Forwarding and audit configuration on every mailbox, audit bypass')
    MailboxPermissions = @('Exchange', 'FullAccess, SendAs, SendOnBehalf and Inbox permissions')
    MessageTrace     = @('Exchange', 'Message trace sent and received by the accounts (last 90 days)')
}

function Invoke-BecCollection {
    <#
    .SYNOPSIS
    Collect read-only evidence for a Microsoft 365 BEC investigation.

    .DESCRIPTION
    Gathers sign-ins, audit logs, message trace and configuration snapshots for the accounts under investigation
    (and the tenant-wide state that is cheap to pull) into one folder that Invoke-BecTriage reads directly.
    Only read operations are used. Every file is hashed into collection.json, with operator, tenant, time window
    and parameters; collection.log records each step. A failing source is logged and the rest continue.
    The manifest's own SHA-256 is returned and written to collection.json.sha256: note it in the case record.

    Connect first with Connect-BecTenant (or Connect-MgGraph / Connect-ExchangeOnline yourself).

    .PARAMETER UserPrincipalName
    Accounts under investigation. Omit only with -TenantWide.

    .PARAMETER StartDate
    Start of the window (UTC). Default: 30 days ago.

    .PARAMETER EndDate
    End of the window (UTC). Default: now.

    .PARAMETER Include
    Only these sources (see Get-BecCollectionSource).

    .PARAMETER Exclude
    Skip these sources.

    .PARAMETER AllMailboxes
    Collect inbox rules and mailbox permissions for every mailbox, not just the accounts and shared mailboxes.

    .PARAMETER TenantWide
    No account filter on sign-ins and the audit log. Can be very large.

    .EXAMPLE
    Invoke-BecCollection -UserPrincipalName dana@contoso.com -StartDate (Get-Date).AddDays(-30) -OutputPath .\INC-1042 -Case 'INC-1042'
    Invoke-BecTriage .\INC-1042 -OutputPath .\INC-1042-report
    #>
    [CmdletBinding()]
    param(
        [string[]]$UserPrincipalName,
        [datetime]$StartDate = [datetime]::UtcNow.AddDays(-30),
        [datetime]$EndDate = [datetime]::UtcNow,
        [string]$OutputPath,
        [string]$Case = '',
        [string[]]$Include,
        [string[]]$Exclude,
        [switch]$AllMailboxes,
        [switch]$TenantWide
    )
    if (-not $UserPrincipalName -and -not $TenantWide) { throw 'Name the accounts with -UserPrincipalName, or pass -TenantWide to collect for every account.' }
    foreach ($n in @($Include) + @($Exclude)) { if ($n -and -not $script:Sources.Contains($n)) { throw "Unknown source '$n'. Valid: $($script:Sources.Keys -join ', ')" } }
    $start = $StartDate.ToUniversalTime(); $end = $EndDate.ToUniversalTime()
    if ($StartDate.Kind -eq 'Unspecified') { $start = [datetime]::SpecifyKind($StartDate, 'Utc') }
    if ($EndDate.Kind -eq 'Unspecified') { $end = [datetime]::SpecifyKind($EndDate, 'Utc') }
    if ($end -le $start) { throw 'EndDate must be after StartDate.' }
    if (-not $OutputPath) { $OutputPath = Join-Path (Get-Location) ('BecCollect-{0:yyyyMMdd-HHmmss}' -f (Get-Date)) }
    if ((Test-Path $OutputPath) -and (Get-ChildItem $OutputPath -Force | Select-Object -First 1)) { throw "Output folder is not empty: $OutputPath. Use a new folder per collection." }

    $users = @($UserPrincipalName | Where-Object { $_ } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Sort-Object -Unique)
    $Ctx = New-BcContext -OutDir $OutputPath -Start $start -End $end -Users $users -Case $Case
    $graphOk = Test-BcGraphConnected; $exoOk = Test-BcExoConnected
    if (-not $graphOk) { Write-BcLog $Ctx 'WARN' 'Not connected to Microsoft Graph; Graph sources will be skipped.' }
    if (-not $exoOk) { Write-BcLog $Ctx 'WARN' 'Not connected to Exchange Online; Exchange sources will be skipped.' }

    $runners = @{
        SignIns = { Get-BcSignIns $Ctx }; DirectoryAudit = { Get-BcDirectoryAudit $Ctx }; RiskDetections = { Get-BcRiskDetections $Ctx }
        RiskyUsers = { Get-BcRiskyUsers $Ctx }; Domains = { Get-BcDomains $Ctx }; Users = { Get-BcUsers $Ctx }; AdminRoles = { Get-BcAdminRoles $Ctx }; MFA = { Get-BcMfa $Ctx }
        OAuth = { Get-BcOAuth $Ctx }; ConditionalAccess = { Get-BcConditionalAccess $Ctx }; Devices = { Get-BcDevices $Ctx }; Alerts = { Get-BcAlerts $Ctx }
        AuditLog = { Get-BcAuditLog $Ctx -TenantWide:$TenantWide }; InboxRules = { Get-BcInboxRules $Ctx -All:$AllMailboxes }
        TransportRules = { Get-BcTransportRules $Ctx }; MailboxConfig = { Get-BcMailboxConfig $Ctx }
        MailboxPermissions = { Get-BcMailboxPermissions $Ctx -All:$AllMailboxes }; MessageTrace = { Get-BcMessageTrace $Ctx }
    }
    $i = 0; $names = @($script:Sources.Keys | Where-Object { (-not $Include -or $_ -in $Include) -and $_ -notin $Exclude })
    foreach ($name in $names) {
        $i++
        Write-Progress -Activity 'BecCollect' -Status $name -PercentComplete (100 * $i / $names.Count)
        $svc = $script:Sources[$name][0]
        if (($svc -eq 'Graph' -and -not $graphOk) -or ($svc -eq 'Exchange' -and -not $exoOk)) {
            $Ctx.Sources[$name] = [ordered]@{ status = 'skipped'; records = 0; note = "not connected to $svc"; seconds = 0 }
            continue
        }
        Invoke-BcSource $Ctx $name $runners[$name]
    }
    Write-Progress -Activity 'BecCollect' -Completed
    $params = [ordered]@{ UserPrincipalName = $users; StartDate = Format-BcIso $start; EndDate = Format-BcIso $end
                          Include = @($Include); Exclude = @($Exclude); AllMailboxes = [bool]$AllMailboxes; TenantWide = [bool]$TenantWide }
    $m = Write-BcManifest $Ctx $params
    [pscustomobject]@{
        PSTypeName = 'BecCollect.Result'
        OutputPath = $Ctx.OutDir
        Files = @($m.files).Count
        ManifestSha256 = $m['manifest_sha256']
        Sources = @($m.sources.GetEnumerator() | ForEach-Object { [pscustomobject]@{ Source = $_.Key; Status = $_.Value.status; Records = $_.Value.records; Note = $_.Value.note } })
    }
}

function Get-BecCollectionSource {
    <#
    .SYNOPSIS
    List the sources Invoke-BecCollection can collect.
    #>
    [CmdletBinding()] param()
    foreach ($k in $script:Sources.Keys) { [pscustomobject]@{ Source = $k; Service = $script:Sources[$k][0]; Collects = $script:Sources[$k][1] } }
}

function Test-BecCollectorAccess {
    <#
    .SYNOPSIS
    Check which sources the current connections can read, before collecting.

    .DESCRIPTION
    Makes one minimal read per source and reports OK, Denied, or the error. Nothing is written.
    #>
    [CmdletBinding()] param([switch]$Quick)
    $graphOk = Test-BcGraphConnected; $exoOk = Test-BcExoConnected
    $probe = {
        param($name, $svc, [scriptblock]$call)
        if (($svc -eq 'Graph' -and -not $graphOk) -or ($svc -eq 'Exchange' -and -not $exoOk)) { return [pscustomobject]@{ Source = $name; Status = 'Not connected'; Detail = "connect to $svc first" } }
        try { $null = & $call; [pscustomobject]@{ Source = $name; Status = 'OK'; Detail = '' } }
        catch {
            $code = Get-BcHttpStatus $_
            $st = if ($code -eq 403 -or "$($_.Exception.Message)" -match '(?i)forbidden|denied|not authorized|insufficient|permission') { 'Denied' } else { 'Error' }
            [pscustomobject]@{ Source = $name; Status = $st; Detail = ("$($_.Exception.Message)" -split "`n")[0] }
        }
    }
    $g = { param($p) Invoke-BcGraph -Uri "https://graph.microsoft.com/$p" -MaxAttempts 2 }
    $now = [datetime]::UtcNow
    $f = "createdDateTime ge $($now.AddHours(-1).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"))"
    $checks = [ordered]@{
        SignIns = @('Graph', { & $g "beta/auditLogs/signIns?`$top=1&`$filter=$([uri]::EscapeDataString($f))" })
        DirectoryAudit = @('Graph', { & $g 'v1.0/auditLogs/directoryAudits?$top=1' })
        RiskDetections = @('Graph', { & $g 'v1.0/identityProtection/riskDetections?$top=1' })
        RiskyUsers = @('Graph', { & $g 'v1.0/identityProtection/riskyUsers?$top=1' })
        Domains = @('Graph', { & $g 'v1.0/domains' })
        Users = @('Graph', { & $g 'v1.0/users?$top=1&$select=id,signInActivity' })
        AdminRoles = @('Graph', { & $g 'v1.0/directoryRoles?$top=1' })
        MFA = @('Graph', { & $g 'v1.0/reports/authenticationMethods/userRegistrationDetails?$top=1' })
        OAuth = @('Graph', { & $g 'v1.0/oauth2PermissionGrants?$top=1' })
        ConditionalAccess = @('Graph', { & $g 'v1.0/identity/conditionalAccess/policies?$top=1' })
        Devices = @('Graph', { & $g 'v1.0/devices?$top=1' })
        Alerts = @('Graph', { & $g 'v1.0/security/alerts_v2?$top=1' })
        AuditLog = @('Exchange', { Search-UnifiedAuditLog -StartDate $now.AddHours(-1) -EndDate $now -ResultSize 1 -ErrorAction Stop })
        InboxRules = @('Exchange', { Get-EXOMailbox -ResultSize 1 -ErrorAction Stop | ForEach-Object { Get-InboxRule -Mailbox $_.UserPrincipalName -ErrorAction Stop } })
        TransportRules = @('Exchange', { Get-TransportRule -ResultSize 1 -ErrorAction Stop })
        MailboxConfig = @('Exchange', { Get-MailboxAuditBypassAssociation -ResultSize 1 -ErrorAction Stop })
        MailboxPermissions = @('Exchange', { Get-EXOMailbox -ResultSize 1 -ErrorAction Stop | ForEach-Object { Get-MailboxPermission -Identity $_.UserPrincipalName -ErrorAction Stop } })
        MessageTrace = @('Exchange', { Get-MessageTraceV2 -StartDate $now.AddHours(-1) -EndDate $now -ResultSize 1 -ErrorAction Stop })
    }
    $names = if ($Quick) { @('SignIns', 'DirectoryAudit', 'AuditLog', 'MessageTrace') } else { @($checks.Keys) }
    foreach ($n in $names) { & $probe $n $checks[$n][0] $checks[$n][1] }
}
