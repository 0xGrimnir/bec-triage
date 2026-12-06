function Invoke-BecTriage {
    <#
    .SYNOPSIS
    Triage Microsoft 365 business email compromise from exported logs and configuration snapshots.

    .DESCRIPTION
    Reads Unified Audit Log, Entra ID sign-in and directory audit logs, message trace, and configuration snapshots
    (inbox rules, transport rules, OAuth grants, MFA status, Conditional Access, mailbox permissions, mailbox audit
    status, risky users and risk detections, users, roles, devices, security alerts). Microsoft-Extractor-Suite output
    and hand exports are both recognised by content.

    Detections are correlated through flagged IP addresses and time windows after suspicious sign-ins, each account is
    scored, and a self-contained HTML report is written with findings.json, findings.csv and timeline.csv.
    Findings are leads for an analyst to verify, not conclusions. No network access is used.

    .PARAMETER Path
    Files or folders to read. Folders are searched recursively for .csv, .json, .jsonl and .ndjson files.

    .PARAMETER OutputPath
    Folder for the report. Defaults to .\BecTriage-<timestamp>.

    .PARAMETER Case
    Case name shown on the report.

    .PARAMETER HomeCountry
    ISO country codes where users normally are. When omitted, the users' usage location is used if a user
    export is loaded; otherwise US.

    .PARAMETER TenantDomain
    The tenant's own domains. When omitted, the verified domains recorded by BecCollect are used; failing
    that, they are inferred from the accounts in the data.

    .PARAMETER IocFile
    Text file with one known-bad IP per line (# comments allowed).

    .PARAMETER HostingAsn
    Extra hosting ASNs, e.g. @{ 12345 = 'ExampleHost' }.

    .PARAMETER AbusedApp
    Extra OAuth app names to treat as known-abused.

    .PARAMETER Since
    Ignore events before this UTC time.

    .PARAMETER Until
    Ignore events after this UTC time.

    .PARAMETER WindowHours
    Hours after a suspicious sign-in in which activity is correlated. Default 24.

    .PARAMETER NoHtml
    Write JSON and CSV only.

    .PARAMETER PassThru
    Return the full report object instead of the summary.

    .EXAMPLE
    Invoke-BecTriage -Path .\Output -OutputPath .\INC-1042 -Case 'INC-1042 Contoso AP' -TenantDomain contoso.com

    .EXAMPLE
    Invoke-BecTriage .\samples -OutputPath .\demo
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)] [string[]]$Path,
        [string]$OutputPath,
        [string]$Case = '',
        [string[]]$HomeCountry,
        [string[]]$TenantDomain,
        [string]$IocFile,
        [hashtable]$HostingAsn,
        [string[]]$AbusedApp,
        [datetime]$Since,
        [datetime]$Until,
        [ValidateRange(1, 720)] [int]$WindowHours,
        [switch]$NoHtml,
        [switch]$PassThru
    )
    $run = Invoke-BtAnalysis -Path $Path -Case $Case -Options $PSBoundParameters
    $report = $run.Report
    if (-not $OutputPath) { $OutputPath = Join-Path (Get-Location) ("BecTriage-{0:yyyyMMdd-HHmmss}" -f (Get-Date)) }
    Export-BtReport -Report $report -OutDir $OutputPath -NoHtml:$NoHtml -TemplatePath (Join-Path $script:ModuleRoot 'Templates/report.html')

    if ($PassThru) { return $report }
    $c = $report.meta.counts
    [pscustomobject]@{
        PSTypeName = 'BecTriage.Result'
        Report = if ($NoHtml) { $null } else { (Resolve-Path (Join-Path $OutputPath 'report.html')).Path }
        OutputPath = (Resolve-Path $OutputPath).Path
        Records = $c.audit + $c.directory + $c.signins + $c.mail
        Findings = $c.findings; Posture = $c.posture
        Critical = $c.severity.critical; High = $c.severity.high
        Accounts = @($report.users | ForEach-Object { [pscustomobject]@{ Score = $_.score; Verdict = $_.verdict; Account = $_.user } })
    }
}

function Update-BtFindingIds {
    # Number findings in time order (snapshot findings without a time go last) and fix every reference.
    param($A)
    $sorted = @($A.Findings | Sort-Object { if ($_.ts) { $_.ts } else { [datetime]::MaxValue } }, { $_.id })
    $map = @{}; $i = 1
    foreach ($f in $sorted) { $map[$f.id] = 'F{0:d4}' -f $i; $i++ }
    $fix = { param($s) [regex]::Replace("$s", '\bF\d{4}\b', { param($m) if ($map.ContainsKey($m.Value)) { $map[$m.Value] } else { $m.Value } }) }
    foreach ($f in $sorted) {
        $f.id = $map[$f.id]
        $f.summary = & $fix $f.summary
        for ($j = 0; $j -lt $f.reasons.Count; $j++) { $f.reasons[$j] = & $fix $f.reasons[$j] }
    }
    foreach ($e in (@($A.Ual) + @($A.Si) + @($A.Dir) + @($A.Mail))) {
        if ($e.fids) { for ($j = 0; $j -lt $e.fids.Count; $j++) { $e.fids[$j] = $map[$e.fids[$j]] } }
    }
    $A.Findings = [System.Collections.Generic.List[object]]$sorted
}

function Invoke-BtAnalysis {
    # Load, de-duplicate, filter and analyse evidence in memory. Used by Invoke-BecTriage and the MCP server.
    param([string[]]$Path, [string]$Case = '', [hashtable]$Options = @{}, [switch]$Quiet)
    $started = [datetime]::UtcNow
    $ref = Get-BtReference
    $cfg = @{}; foreach ($k in $ref.Defaults.Keys) { $cfg[$k] = $ref.Defaults[$k] }
    $HomeCountry = $Options['HomeCountry']; $WindowHours = $Options['WindowHours']; $IocFile = $Options['IocFile']
    $HostingAsn = $Options['HostingAsn']; $AbusedApp = $Options['AbusedApp']; $TenantDomain = $Options['TenantDomain']
    if ($HomeCountry) { $cfg.HomeCountries = @($HomeCountry | ForEach-Object { $_.ToUpperInvariant() }) }
    $cfg.HomeExplicit = [bool]$HomeCountry
    if ($WindowHours) { $cfg.WindowHours = $WindowHours }

    $warnings = New-BtList
    $warn = { param($m) $warnings.Add($m); if (-not $Quiet) { Write-Warning $m } }

    Write-Verbose 'Reading evidence'
    $ev = Import-BtEvidence -Path $Path -Ref $ref -Warn $warn

    # de-duplicate overlapping exports
    $dedupe = {
        param($list, [scriptblock]$key)
        $seen = [System.Collections.Generic.HashSet[string]]::new(); $out = New-BtList; $n = 0
        foreach ($e in $list) { $k = & $key $e; if ($k -and -not $seen.Add($k)) { $n++; continue }; $out.Add($e) }
        return @($out, $n)
    }
    $r = & $dedupe $ev.Ual { param($e) "$(Get-BtValue $e.data 'Id')" }; $ev.Ual = $r[0]; $du = $r[1]
    $r = & $dedupe $ev.SignIns { param($s) if ($s.rid) { "$($s.rid)|$(Format-BtIso $s.ts)|$($s.ip)|$($s.user)" } }; $ev.SignIns = $r[0]; $ds = $r[1]
    $r = & $dedupe $ev.Directory { param($d) "$(Get-BtValue $d.raw 'id')" }; $ev.Directory = $r[0]; $dd = $r[1]
    $r = & $dedupe $ev.Mail { param($m) if ($m.traceId) { "$($m.traceId)|$($m.recipient)|$(Format-BtIso $m.ts)" } }; $ev.Mail = $r[0]; $dm = $r[1]
    if ($du + $ds + $dd + $dm) { & $warn "Removed duplicate records (overlapping exports): $du audit, $ds sign-in, $dd directory, $dm message trace" }

    if ($Options.ContainsKey('Since') -or $Options.ContainsKey('Until')) {
        $lo = if ($Options.ContainsKey('Since')) { ConvertTo-BtUtc $Options['Since'] } else { [datetime]::MinValue }
        $hi = if ($Options.ContainsKey('Until')) { ConvertTo-BtUtc $Options['Until'] } else { [datetime]::MaxValue }
        if ($Options.ContainsKey('Until') -and $hi.TimeOfDay -eq [timespan]::Zero) { $hi = $hi.AddDays(1).AddTicks(-1) }
        foreach ($k in 'Ual', 'SignIns', 'Directory', 'Mail') {
            $ev[$k] = [System.Collections.Generic.List[object]]@($ev[$k] | Where-Object { $_.ts -and $_.ts -ge $lo -and $_.ts -le $hi })
        }
        # event-like snapshots follow the same bounds; state snapshots (rules, grants, users...) do not
        foreach ($k in @{ RiskDetections = @('activitydatetime', 'detecteddatetime'); SecurityAlerts = @('eventdatetime', 'createddatetime') }.GetEnumerator()) {
            if (-not $ev.Snap.ContainsKey($k.Key)) { continue }
            $ev.Snap[$k.Key] = [System.Collections.Generic.List[object]]@($ev.Snap[$k.Key] | Where-Object {
                $row = $_; $t = ConvertTo-BtUtc ($k.Value | ForEach-Object { $row[$_] } | Where-Object { $_ } | Select-Object -First 1)
                $t -and $t -ge $lo -and $t -le $hi })
        }
    }
    $missing = @(@($ev.Ual) + @($ev.SignIns) + @($ev.Directory) + @($ev.Mail) | Where-Object { -not $_.ts }).Count
    if ($missing) { & $warn "$missing record(s) had no parseable timestamp and are excluded from time-based checks" }
    if (-not ($ev.Ual.Count + $ev.SignIns.Count + $ev.Directory.Count + $ev.Mail.Count + $ev.Snap.Count)) {
        throw 'No usable records found. Check that the inputs are Microsoft 365 / Entra ID exports (see docs/input-formats.md).'
    }

    $iocs = @(if ($IocFile) { Get-Content -LiteralPath $IocFile | ForEach-Object { ($_ -split '#')[0].Trim() } | Where-Object { $_ } })
    $A = New-BtAnalyzer -Evidence $ev -Ref $ref -Cfg $cfg -IocIps $iocs -ExtraHosting $HostingAsn -ExtraApps $AbusedApp -TenantDomains $TenantDomain
    Merge-BtDirectory $A
    $i = 0
    foreach ($e in (@(@($A.Ual) + @($A.Si) + @($A.Dir) + @($A.Mail)) | Sort-Object { if ($_.ts) { $_.ts } else { [datetime]::MinValue } })) { $e.eid = $i++ }

    Write-Verbose 'Analysing'
    Initialize-BtContext $A
    Invoke-BtSignInRules $A
    Invoke-BtRiskRules $A
    Add-BtSignInWindows $A
    Invoke-BtDirectoryRules $A
    if ($A.Ual.Count) {
        Invoke-BtInboxRuleRules $A; Invoke-BtMailboxConfigRules $A; Invoke-BtSearchRules $A
        Invoke-BtMassDeleteRules $A; Invoke-BtSharingRules $A; Invoke-BtFlaggedActivityRules $A
    }
    else {
        foreach ($k in @($ref.Rules.Keys | Where-Object { $_ -like 'MBX-*' -or $_ -eq 'SP-ANON-LINK' })) { Set-BtRuleStatus $A $k 'skipped' 'no mailbox audit records loaded' }
    }
    Invoke-BtSnapshotRules $A
    if ($A.Snap.ContainsKey('InboxRules')) { Set-BtRuleStatus $A 'MBX-INBOX-RULE' $(if ($A.Ual.Count) { 'ran' } else { 'partial' }) $(if ($A.Ual.Count) { '' } else { 'inbox rule snapshot only; no audit log' }) }
    elseif ($A.Ual.Count) { Set-BtRuleStatus $A 'MBX-INBOX-RULE' 'ran' }
    if ($A.Snap.ContainsKey('TransportRules') -and -not $A.Ual.Count) { Set-BtRuleStatus $A 'MBX-TRANSPORT' 'partial' 'transport rule snapshot only' }
    Invoke-BtAlertRules $A
    Invoke-BtMailRules $A
    Update-BtFindingIds $A

    $runtime = [math]::Round(([datetime]::UtcNow - $started).TotalSeconds, 1)
    $report = New-BtReport -A $A -Evidence $ev -Warnings $warnings -Meta @{ case = $Case; version = $script:ModuleVersion; runtime_s = $runtime; inputs = @($Path) }
    return @{ A = $A; Evidence = $ev; Report = $report }
}
