function Import-BecEvidence {
    <#
    .SYNOPSIS
    Load and normalise evidence files without analysing them.

    .DESCRIPTION
    Returns the normalised records BecTriage works from: audit events, sign-ins, directory changes, message trace
    and configuration snapshots, plus a description of every input file (detected type, record count, SHA-256).
    Useful for checking what a collection contains before running Invoke-BecTriage, or for ad-hoc queries.

    .EXAMPLE
    $ev = Import-BecEvidence .\Output
    $ev.Inputs | Format-Table file, kind, records
    $ev.SignIns | Where-Object { $_.country -eq 'NG' } | Select-Object ts, user, ip, app
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory, Position = 0)] [string[]]$Path)
    $ev = Import-BtEvidence -Path $Path -Ref (Get-BtReference) -Warn { param($m) Write-Warning $m }
    [pscustomobject]@{
        PSTypeName = 'BecTriage.Evidence'
        Inputs = @($ev.Inputs | ForEach-Object { [pscustomobject]$_ })
        Audit = $ev.Ual; SignIns = $ev.SignIns; Directory = $ev.Directory; MessageTrace = $ev.Mail
        Snapshots = $ev.Snap
    }
}

function Get-BecTriageRule {
    <#
    .SYNOPSIS
    List the detections BecTriage runs.
    .EXAMPLE
    Get-BecTriageRule | Where-Object Kind -eq posture
    #>
    [CmdletBinding()]
    param()
    $ref = Get-BtReference
    foreach ($k in $ref.Rules.Keys) {
        $d = $ref.Rules[$k]
        [pscustomobject]@{ Rule = $k; Detects = $d[0]; Source = $d[1]; Mitre = $d[2]; Kind = $d[3] }
    }
}
