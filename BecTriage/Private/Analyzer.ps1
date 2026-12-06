# Shared analysis state: findings, flagged IPs, correlation windows and per-account baselines.

function New-BtAnalyzer {
    param($Evidence, $Ref, [hashtable]$Cfg, [string[]]$IocIps, [hashtable]$ExtraHosting, [string[]]$ExtraApps, [string[]]$TenantDomains)
    $hosting = @{}
    foreach ($k in $Ref.HostingAsns.Keys) { $hosting[[int]$k] = $Ref.HostingAsns[$k] }
    if ($ExtraHosting) { foreach ($k in $ExtraHosting.Keys) { $hosting[[int]$k] = $ExtraHosting[$k] } }
    $byTs = { if ($_.ts) { $_.ts } else { [datetime]::MinValue } }
    $A = [ordered]@{
        Cfg = $Cfg; Ref = $Ref
        Ual = [System.Collections.Generic.List[object]]@($Evidence.Ual | Sort-Object $byTs)
        Si = [System.Collections.Generic.List[object]]@($Evidence.SignIns | Sort-Object $byTs)
        Dir = [System.Collections.Generic.List[object]]@($Evidence.Directory | Sort-Object $byTs)
        Mail = [System.Collections.Generic.List[object]]@($Evidence.Mail | Sort-Object $byTs)
        Snap = $Evidence.Snap
        Findings = New-BtList
        Flagged = @{}          # ip -> HashSet of reasons
        Strong = [System.Collections.Generic.HashSet[string]]::new()   # IPs with at least one strong reason
        Windows = @{}          # user -> list of @{a; b; label}
        RuleStatus = @{}
        Notes = New-BtList
        Profile = @{}
        NameToUpn = @{}
        TenantDomains = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        Home = [System.Collections.Generic.HashSet[string]]::new([string[]]$Cfg.HomeCountries, [StringComparer]::OrdinalIgnoreCase)
        Ioc = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        Hosting = $hosting
        AbusedApps = @($Ref.AbusedApps) + @($ExtraApps | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
        SprayIps = @{}
        Admins = @{}           # upn -> list of roles
        Context = @{}          # upn -> list of context notes for the account card
    }
    $kw = @($Ref.Keywords | Sort-Object Length -Descending | ForEach-Object { [regex]::Escape($_) }) -join '|'
    $script:KeywordRegex = [regex]::new("(?<![a-z0-9])($kw)(?![a-z0-9])", 'IgnoreCase')
    foreach ($ip in @($IocIps)) { if ($ip) { [void]$A.Ioc.Add((ConvertTo-BtIp $ip)) } }
    foreach ($d in @($TenantDomains)) { if ($d) { [void]$A.TenantDomains.Add($d) } }
    $A.CollectedDomains = @($Evidence.Collections | ForEach-Object { $_.tenant_domains } | Where-Object { $_ })
    return $A
}

function Add-BtFinding {
    param(
        $A, [string]$Rule, [string]$Severity, [string]$User, $Ts, [string]$Title, [string]$Summary,
        [string]$Ip = '', [string[]]$Reasons = @(), $Evidence = $null, $Raw = $null, $Events = @(), [switch]$Window
    )
    $def = $A.Ref.Rules[$Rule]
    $f = [ordered]@{
        id = 'F{0:d4}' -f ($A.Findings.Count + 1); rule = $Rule; rule_name = $def[0]; severity = $Severity
        kind = $def[3]; user = "$User"; ts = $Ts; title = $Title; summary = $Summary; ip = "$Ip"
        reasons = [System.Collections.Generic.List[string]]@($Reasons | Where-Object { $_ })
        evidence = if ($Evidence) { $Evidence } else { [ordered]@{} }
        raw = $Raw; eids = [System.Collections.Generic.List[int]]::new(); mitre = $def[2]
    }
    foreach ($e in @($Events)) {
        if ($null -eq $e) { continue }
        if ($f.eids.Count -lt 500) { $f.eids.Add([int]$e.eid) }
        if ($null -eq $e.fids) { $e.fids = [System.Collections.Generic.List[string]]::new() }
        $e.fids.Add($f.id)
    }
    $A.Findings.Add($f)
    if ($Window -and $User -and $Ts -and (Get-BtSeverityRank $Severity) -ge 2) {
        Add-BtWindow $A $User $Ts "suspicious sign-in $($f.id)"
    }
    return $f
}

function Add-BtWindow {
    param($A, [string]$User, $Ts, [string]$Label)
    if (-not $A.Windows.ContainsKey($User)) { $A.Windows[$User] = New-BtList }
    $A.Windows[$User].Add(@{ a = $Ts; b = $Ts.AddHours($A.Cfg.WindowHours); label = $Label })
}

function Set-BtFlag {
    # -Weak: a reason that fits plenty of legitimate use on its own (a hosting network, an odd user agent).
    param($A, [string]$Ip, [string]$Reason, [switch]$Weak)
    if (-not $Ip) { return }
    if (-not $A.Flagged.ContainsKey($Ip)) { $A.Flagged[$Ip] = [System.Collections.Generic.HashSet[string]]::new() }
    [void]$A.Flagged[$Ip].Add($Reason)
    if (-not $Weak) { [void]$A.Strong.Add($Ip) }
}

function Test-BtCorroborated {
    # An address counts against an account once it has a strong reason, or two different weak ones.
    param($A, [string]$Ip)
    return [bool]($Ip -and $A.Flagged.ContainsKey($Ip) -and ($A.Strong.Contains($Ip) -or $A.Flagged[$Ip].Count -ge 2))
}

function Set-BtRuleStatus { param($A, [string]$Rule, [string]$Status, [string]$Note = '') $A.RuleStatus[$Rule] = @($Status, $Note) }

function Get-BtCorrelation {
    # Is this event tied to a suspicious sign-in by IP or by time? Returns @(hit, notes).
    param($A, [string]$User, $Ts, [string]$Ip)
    $notes = New-BtList; $hit = $false
    if ($Ip -and $A.Flagged.ContainsKey($Ip)) {
        $why = (@($A.Flagged[$Ip]) | Sort-Object) -join ', '
        if (Test-BtCorroborated $A $Ip) { $hit = $true; $notes.Add("client IP $Ip is flagged ($why)") }
        else { $notes.Add("client IP $Ip has one weak indicator ($why); not enough on its own to raise severity") }
    }
    if ($Ts -and $User -and $A.Windows.ContainsKey($User)) {
        $cover = @($A.Windows[$User] | Where-Object { $_.a -le $Ts -and $Ts -le $_.b })
        if ($cover.Count) {
            # anchor on the start of the most recent burst of suspicious sign-ins
            $latest = $cover[0].a; foreach ($w in $cover) { if ($w.a -gt $latest) { $latest = $w.a } }
            $best = $cover | Where-Object { $_.a -ge $latest.AddHours(-2) } | Sort-Object { $_.a } | Select-Object -First 1
            $notes.Add(('{0:N1} h after {1}' -f ($Ts - $best.a).TotalHours, $best.label))
            $hit = $true
        }
    }
    return @($hit, [string[]]$notes)
}

function Get-BtCorrelatedSeverity {
    param($A, [string]$Severity, [string]$User, $Ts, [string]$Ip)
    $c = Get-BtCorrelation $A $User $Ts $Ip
    $sev = if ($c[0]) { Step-BtSeverity $Severity } else { $Severity }
    return @($sev, $c[1])
}

function Test-BtExternal {
    param($A, [string]$Address)
    $dom = $Address.Split('@')[-1].ToLowerInvariant()
    foreach ($d in $A.TenantDomains) { if ($dom -eq $d -or $dom.EndsWith(".$d")) { return $false } }
    return $true
}

function Resolve-BtMailbox {
    param($A, $Value, [string]$Default)
    if (-not $Value) { return $Default }
    $s = "$Value"
    $found = @(Get-BtEmails $s)
    if ($found.Count) { return $found[0] }
    $s = $s.Split('\')[0].Trim()
    $s = $s.Split('/')[-1].Trim()
    if ($A.NameToUpn.ContainsKey($s)) { return $A.NameToUpn[$s] }
    return $Default
}

function Get-BtWhere {
    param($A, $S)
    $bits = @($S.city, $S.country) | Where-Object { $_ }
    $net = ''
    if ($S.asn) { $net = "AS$($S.asn)" + $(if ($A.Hosting.ContainsKey([int]$S.asn)) { " $($A.Hosting[[int]$S.asn])" } else { '' }) }
    return ($bits -join ', ') + $(if ($net) { " ($net)" } else { '' })
}

function Initialize-BtContext {
    param($A)
    # accounts per domain. Accounts that authenticate to the tenant (sign-ins, the user list) are the evidence;
    # audit-log user IDs are only a fallback because outside collaborators appear there under their own domains.
    $domains = @{}
    $count = { param($upn) if ("$upn" -match '@' -and "$upn" -notmatch '#ext#') { $d = "$upn".Split('@')[1].ToLowerInvariant()
        if (-not $domains.ContainsKey($d)) { $domains[$d] = [System.Collections.Generic.HashSet[string]]::new() }; [void]$domains[$d].Add("$upn".ToLowerInvariant()) } }
    foreach ($s in $A.Si) {
        if ($s.display -and $s.user -and -not $A.NameToUpn.ContainsKey($s.display)) { $A.NameToUpn[$s.display] = $s.user }
        if ($s.status -eq 'success') { & $count $s.user }
    }
    $usage = @{}
    foreach ($row in @(Get-BtSnap $A 'Users')) {
        if ($row['displayname'] -and $row['userprincipalname']) { $A.NameToUpn[$row['displayname']] = "$($row['userprincipalname'])".ToLowerInvariant() }
        if ("$($row['usertype'])" -ne 'Guest') { & $count $row['userprincipalname'] }
        $ul = "$($row['usagelocation'])".Trim().ToUpperInvariant(); if ($ul -match '^[A-Z]{2}$') { $usage[$ul] = 1 + $usage[$ul] }
    }
    if ($domains.Count -eq 0) { foreach ($e in $A.Ual) { & $count $e.user } }
    if ($A.TenantDomains.Count -eq 0) {
        # the tenant's verified domains, when the collection recorded them
        foreach ($d in @($A.CollectedDomains)) { if ($d) { [void]$A.TenantDomains.Add("$d".ToLowerInvariant()) } }
        foreach ($row in @(Get-BtSnap $A 'Domains')) {
            if ($row['id'] -and (Test-BtTrue $row['isverified'])) { [void]$A.TenantDomains.Add("$($row['id'])".ToLowerInvariant()) }
        }
        if ($A.TenantDomains.Count) { $A.Notes.Add("Tenant domains taken from the collected directory data: $((@($A.TenantDomains) | Sort-Object) -join ', ').") }
    }
    if ($A.TenantDomains.Count -eq 0 -and $domains.Count) {
        $all = [System.Collections.Generic.HashSet[string]]::new(); foreach ($set in $domains.Values) { $all.UnionWith($set) }
        $need = [math]::Max(1, [math]::Ceiling($A.Cfg.TenantDomainShare * $all.Count))
        $ranked = @($domains.GetEnumerator() | Sort-Object { $_.Value.Count } -Descending)
        $left = New-BtList
        foreach ($d in $ranked) {
            if ($d.Key -eq $ranked[0].Key -or ($d.Value.Count -ge $need -and $A.TenantDomains.Count -lt 10)) { [void]$A.TenantDomains.Add($d.Key) } else { $left.Add($d.Key) }
        }
        $A.Notes.Add("Tenant domains inferred from the accounts in the data: $((@($A.TenantDomains) | Sort-Object) -join ', '). " +
            $(if ($left.Count) { "Treated as external because few accounts use them: $((@($left | Select-Object -First 5)) -join ', ')$(if ($left.Count -gt 5) { ' and others' }). " } else { '' }) +
            'Addresses on any other domain count as external, so pass -TenantDomain if this list is wrong.')
    }
    # home country: the users' usage location is a directory fact an intruder's sign-ins cannot shift
    if (-not $A.Cfg.HomeExplicit) {
        $totalUsage = ($usage.Values | Measure-Object -Sum).Sum
        $topUsage = $usage.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 1
        if ($topUsage -and ($topUsage.Value / $totalUsage) -ge 0.5) {
            if (-not $A.Home.Contains($topUsage.Key) -or $A.Home.Count -ne 1) {
                $A.Home.Clear(); [void]$A.Home.Add($topUsage.Key)
                $A.Notes.Add("Home country set to $($topUsage.Key) from the users' usage location. Pass -HomeCountry to change it.")
            }
        }
        else {
            $seen = @{}; $n = 0
            foreach ($s in $A.Si) { if ($s.status -eq 'success' -and $s.country -and $s.user) { $k = "$($s.user)|$($s.country)"; if (-not $seen.ContainsKey($k)) { $seen[$k] = $s.country } } }
            $byCc = @($seen.Values | Group-Object | Sort-Object Count -Descending)
            if ($byCc.Count -and -not $A.Home.Contains($byCc[0].Name) -and ($byCc[0].Count / $seen.Count) -ge 0.6) {
                $A.Notes.Add("Most accounts sign in from $($byCc[0].Name), but the home country is $((@($A.Home) | Sort-Object) -join ', ') (the default). If users are based in $($byCc[0].Name), run again with -HomeCountry $($byCc[0].Name).")
            }
        }
    }
    foreach ($row in @(Get-BtSnap $A 'AdminRoles')) {
        $u = "$($row['username'] ?? $row['userprincipalname'])".ToLowerInvariant()
        if ($u) { if (-not $A.Admins.ContainsKey($u)) { $A.Admins[$u] = New-BtList }; $A.Admins[$u].Add("$($row['role'])") }
    }
    foreach ($row in @(Get-BtSnap $A 'RoleAssignments')) {
        $u = "$($row['userprincipalname'])".ToLowerInvariant()
        if ($u) { if (-not $A.Admins.ContainsKey($u)) { $A.Admins[$u] = New-BtList }; $A.Admins[$u].Add("$($row['rolename'])") }
    }
    # per-account sign-in baseline
    foreach ($s in $A.Si) {
        if (-not $A.Profile.ContainsKey($s.user)) {
            $A.Profile[$s.user] = @{ days = [System.Collections.Generic.HashSet[datetime]]::new(); countryDays = @{}; ipDays = @{}; asnDays = @{}; devDays = @{}; ok = 0; fail = 0 }
        }
        $p = $A.Profile[$s.user]
        if ($s.status -eq 'success' -and $s.ts) {
            $d = $s.ts.Date
            $p.ok++; [void]$p.days.Add($d)
            foreach ($pair in @(@('countryDays', $s.country), @('ipDays', $s.ip), @('asnDays', "$($s.asn)"))) {
                if ($pair[1]) {
                    if (-not $p[$pair[0]].ContainsKey($pair[1])) { $p[$pair[0]][$pair[1]] = [System.Collections.Generic.HashSet[datetime]]::new() }
                    [void]$p[$pair[0]][$pair[1]].Add($d)
                }
            }
            if ($s.device_id -and $s.compliant) {
                if (-not $p.devDays.ContainsKey($s.device_id)) { $p.devDays[$s.device_id] = [System.Collections.Generic.HashSet[datetime]]::new() }
                [void]$p.devDays[$s.device_id].Add($d)
            }
        }
        else { $p.fail++ }
    }
}

function Test-BtCommonCountry {
    param($A, [string]$User, [string]$Country)
    if (-not $Country -or $A.Home.Contains($Country)) { return $true }
    $p = $A.Profile[$User]
    if (-not $p -or $p.days.Count -eq 0) { return $false }
    $n = if ($p.countryDays.ContainsKey($Country)) { $p.countryDays[$Country].Count } else { 0 }
    return ($n / $p.days.Count) -ge $A.Cfg.RareCountryShare
}

function Test-BtKnownDevice {
    param($A, [string]$User, [string]$Device)
    $p = $A.Profile[$User]
    return [bool]($Device -and $p -and $p.devDays.ContainsKey($Device) -and $p.devDays[$Device].Count -ge 3)
}

function Test-BtKnownIp {
    param($A, [string]$User, [string]$Ip, [string]$Country)
    $p = $A.Profile[$User]
    return [bool]($p -and $p.ipDays.ContainsKey($Ip) -and $p.ipDays[$Ip].Count -ge $A.Cfg.KnownIpDays -and (Test-BtCommonCountry $A $User $Country))
}

function Test-BtUsualIp {
    # Is this the address the account works from on most of its active days (an office, home or fixed VPN exit)?
    param($A, [string]$User, [string]$Ip)
    $p = $A.Profile[$User]
    if (-not $p -or -not $Ip -or -not $p.ipDays.ContainsKey($Ip) -or $p.days.Count -eq 0) { return $false }
    $n = $p.ipDays[$Ip].Count
    return ($n -ge $A.Cfg.KnownIpDays -and ($n / $p.days.Count) -ge $A.Cfg.UsualShare)
}

function Test-BtUsualAsn {
    # Same test for the network, for accounts whose VPN hands out a different address each day.
    param($A, [string]$User, $Asn)
    $p = $A.Profile[$User]
    if (-not $p -or -not $Asn -or -not $p.asnDays.ContainsKey("$Asn") -or $p.days.Count -eq 0) { return $false }
    $n = $p.asnDays["$Asn"].Count
    return ($n -ge $A.Cfg.KnownIpDays -and ($n / $p.days.Count) -ge $A.Cfg.UsualShare)
}

function Add-BtContextNote {
    param($A, [string]$User, [string]$Note)
    if (-not $User) { return }
    if (-not $A.Context.ContainsKey($User)) { $A.Context[$User] = New-BtList }
    if (-not $A.Context[$User].Contains($Note)) { $A.Context[$User].Add($Note) }
}

function Get-BtSnap {
    # Rows of one snapshot type (nothing when that export was not loaded)
    param($A, [string]$Kind)
    if ($A.Snap.ContainsKey($Kind)) { foreach ($r in $A.Snap[$Kind]) { $r } }
}
