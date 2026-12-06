# Sign-in log detections and Identity Protection risk detections.

function Invoke-BtSignInRules {
    param($A)
    $cfg = $A.Cfg; $ref = $A.Ref
    $siRules = @($ref.Rules.Keys | Where-Object { $_ -like 'SI-*' })
    if ($A.Si.Count -eq 0) { foreach ($r in $siRules) { Set-BtRuleStatus $A $r 'skipped' 'no sign-in data loaded' }; return }
    $ok = [System.Collections.Generic.List[object]]@($A.Si | Where-Object { $_.status -eq 'success' -and $_.ts })
    $hasGeo = [bool]($A.Si | Where-Object { $_.country } | Select-Object -First 1)
    $hasAsn = [bool]($A.Si | Where-Object { $_.asn } | Select-Object -First 1)
    $hasSess = [bool]($A.Si | Where-Object { $_.session } | Select-Object -First 1)
    $hasRisk = [bool]($A.Si | Where-Object { ($_.risk_level -and $_.risk_level -ne 'none') -or $_.risk_events.Count } | Select-Object -First 1)

    # ---- password spray / brute force
    $fails = @($A.Si | Where-Object { $_.ts -and $_.code -in $ref.PasswordFailureCodes })
    $byIp = $fails | Group-Object { $_.ip }
    $win = [timespan]::FromMinutes($cfg.SprayWindowMin)
    foreach ($g in $byIp) {
        if (-not $g.Name) { continue }
        $evs = @($g.Group); $cnt = @{}; $j = 0; $best = 0
        foreach ($e in $evs) {
            $cnt[$e.user] = 1 + $cnt[$e.user]
            while ($evs[$j].ts -lt $e.ts - $win) {
                $cnt[$evs[$j].user]--; if ($cnt[$evs[$j].user] -le 0) { $cnt.Remove($evs[$j].user) }; $j++
            }
            $best = [math]::Max($best, $cnt.Count)
        }
        if ($best -ge $cfg.SprayMinUsers) {
            $users = @($evs.user | Sort-Object -Unique)
            $missing = @($evs | Where-Object { $_.code -eq 50034 } | ForEach-Object user | Sort-Object -Unique)
            # an office or VPN exit: the accounts that failed here also work from here on most days
            $usual = @($users | Where-Object { Test-BtUsualIp $A $_ $g.Name })
            if ($usual.Count -ge [math]::Ceiling($users.Count / 2)) {
                [void](Add-BtFinding $A 'SI-SPRAY' 'low' '' $evs[0].ts "Password failures from a shared address $($g.Name)" `
                    ("{0} failed sign-ins against {1} accounts from {2}, {3} to {4}. {5} of those accounts sign in from this address on most of their active days, so this reads as mistyped or expired passwords behind an office or VPN exit rather than a spray." -f `
                        $evs.Count, $users.Count, (Get-BtWhere $A $evs[0]), (Format-BtHuman $evs[0].ts), (Format-BtHuman $evs[-1].ts), $usual.Count) `
                    -Ip $g.Name -Reasons @("usual address for $($usual.Count) of the $($users.Count) accounts; not treated as an attack source") -Events $evs `
                    -Evidence ([ordered]@{ 'accounts' = $users; first = Format-BtIso $evs[0].ts; last = Format-BtIso $evs[-1].ts }))
                continue
            }
            $reasons = @("up to $best distinct accounts failed within $($cfg.SprayWindowMin) min")
            if ($missing.Count) { $reasons += "$($missing.Count) targeted accounts do not exist (username guessing)" }
            $f = Add-BtFinding $A 'SI-SPRAY' 'high' '' $evs[0].ts "Password spray from $($g.Name)" `
                ("{0} failed sign-ins against {1} accounts from {2}, {3} to {4}." -f $evs.Count, $users.Count, (Get-BtWhere $A $evs[0]), (Format-BtHuman $evs[0].ts), (Format-BtHuman $evs[-1].ts)) `
                -Ip $g.Name -Reasons $reasons -Events $evs -Evidence ([ordered]@{
                    'accounts targeted' = $users; 'client apps' = @($evs.client_app | Where-Object { $_ } | Sort-Object -Unique)
                    'user agents' = @($evs.ua | Where-Object { $_ } | Sort-Object -Unique | Select-Object -First 5)
                    first = Format-BtIso $evs[0].ts; last = Format-BtIso $evs[-1].ts })
            $A.SprayIps[$g.Name] = @{ ts = $evs[0].ts; f = $f }
            Set-BtFlag $A $g.Name 'password spray source'
        }
    }
    Set-BtRuleStatus $A 'SI-SPRAY' 'ran'

    $bw = [timespan]::FromMinutes($cfg.BruteWindowMin)
    foreach ($g in ($fails | Where-Object { -not $A.SprayIps.ContainsKey($_.ip) } | Group-Object { "$($_.user)|$($_.ip)" })) {
        $evs = @($g.Group); $j = 0
        for ($i = 0; $i -lt $evs.Count; $i++) {
            while ($evs[$j].ts -lt $evs[$i].ts - $bw) { $j++ }
            if ($i - $j + 1 -ge $cfg.BruteMinFailures) {
                $u = $evs[0].user; $ip = $evs[0].ip
                if (Test-BtUsualIp $A $u $ip) {
                    [void](Add-BtFinding $A 'SI-BRUTE' 'low' $u $evs[0].ts "Repeated password failures for $u from their usual address" `
                        "$($evs.Count) failed password attempts from $ip ($(Get-BtWhere $A $evs[0])), where this account signs in on most of its active days. Usually a device or app still using an old password." -Ip $ip `
                        -Reasons @('usual address for the account; not treated as an attack source') -Events $evs `
                        -Evidence ([ordered]@{ first = Format-BtIso $evs[0].ts; last = Format-BtIso $evs[-1].ts; attempts = $evs.Count }))
                    break
                }
                $f = Add-BtFinding $A 'SI-BRUTE' 'medium' $u $evs[0].ts "Password guessing against $u" `
                    "$($evs.Count) failed password attempts from $ip ($(Get-BtWhere $A $evs[0]))." -Ip $ip `
                    -Reasons @("at least $($cfg.BruteMinFailures) failures within $($cfg.BruteWindowMin) min") -Events $evs `
                    -Evidence ([ordered]@{ first = Format-BtIso $evs[0].ts; last = Format-BtIso $evs[-1].ts; attempts = $evs.Count })
                $A.SprayIps[$ip] = @{ ts = $evs[0].ts; f = $f }
                Set-BtFlag $A $ip 'password guessing source'
                break
            }
        }
    }
    Set-BtRuleStatus $A 'SI-BRUTE' 'ran'

    $seen = @{}
    foreach ($s in $ok) {
        if ($A.SprayIps.ContainsKey($s.ip) -and $s.ts -ge $A.SprayIps[$s.ip].ts.AddHours(-1)) {
            $key = "$($s.user)|$($s.ip)"; if ($seen[$key]) { continue }; $seen[$key] = 1
            $src = $A.SprayIps[$s.ip].f
            [void](Add-BtFinding $A 'SI-SPRAY-SUCCESS' 'critical' $s.user $s.ts "$($s.user) signed in from the IP that was spraying passwords" `
                "Successful sign-in to $(if ($s.app) { $s.app } else { 'an app' }) via $(if ($s.client_app) { $s.client_app } else { 'unknown client' }) from $($s.ip) ($(Get-BtWhere $A $s)) after the failures in $($src.id)." `
                -Ip $s.ip -Reasons @("source IP is the subject of $($src.id)") -Raw $s.raw -Events @($s) -Window `
                -Evidence ([ordered]@{ app = $s.app; 'client app' = $s.client_app; 'user agent' = $s.ua }))
        }
    }
    Set-BtRuleStatus $A 'SI-SPRAY-SUCCESS' 'ran'

    # ---- MFA fatigue
    $fw = [timespan]::FromMinutes($cfg.FatigueWindowMin)
    $den = $A.Si | Where-Object { $_.ts -and ($_.code -in $ref.MfaDeniedCodes -or $_.auth_detail -match 'mfa denied') } | Group-Object { $_.user }
    foreach ($g in $den) {
        $evs = @($g.Group); $clusters = New-BtList; $cur = New-BtList; $cur.Add($evs[0])
        for ($i = 1; $i -lt $evs.Count; $i++) {
            if ($evs[$i].ts - $cur[-1].ts -le $fw) { $cur.Add($evs[$i]) } else { $clusters.Add($cur); $cur = New-BtList; $cur.Add($evs[$i]) }
        }
        $clusters.Add($cur)
        foreach ($c in $clusters) {
            if ($c.Count -lt $cfg.FatigueMinDenials) { continue }
            $ips = @($c.ip | Sort-Object -Unique)
            if (-not @($ips | Where-Object { -not (Test-BtUsualIp $A $g.Name $_) }).Count) {
                [void](Add-BtFinding $A 'SI-MFA-FATIGUE' 'low' $g.Name $c[0].ts "Repeated MFA failures for $($g.Name) from their usual address" `
                    ("{0} MFA prompts failed between {1} and {2} from {3}, where this account signs in on most of its active days. More likely the user struggling with a prompt than an intruder; confirm with them." -f `
                        $c.Count, (Format-BtHuman $c[0].ts), (Format-BtHuman $c[-1].ts), ($ips -join ', ')) `
                    -Ip $ips[0] -Reasons @('usual address for the account; not treated as an attack source') -Events @($c) `
                    -Evidence ([ordered]@{ denials = $c.Count; 'source IPs' = $ips; first = Format-BtIso $c[0].ts; last = Format-BtIso $c[-1].ts }))
                continue
            }
            $after = @($ok | Where-Object { $_.user -eq $g.Name -and $_.ip -in $ips -and $_.ts -ge $c[-1].ts -and $_.ts -le $c[-1].ts.AddHours(3) })
            foreach ($ip in $ips) { Set-BtFlag $A $ip 'MFA fatigue source' }
            $sev = if ($after.Count) { 'critical' } else { 'high' }
            [void](Add-BtFinding $A 'SI-MFA-FATIGUE' $sev $g.Name $c[0].ts ("MFA fatigue against $($g.Name)" + $(if ($after.Count) { ' — then a successful sign-in' } else { '' })) `
                (("{0} MFA prompts denied between {1} and {2} from {3} ({4}). The password step succeeded, so the attacker has the password." -f `
                    $c.Count, (Format-BtHuman $c[0].ts), (Format-BtHuman $c[-1].ts), ($ips -join ', '), (Get-BtWhere $A $c[0])) +
                $(if ($after.Count) { ' A sign-in from the same IP then succeeded.' } else { ' No success from that IP followed.' })) `
                -Ip $ips[0] -Reasons @('first factor (password) accepted before each MFA prompt') -Events (@($c) + $after) -Window:($after.Count -gt 0) `
                -Evidence ([ordered]@{ denials = $c.Count; 'source IPs' = $ips; first = Format-BtIso $c[0].ts; last = Format-BtIso $c[-1].ts }))
        }
    }
    Set-BtRuleStatus $A 'SI-MFA-FATIGUE' 'ran'

    # ---- per-sign-in checks
    $seen = @{ ioc = @{}; risk = @{}; host = @{}; cc = @{}; ua = @{} }
    foreach ($s in $ok) {
        $u = $s.user; $ip = $s.ip; $cc = $s.country
        if ($A.Ioc.Contains($ip) -and -not $seen.ioc["$u|$ip"]) {
            $seen.ioc["$u|$ip"] = 1; Set-BtFlag $A $ip 'analyst IOC'
            [void](Add-BtFinding $A 'SI-IOC' 'high' $u $s.ts "Sign-in from IOC address $ip" "$u signed in to $($s.app) from $ip, which is on the supplied IOC list." -Ip $ip -Raw $s.raw -Events @($s) -Window)
        }
        if (($s.risk_level -in 'medium', 'high' -or $s.risk_events.Count) -and -not $seen.risk["$u|$ip"]) {
            $seen.risk["$u|$ip"] = 1
            $sev = if ($s.risk_level -eq 'high') { 'high' } else { 'medium' }
            Set-BtFlag $A $ip 'Entra risk detection'
            $re = if ($s.risk_events.Count) { " ($($s.risk_events -join ', '))" } else { '' }
            [void](Add-BtFinding $A 'SI-RISK' $sev $u $s.ts "Risky sign-in for $u from $(if (Get-BtWhere $A $s) { Get-BtWhere $A $s } else { $ip })" `
                "Entra ID rated this successful sign-in '$($s.risk_level)' risk$re." -Ip $ip `
                -Reasons @(if ($s.risk_events.Count) { $s.risk_events | ForEach-Object { "risk event: $_" } } else { "risk level $($s.risk_level)" }) `
                -Raw $s.raw -Events @($s) -Window -Evidence ([ordered]@{ app = $s.app; 'risk level' = $s.risk_level; 'risk events' = $s.risk_events
                    device = $(if ($s.device_id) { $s.device_id } else { '(none)' }); 'user agent' = $s.ua }))
        }
        if ($s.asn -and $A.Hosting.ContainsKey([int]$s.asn) -and -not $seen.host["$u|$ip"]) {
            $seen.host["$u|$ip"] = 1; $prov = $A.Hosting[[int]$s.asn]
            if ((Test-BtUsualIp $A $u $ip) -or (Test-BtUsualAsn $A $u $s.asn)) {
                # the account's everyday network (a VPN or cloud desktop): reported once, never held against the address
                if (-not $seen.host["$u|usual|$($s.asn)"]) {
                    $seen.host["$u|usual|$($s.asn)"] = 1
                    [void](Add-BtFinding $A 'SI-HOSTING' 'low' $u $s.ts "$u regularly signs in from a hosting network" `
                        "Sign-ins from $prov (AS$($s.asn)) appear on most of this account's active days, which fits a VPN or cloud desktop. Confirm that is how the user works." `
                        -Ip $ip -Reasons @('usual network for the account; not treated as an attack source') -Events @($s) -Evidence ([ordered]@{ ASN = $s.asn; provider = $prov; app = $s.app }))
                }
            }
            else {
                Set-BtFlag $A $ip "hosting network ($prov)" -Weak
                [void](Add-BtFinding $A 'SI-HOSTING' 'medium' $u $s.ts "$u signed in from a hosting network" `
                    "Successful sign-in from $ip, $(Get-BtWhere $A $s). Real users rarely sign in from datacenter address space; attacker proxies and VPS hosts do. On its own this is a weak indicator: commercial VPNs use the same networks." `
                    -Ip $ip -Raw $s.raw -Events @($s) -Evidence ([ordered]@{ ASN = $s.asn; provider = $prov; app = $s.app }))
            }
        }
        if ($cc -and -not (Test-BtCommonCountry $A $u $cc)) {
            # the finding is raised once per country; every address used from there is flagged, so a return
            # from a different address days later is still tied to the account
            $kd = (Test-BtKnownDevice $A $u $s.device_id) -and $s.compliant
            if (-not $kd) { Set-BtFlag $A $ip "rare country for $u" }
            $prev = $seen.cc["$u|$cc|$kd"]
            if ($prev) {
                if (-not $kd -and $ip -notin $prev.evidence['addresses']) {
                    $prev.evidence['addresses'] += $ip
                    if ($prev.eids.Count -lt 500) { $prev.eids.Add([int]$s.eid) }
                    if ($null -eq $s.fids) { $s.fids = [System.Collections.Generic.List[string]]::new() }; $s.fids.Add($prev.id)
                }
            }
            else {
                $p = $A.Profile[$u]; $days = if ($p.countryDays.ContainsKey($cc)) { $p.countryDays[$cc].Count } else { 0 }
                $seen.cc["$u|$cc|$kd"] = Add-BtFinding $A 'SI-RARE-COUNTRY' $(if ($kd) { 'low' } else { 'medium' }) $u $s.ts "$u signed in from $cc" `
                    (("First successful sign-in from {0} in this data; {1} appears on {2} of {3} active days for this account." -f (Get-BtWhere $A $s), $cc, $days, $p.days.Count) +
                    $(if ($kd) { ' The device is a known compliant device, which points to travel.' } else { '' })) `
                    -Ip $ip -Reasons @(if ($kd) { 'known compliant device — likely travel' } else { 'no known device' }) -Raw $s.raw -Events @($s) -Window:(-not $kd) `
                    -Evidence ([ordered]@{ country = $cc; city = $s.city; device = $(if ($s.device_id) { $s.device_id } else { '(none)' }); app = $s.app; 'user agent' = $s.ua; addresses = @($ip) })
            }
        }
        $ual = $s.ua.ToLowerInvariant()
        foreach ($pat in $ref.UnusualUserAgents.Keys) {
            $label = $ref.UnusualUserAgents[$pat]
            if (-not $ual.Contains($pat)) { continue }
            if (Test-BtUsualIp $A $u $ip) {
                if (-not $seen.ua["$u|usual|$label"]) {
                    $seen.ua["$u|usual|$label"] = 1
                    [void](Add-BtFinding $A 'SI-UNUSUAL-UA' 'low' $u $s.ts "$u signs in with $label user agent from their usual address" `
                        "Sign-ins to $($s.app) from $ip ($(Get-BtWhere $A $s)) use $($Q1)$(Get-BtShort $s.ua 120)$($Q2). The address is where this account works on most days, which fits a script or old device of their own." `
                        -Ip $ip -Reasons @('usual address for the account; not treated as an attack source') -Events @($s) -Evidence ([ordered]@{ 'user agent' = $s.ua; app = $s.app }))
                }
                break
            }
            Set-BtFlag $A $ip "unusual user agent ($label)" -Weak
            $prev = $seen.ua["$u|$label"]
            if ($prev) {
                if ($ip -notin $prev.evidence['addresses']) {
                    $prev.evidence['addresses'] += $ip
                    if ($prev.eids.Count -lt 500) { $prev.eids.Add([int]$s.eid) }
                    if ($null -eq $s.fids) { $s.fids = [System.Collections.Generic.List[string]]::new() }; $s.fids.Add($prev.id)
                }
            }
            else {
                $seen.ua["$u|$label"] = Add-BtFinding $A 'SI-UNUSUAL-UA' 'medium' $u $s.ts "$u signed in with $label user agent" `
                    "Successful sign-in to $($s.app) from $ip ($(Get-BtWhere $A $s)) with user agent $($Q1)$(Get-BtShort $s.ua 120)$($Q2). On its own this is a weak indicator." `
                    -Ip $ip -Raw $s.raw -Events @($s) -Evidence ([ordered]@{ 'user agent' = $s.ua; app = $s.app; addresses = @($ip) })
            }
            break
        }
    }
    Set-BtRuleStatus $A 'SI-IOC' 'ran'; Set-BtRuleStatus $A 'SI-UNUSUAL-UA' 'ran'
    Set-BtRuleStatus $A 'SI-RISK' $(if ($hasRisk) { 'ran' } else { 'partial' }) $(if ($hasRisk) { '' } else { 'no risk fields in the export' })
    Set-BtRuleStatus $A 'SI-HOSTING' $(if ($hasAsn) { 'ran' } else { 'skipped' }) $(if ($hasAsn) { '' } else { 'no ASN column in the export' })
    Set-BtRuleStatus $A 'SI-RARE-COUNTRY' $(if ($hasGeo) { 'ran' } else { 'skipped' }) $(if ($hasGeo) { '' } else { 'no location data' })

    # ---- session reuse (token replay)
    foreach ($g in ($ok | Where-Object { $_.session } | Group-Object { "$($_.user)|$($_.session)" })) {
        $evs = @($g.Group); $u = $evs[0].user; $sid = $evs[0].session
        $ccs = @($evs.country | Where-Object { $_ } | Sort-Object -Unique)
        if ($ccs.Count -lt 2) { continue }
        $rare = @($ccs | Where-Object { -not (Test-BtCommonCountry $A $u $_) })
        $sev = if ($rare.Count) { 'high' } else { 'medium' }
        if ($evs | Where-Object { ($_.asn -and $A.Hosting.ContainsKey([int]$_.asn)) -or $_.risk_events.Count }) { $sev = if ($rare.Count) { 'critical' } else { 'high' } }
        $devs = @($evs.device_id | Sort-Object -Unique)
        if ($devs.Count -eq 1 -and (Test-BtKnownDevice $A $u $devs[0])) { $sev = Step-BtSeverity $sev -1 }
        $perIp = [ordered]@{}
        foreach ($e in $evs) {
            if (-not $perIp.Contains($e.ip)) { $perIp[$e.ip] = [ordered]@{ where = Get-BtWhere $A $e; first = Format-BtIso $e.ts; last = ''; 'sign-ins' = 0; client = "$($e.os) / $($e.browser)".Trim(' /') } }
            $perIp[$e.ip]['sign-ins']++; $perIp[$e.ip].last = Format-BtIso $e.ts
            if ($e.country -in $rare) { Set-BtFlag $A $e.ip 'session replay' }
        }
        $first = $evs[0]
        [void](Add-BtFinding $A 'SI-SESSION' $sev $u $first.ts "One session for $u used from $($ccs -join ' and ')" `
            "Session $($sid.Substring(0, [math]::Min(8, $sid.Length)))… was used from $($perIp.Count) IPs in $($ccs.Count) countries. A session cookie moving between countries is the signature of adversary-in-the-middle phishing or token theft." `
            -Ip $first.ip -Reasons @($rare | ForEach-Object { "country unusual for account: $_" }) -Events $evs -Window `
            -Evidence ([ordered]@{ 'session id' = $sid; IPs = $perIp }))
    }
    Set-BtRuleStatus $A 'SI-SESSION' $(if ($hasSess) { 'ran' } else { 'skipped' }) $(if ($hasSess) { '' } else { 'no session ID in the export' })

    # ---- impossible travel
    $travel = @{}
    foreach ($g in ($ok | Group-Object { $_.user })) {
        $evs = @($g.Group); $u = $g.Name
        for ($i = 1; $i -lt $evs.Count; $i++) {
            $s1 = $evs[$i - 1]; $s2 = $evs[$i]
            if ($s1.ip -eq $s2.ip -or -not $s1.country -or -not $s2.country) { continue }
            $hrs = [math]::Max(($s2.ts - $s1.ts).TotalHours, 1 / 60)
            $km = $null
            if ($null -ne $s1.lat -and $null -ne $s1.lon -and $null -ne $s2.lat -and $null -ne $s2.lon) {
                $km = Get-BtHaversineKm $s1.lat $s1.lon $s2.lat $s2.lon
                $hit = $km -ge $cfg.TravelMinKm -and ($km / $hrs) -ge $cfg.TravelKmh
            }
            else { $hit = $s1.country -ne $s2.country -and $hrs -le $cfg.CountryHopHours }
            if (-not $hit) { continue }
            $key = "$u|" + ((@($s1.country, $s2.country, $s1.city, $s2.city) | Sort-Object) -join '|')
            $rare = @(@($s1.country, $s2.country) | Where-Object { -not (Test-BtCommonCountry $A $u $_) } | Sort-Object -Unique)
            foreach ($e in @($s1, $s2)) { if ($e.country -in $rare) { Set-BtFlag $A $e.ip 'impossible travel' } }
            if ($travel.ContainsKey($key)) { $travel[$key].evidence.occurrences++; continue }
            $sev = if ($rare.Count) { 'high' } else { 'medium' }
            if ($s1.device_id -and $s1.device_id -eq $s2.device_id -and (Test-BtKnownDevice $A $u $s1.device_id)) { $sev = Step-BtSeverity $sev -1 }
            $desc = if ($null -ne $km) { '{0:N0} km in {1:N0} min ({2:N0} km/h)' -f $km, ($hrs * 60), ($km / $hrs) } else { "Country changed $($s1.country) → $($s2.country) in $('{0:N0}' -f ($hrs * 60)) min" }
            $travel[$key] = Add-BtFinding $A 'SI-TRAVEL' $sev $u $s2.ts "Impossible travel for ${u}: $(if ($s1.city) { $s1.city } else { $s1.country }) → $(if ($s2.city) { $s2.city } else { $s2.country })" `
                "$desc between successful sign-ins from $($s1.ip) and $($s2.ip)." -Ip $s2.ip `
                -Reasons @($rare | ForEach-Object { "country unusual for account: $_" }) -Events @($s1, $s2) -Window:($rare.Count -gt 0) `
                -Evidence ([ordered]@{ from = "$($s1.ip) $(Get-BtWhere $A $s1) at $(Format-BtIso $s1.ts)"; to = "$($s2.ip) $(Get-BtWhere $A $s2) at $(Format-BtIso $s2.ts)"; occurrences = 1 })
        }
    }
    Set-BtRuleStatus $A 'SI-TRAVEL' $(if ($hasGeo) { 'ran' } else { 'skipped' }) $(if ($hasGeo) { '' } else { 'no location data' })

    # ---- legacy authentication (after flags are known)
    $seenL = @{}
    foreach ($s in $ok) {
        if ($s.client_app.ToLowerInvariant() -notin $ref.LegacyClients) { continue }
        $u = $s.user; $ip = $s.ip
        $odd = $A.Flagged.ContainsKey($ip) -or -not (Test-BtKnownIp $A $u $ip $s.country)
        $key = if ($odd) { "$u|$ip" } else { "$u|*" }
        if ($seenL[$key]) { continue }; $seenL[$key] = 1
        if ($odd) {
            Set-BtFlag $A $ip 'legacy auth from new IP'
            [void](Add-BtFinding $A 'SI-LEGACY' 'high' $u $s.ts "Legacy authentication for $u from a new address" `
                "$($s.client_app) sign-in succeeded from $ip ($(Get-BtWhere $A $s)). Legacy protocols cannot do MFA, so a password alone was enough." `
                -Ip $ip -Raw $s.raw -Events @($s) -Window -Evidence ([ordered]@{ 'client app' = $s.client_app; 'user agent' = $(if ($s.ua) { $s.ua } else { '(none)' }) }))
        }
        else {
            [void](Add-BtFinding $A 'SI-LEGACY' 'low' $u $s.ts "$u uses legacy authentication" `
                "$($s.client_app) sign-ins succeed for this account from its usual address $ip. Expected for some service accounts, but the account is exposed to password attacks." `
                -Ip $ip -Events @($s) -Evidence ([ordered]@{ 'client app' = $s.client_app }))
        }
    }
    Set-BtRuleStatus $A 'SI-LEGACY' 'ran'
}

function Invoke-BtRiskRules {
    # Identity Protection: risk detections (events) and risky users (current state)
    param($A)
    $det = @(Get-BtSnap $A 'RiskDetections')
    if ($det.Count -eq 0) { Set-BtRuleStatus $A 'ID-RISK-DETECTION' 'skipped' 'no risk detection export loaded' }
    else {
        $seen = @{}
        foreach ($r in $det) {
            $u = "$($r['userprincipalname'])".ToLowerInvariant()
            $type = "$($r['riskeventtype'])"; $lvl = "$($r['risklevel'])".ToLowerInvariant()
            $ts = ConvertTo-BtUtc ($r['activitydatetime'] ?? $r['detecteddatetime'])
            $ip = ConvertTo-BtIp $r['ipaddress']
            if ($ip) { Set-BtFlag $A $ip "Identity Protection: $type" }
            if ($ts -and $u -and $lvl -in 'medium', 'high') { Add-BtWindow $A $u $ts "risk detection $type" }
            $key = "$u|$type|$ip"; if ($seen[$key]) { continue }; $seen[$key] = 1
            # already reported from the sign-in itself?
            $dup = $A.Findings | Where-Object { $_.rule -eq 'SI-RISK' -and $_.user -eq $u -and $_.ip -eq $ip -and ($_.evidence['risk events'] -contains $type) } | Select-Object -First 1
            if ($dup) { $dup.reasons.Add("confirmed by Identity Protection risk detection ($lvl, $($r['detectiontimingtype']))"); continue }
            $sev = switch ($lvl) { 'high' { 'high' } 'medium' { 'medium' } default { 'low' } }
            $state = "$($r['riskstate'])"
            if ($state -match 'remediated|dismissed') { $sev = Step-BtSeverity $sev -1 }
            [void](Add-BtFinding $A 'ID-RISK-DETECTION' $sev $u $ts "Identity Protection: $type for $u" `
                ("{0} risk detection ({1}, {2}) from {3}{4}. State: {5}." -f $type, $lvl, "$($r['detectiontimingtype'])", $(if ($ip) { $ip } else { 'unknown IP' }),
                    $(if ($r['countryorregion']) { " ($($r['city']), $($r['countryorregion']))" } else { '' }), $state) `
                -Ip $ip -Raw $r -Evidence ([ordered]@{ type = $type; level = $lvl; state = $state; source = "$($r['source'])"; timing = "$($r['detectiontimingtype'])" }))
        }
        Set-BtRuleStatus $A 'ID-RISK-DETECTION' 'ran'
    }
    $ru = @(Get-BtSnap $A 'RiskyUsers')
    if ($ru.Count -eq 0) { Set-BtRuleStatus $A 'ID-RISKY-USER' 'skipped' 'no risky users export loaded'; return }
    foreach ($r in $ru) {
        $state = "$($r['riskstate'])"; $lvl = "$($r['risklevel'])".ToLowerInvariant()
        if ($state -notmatch 'atRisk|confirmedCompromised') { continue }
        $u = "$($r['userprincipalname'])".ToLowerInvariant()
        $sev = if ($state -eq 'confirmedCompromised') { 'critical' } elseif ($lvl -eq 'high') { 'high' } else { 'medium' }
        [void](Add-BtFinding $A 'ID-RISKY-USER' $sev $u (ConvertTo-BtUtc $r['risklastupdateddatetime']) "Entra ID marks $u as $state ($lvl)" `
            "Identity Protection still rated this account '$lvl' risk, state '$state', when the data was collected. Risk stays until an admin confirms, dismisses or the user remediates (secure password change)." `
            -Raw $r -Evidence ([ordered]@{ state = $state; level = $lvl; detail = "$($r['riskdetail'])"; updated = "$($r['risklastupdateddatetime'])" }))
    }
    Set-BtRuleStatus $A 'ID-RISKY-USER' 'ran'
}

function Add-BtSignInWindows {
    # Every successful sign-in from a flagged IP opens a correlation window, so activity on a later day
    # is tied to the attacker's return rather than to the first alert.
    param($A)
    foreach ($s in $A.Si) {
        if ($s.status -eq 'success' -and $s.ts -and (Test-BtCorroborated $A $s.ip)) {
            Add-BtWindow $A $s.user $s.ts "sign-in from flagged IP $($s.ip) at $(Format-BtHuman $s.ts)"
        }
    }
}
