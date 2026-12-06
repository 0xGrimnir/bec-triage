# Scoring, response actions, report assembly and output files.

function Get-BtScore {
    # Points for one account. Two things keep the total honest:
    #  - several sign-in findings about the same address describe one event, so they count once at the
    #    strongest severity plus a small amount for each further one;
    #  - low findings are context, so together they add at most LowCap.
    param($Findings, $Points, $Scoring)
    $sum = 0; $low = 0; $byIp = @{}
    foreach ($f in $Findings) {
        $p = [int]$Points[$f.severity]
        if ($f.severity -eq 'low') { $low += $p }
        elseif ($f.rule -like 'SI-*' -and $f.ip) { if (-not $byIp.ContainsKey($f.ip)) { $byIp[$f.ip] = New-BtList }; $byIp[$f.ip].Add($p) }
        else { $sum += $p }
    }
    foreach ($k in $byIp.Keys) { $ps = @($byIp[$k] | Sort-Object -Descending); $sum += $ps[0] + $Scoring.SameAddressExtra * ($ps.Count - 1) }
    return [int][math]::Min(100, $sum + [math]::Min($low, $Scoring.LowCap))
}

function Get-BtVerdict {
    # A verdict needs evidence as well as points: no amount of low or medium findings makes an account
    # Suspicious, and Likely compromised needs a critical finding or high findings from two different rules.
    param([int]$Score, $Findings, $Scoring)
    $crit = @($Findings | Where-Object { $_.severity -eq 'critical' }).Count
    $highRules = @($Findings | Where-Object { $_.severity -eq 'high' } | ForEach-Object { $_.rule } | Sort-Object -Unique).Count
    if ($Score -ge $Scoring.Likely -and ($crit -or $highRules -ge 2)) { return 'Likely compromised' }
    if ($Score -ge $Scoring.Suspicious -and ($crit -or $highRules)) { return 'Suspicious' }
    if ($Score -gt 0) { return 'Review' }
    return 'No indicators'
}

function Get-BtActions {
    param($A, [string]$User, $Findings, [string]$Verdict, $Last)
    $acts = New-BtList
    $add = { param($t, $x, $c) $acts.Add([ordered]@{ title = $t; text = $x; cmd = "$c" }) }
    $rules = @($Findings.rule | Sort-Object -Unique)
    $q = ConvertTo-BtPsLiteral $User
    $pc = $A.PwdChanged[$User]
    $pcNote = if ($pc -and $Last -and $pc -gt $Last) { " The password was already changed at $(Format-BtHuman $pc), after the last suspicious activity; sessions and grants still need revoking." }
              elseif ($pc) { " Password last changed $(Format-BtHuman $pc)$(if ($Last -and $pc -lt $Last) { ', before the suspicious activity ended' })." } else { '' }
    $strong = @($Findings | Where-Object { (Get-BtSeverityRank $_.severity) -ge 2 -and $_.rule -notin 'SI-MFA-FATIGUE', 'SI-LEGACY', 'MBX-DELEGATION', 'MBX-RULE-REMOVED', 'EXT-ALERT' })
    if ($Verdict -in 'Likely compromised', 'Suspicious' -and $strong.Count) {
        & $add 'Contain the account' ("Revoke sessions and refresh tokens first, then reset the password. A reset alone does not end a replayed session." + $pcNote) "Revoke-MgUserSignInSession -UserId $q"
    }
    elseif ($Findings | Where-Object { $_.rule -eq 'SI-MFA-FATIGUE' -and $_.severity -ne 'low' }) {
        & $add 'Reset the password' ("The password step succeeded before every denied prompt, so the attacker has it. Reset it and confirm number matching is enforced for push notifications." + $pcNote) ''
    }
    if ($A.Admins.ContainsKey($User)) {
        & $add 'Treat as a privileged compromise' "This account holds $((@($A.Admins[$User]) | Sort-Object -Unique) -join ', '). Review directory audit logs for changes it made and consider rotating secrets it could reach." ''
    }
    $removed = @{}
    foreach ($f in $Findings | Where-Object { $_.rule -eq 'MBX-RULE-REMOVED' }) { $removed[$f.evidence['rule name']] = @($f.evidence.actor, $f.ts) }
    foreach ($f in $Findings) {
        switch ($f.rule) {
            'MBX-INBOX-RULE' {
                $n = $f.evidence['rule name']; $nq = ConvertTo-BtPsLiteral $n
                $file = 'rule_' + (($n -replace '[^A-Za-z0-9]', '_') | ForEach-Object { if ($_) { $_ } else { 'x' } }) + '.txt'
                if ($f.severity -eq 'low') {
                    & $add "Confirm inbox rule $($Q1)$n$($Q2) is the user's own" 'Weak signal on its own; ask the user before changing it.' "Get-InboxRule -Mailbox $q | Where-Object { `$_.Name -eq $nq } | Format-List *"
                }
                elseif ($removed.ContainsKey($n) -and -not $f.evidence['present at collection']) {
                    & $add "Remove inbox rule $($Q1)$n$($Q2)" "Already removed by $($removed[$n][0]) at $(Format-BtHuman $removed[$n][1]); confirm it is gone and was exported first." "Get-InboxRule -Mailbox $q | Where-Object { `$_.Name -eq $nq }"
                }
                else {
                    & $add "Remove inbox rule $($Q1)$n$($Q2)" "Export the rule first so the evidence is preserved, then remove it.$(if ($f.evidence['present at collection'] -or $f.evidence.source -eq 'inbox rule snapshot') { ' It was still present when the rules were collected.' })" `
                        ("Get-InboxRule -Mailbox $q | Where-Object { `$_.Name -eq $nq } | Format-List * | Out-File $file`n" +
                         "Get-InboxRule -Mailbox $q | Where-Object { `$_.Name -eq $nq } | Remove-InboxRule -Confirm:`$false")
                }
            }
            'MBX-FORWARDING' {
                if ($f.severity -ne 'info') {
                    & $add 'Remove mailbox forwarding' "Forwarding sends every new message to $($f.evidence['forward to'] -join ', ')." "Set-Mailbox -Identity $q -ForwardingSmtpAddress `$null -ForwardingAddress `$null -DeliverToMailboxAndForward `$false"
                }
            }
            'ID-CONSENT' {
                $sp = "$($f.evidence['service principal'])"
                $still = if ($f.evidence['still granted']) { ' It was still granted when OAuth permissions were collected.' } else { '' }
                & $add "Revoke the consent to $($Q1)$($f.evidence.app)$($Q2)" "OAuth grants survive password resets. Review the app's sign-ins, then remove the grant (or delete the service principal if nobody else uses it).$still" `
                    $(if ($sp -match '^[0-9a-fA-F-]{36}$') { "Get-MgOauth2PermissionGrant -Filter `"clientId eq '$sp'`" | ForEach-Object { Remove-MgOauth2PermissionGrant -OAuth2PermissionGrantId `$_.Id }" } else { '' })
            }
            'ID-MFA-CHANGE' {
                & $add 'Review authentication methods' "A method was registered at $(Format-BtHuman $f.ts). Remove any method the user does not recognise, then require re-registration." "Get-MgUserAuthenticationMethod -UserId $q"
            }
            'MBX-FLAGGED-IP' {
                if (-not $f.evidence.corroborated) {
                    & $add 'Confirm the activity from the weakly flagged address' "Ask the user whether $($f.ip) is theirs (a VPN, a script, an old device). If not, treat the account as compromised." ''
                }
                elseif ($f.evidence['sent subjects'].Count -and -not ($Findings | Where-Object rule -eq 'MAIL-FRAUD-RCPT')) {
                    $s0 = $f.evidence.first.Substring(0, 10); $e0 = (ConvertTo-BtUtc $f.evidence.last).AddDays(1).ToString('yyyy-MM-dd')
                    & $add 'Find and recall the fraudulent mail' 'Messages were sent from attacker infrastructure. Trace them, warn every external recipient by phone, and tell finance to hold payments to changed bank details.' "Get-MessageTraceV2 -SenderAddress $q -StartDate $s0 -EndDate $e0"
                }
                elseif ($f.evidence['mail items accessed']) {
                    & $add 'Scope what was read' 'Use MailItemsAccessed for the attacker IPs to list the messages opened; this drives any notification decision.' ''
                }
            }
            'MAIL-FRAUD-RCPT' {
                $conf = @($f.evidence['confirmed fraud messages'])
                & $add "Warn $($f.evidence.recipients.Count) external recipient(s)" ("Call them on a known number — not by replying — and tell finance to hold payments to changed bank details." +
                    $(if ($conf.Count) { " Confirmed fraud messages went to: $((@($conf | ForEach-Object { ($_ -split '\s+')[1] } | Sort-Object -Unique)) -join ', ')." } else { '' }) +
                    $(if ($f.evidence.replies.Count) { " Replies already came back from $(@($f.evidence.replies).Count) of them." } else { '' })) ''
            }
            'MAIL-BURST' {
                $int = @($f.evidence['internal recipients']).Count; $ext = @($f.evidence['external recipients']).Count
                $warnExt = if ($Findings | Where-Object { $_.rule -eq 'MAIL-FRAUD-RCPT' }) { '' } else { " and warn the $ext external recipients" }
                & $add 'Purge the phishing sent from this mailbox' "Remove the burst from the $int internal mailboxes (Content search or Threat Explorer)$warnExt; anyone who opened the lure needs checking too." ''
            }
            'MBX-MASS-DELETE' {
                & $add 'Recover the deleted items' 'Deleted sent items often hold the fraudulent messages themselves.' "Get-RecoverableItems -Identity $q -FilterStartTime '$($f.ts.ToString('MM/dd/yyyy HH:mm'))'"
            }
            'SP-ANON-LINK' {
                & $add "Remove the anonymous link to $("$($f.evidence.file)".Split('/')[-1])" 'Treat the file as a phishing lure: preserve it, then remove the link.' ''
            }
            'SI-LEGACY' {
                if ($f.severity -ne 'low') {
                    & $add 'Block legacy authentication' 'Disable SMTP AUTH for this mailbox (or move the device to a connector) and block legacy authentication with Conditional Access.' "Set-CASMailbox -Identity $q -SmtpClientAuthenticationDisabled `$true"
                }
            }
            'MBX-DELEGATION' {
                & $add 'Confirm the delegation was authorised' "$($f.evidence.grantee) has $($f.evidence.rights) on this mailbox$(if ($f.evidence.actor) { ", granted by $($f.evidence.actor)" })." "Get-MailboxPermission -Identity $q"
            }
            'ID-RISKY-USER' {
                & $add 'Clear the Identity Protection risk after remediation' 'Once contained, confirm compromise (or dismiss) so risk-based policies stop blocking the user and the record reflects the outcome.' ''
            }
        }
    }
    if ($Verdict -in 'Likely compromised', 'Suspicious' -and $A.Access.ContainsKey($User)) {
        & $add 'Check the mailboxes this account can open' "The attacker could reach these too: $((@($A.Access[$User]) | Sort-Object -Unique) -join ', ')." ''
    }
    $order = @('Contain', 'Reset', 'Treat as', 'Revoke the consent', 'Review authentication', 'Remove inbox', 'Remove mailbox', 'Block legacy',
               'Warn', 'Find and recall', 'Purge the phishing', 'Check the mailboxes', 'Scope', 'Recover', 'Remove the anonymous', 'Clear', 'Confirm')
    $seen = @{}; $out = New-BtList
    foreach ($x in ($acts | Sort-Object { $t = $_.title; $i = 0; foreach ($p in $order) { if ($t.StartsWith($p)) { return $i }; $i++ }; $i })) {
        $k = "$($x.title)|$($x.cmd)"; if ($seen[$k]) { continue }; $seen[$k] = 1; $out.Add($x)
    }
    return , $out
}

$script:DetailOps = [System.Collections.Generic.HashSet[string]]::new([string[]]@('new-inboxrule', 'set-inboxrule', 'set-mailbox',
    'add-mailboxpermission', 'remove-inboxrule', 'new-transportrule', 'set-transportrule', 'add-recipientpermission', 'add-mailboxfolderpermission'), [StringComparer]::OrdinalIgnoreCase)

function Get-BtUalDetail {
    param($E)
    $ad = $E.data; $op = $E.op.ToLowerInvariant()
    if ($op -eq 'mailitemsaccessed') {
        $type = ''; foreach ($p in $ad.OperationProperties) { if ($p.Name -eq 'MailAccessType') { $type = $p.Value } }
        $fol = @(foreach ($f in $ad.Folders) { $f.Path }); if ($fol.Count -gt 3) { $fol = $fol[0..2] }
        $ci = "$($ad.ClientInfoString)"; if ($ci.Length -gt 60) { $ci = $ci.Substring(0, 59) + '…' }
        return "$type $($ad.OperationCount) item(s) $($fol -join ', ') · $ci"
    }
    if ($script:DetailOps.Contains($op)) {
        $P = ConvertTo-BtNameValue (Get-BtValue $ad 'Parameters')
        return (@($P.Keys | Where-Object { $_ -notin 'AlwaysDeleteOutlookRulesBlob', 'Force', 'Confirm' } | ForEach-Object { "$_=$(Get-BtShort "$($P[$_])" 60)" }) -join '; ')
    }
    if ($op -eq 'updateinboxrules') { $P = ConvertTo-BtNameValue (Get-BtValue $ad 'OperationProperties'); return (@($P.Keys | ForEach-Object { "$_=$(Get-BtShort "$($P[$_])" 60)" }) -join '; ') }
    if ($op -eq 'mailitemsaccessed') {
        $type = ''; foreach ($p in @($ad.OperationProperties)) { if ($p.Name -eq 'MailAccessType') { $type = $p.Value } }
        $fol = (@($ad.Folders) | Select-Object -First 3 | ForEach-Object { $_.Path }) -join ', '
        $ci = "$($ad.ClientInfoString)"; if ($ci.Length -gt 60) { $ci = $ci.Substring(0, 59) + '…' }
        return "$type $($ad.OperationCount) item(s) $fol · $ci"
    }
    if ($op -in 'send', 'sendas', 'sendonbehalf') { return "$($Q1)$(Get-BtValue $ad 'Item.Subject')$($Q2)" }
    if ($op -in 'softdelete', 'harddelete', 'movetodeleteditems') {
        $items = @(Get-BtValue $ad 'AffectedItems')
        return "$($items.Count) item(s) " + ((@($items | ForEach-Object { Get-BtValue $_ 'ParentFolder.Path' }) | Sort-Object -Unique) -join ', ')
    }
    if ($op -like 'searchquery*') { return "query $($Q1)$(Get-BtFirst $ad @('QueryText', 'SearchQuery'))$($Q2)" }
    if ($op -like 'file*' -or $op -like '*link*') { return "$(Get-BtFirst $ad @('SourceFileName', 'ObjectId'))" }
    $obj = Get-BtValue $ad 'ObjectId'
    if ($obj) { return "target $obj" }
    return ''
}

function New-BtReport {
    param($A, $Evidence, [string[]]$Warnings, [hashtable]$Meta)
    $pts = $A.Ref.SeverityPoints
    $indicators = @($A.Findings | Where-Object { $_.kind -eq 'indicator' })
    $users = New-BtList
    $okIps = @{}
    foreach ($s in $A.Si) { if ($s.status -eq 'success' -and $s.ip) { if (-not $okIps.ContainsKey($s.user)) { $okIps[$s.user] = @{} }; $okIps[$s.user][$s.ip] = 1 + $okIps[$s.user][$s.ip] } }
    foreach ($g in ($indicators | Where-Object { $_.user } | Group-Object { $_.user })) {
        $fs = @($g.Group | Sort-Object { if ($_.ts) { $_.ts } else { [datetime]::MaxValue } })
        $score = Get-BtScore $fs $pts $A.Ref.Scoring
        $v = Get-BtVerdict $score $fs $A.Ref.Scoring
        if ($v -eq 'Review' -and $score -ge $A.Ref.Scoring.Suspicious) {
            Add-BtContextNote $A $g.Name "Scored $score, but no finding is rated high or critical, so the verdict stays at Review."
        }
        elseif ($v -eq 'Suspicious' -and $score -ge $A.Ref.Scoring.Likely) {
            Add-BtContextNote $A $g.Name "Scored $score, but Likely compromised needs a critical finding or high findings from two different rules."
        }
        $strong = @($fs | Where-Object { (Get-BtSeverityRank $_.severity) -ge 2 -and $_.ts })
        $first = if ($strong.Count) { ($strong.ts | Measure-Object -Minimum).Minimum } else { $null }
        $last = if ($strong.Count) { ($strong.ts | Measure-Object -Maximum).Maximum } else { $null }
        $p = $A.Profile[$g.Name]
        $ccs = [ordered]@{}
        if ($p) { foreach ($kv in ($p.countryDays.GetEnumerator() | Sort-Object { $_.Value.Count } -Descending | Select-Object -First 6)) { $ccs[$kv.Key] = $kv.Value.Count } }
        $ipc = $okIps[$g.Name]
        $ips = @(if ($ipc) { $ipc.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 6 | ForEach-Object { "$($_.Key) ($($_.Value))" } })
        $users.Add([ordered]@{
            user = $g.Name; score = [int]$score; verdict = $v; findings = @($fs.id); rules = @($fs.rule | Sort-Object -Unique)
            first = Format-BtIso $first; last = Format-BtIso $last
            top = ($fs | Sort-Object { -(Get-BtSeverityRank $_.severity) }, { if ($_.ts) { $_.ts } else { [datetime]::MaxValue } } | Select-Object -First 1).title
            privileged = @(if ($A.Admins.ContainsKey($g.Name)) { $A.Admins[$g.Name] | Sort-Object -Unique })
            context = @(if ($A.Context.ContainsKey($g.Name)) { $A.Context[$g.Name] })
            actions = (Get-BtActions $A $g.Name $fs $v $last)
            profile = [ordered]@{
                'active days' = if ($p) { $p.days.Count } else { 0 }; 'countries (days)' = $ccs; 'top IPs' = $ips
                'known devices' = if ($p) { @($p.devDays.Values | Where-Object { $_.Count -ge 3 }).Count } else { 0 }
                'failed sign-ins' = if ($p) { $p.fail } else { 0 }
                'password last changed' = if ($A.PwdChanged -and $A.PwdChanged[$g.Name]) { Format-BtIso $A.PwdChanged[$g.Name] } else { '' }
                'can open mailboxes' = @(if ($A.Access -and $A.Access.ContainsKey($g.Name)) { $A.Access[$g.Name] | Sort-Object -Unique })
            }
        })
    }
    $users = @($users | Sort-Object { -$_.score }, { $_.user })

    # IP table
    $ipt = @{}
    foreach ($s in $A.Si) {
        if (-not $s.ip) { continue }
        if (-not $ipt.ContainsKey($s.ip)) { $ipt[$s.ip] = @{ users = [System.Collections.Generic.HashSet[string]]::new(); country = $s.country; city = $s.city; asn = $s.asn; ok = 0; fail = 0; audit = 0; first = $s.ts; last = $s.ts } }
        $d = $ipt[$s.ip]; [void]$d.users.Add($s.user)
        if ($s.status -eq 'success') { $d.ok++ } else { $d.fail++ }
        if ($s.ts -and (-not $d.first -or $s.ts -lt $d.first)) { $d.first = $s.ts }; if ($s.ts -and (-not $d.last -or $s.ts -gt $d.last)) { $d.last = $s.ts }
    }
    foreach ($e in (@($A.Ual) + @($A.Dir))) {
        if (-not $e.ip) { continue }
        if (-not $ipt.ContainsKey($e.ip)) { $ipt[$e.ip] = @{ users = [System.Collections.Generic.HashSet[string]]::new(); country = ''; city = ''; asn = $null; ok = 0; fail = 0; audit = 0; first = $e.ts; last = $e.ts } }
        $d = $ipt[$e.ip]; [void]$d.users.Add($(if ($e.user) { $e.user } else { $e.actor })); $d.audit++
        if ($e.ts -and (-not $d.first -or $e.ts -lt $d.first)) { $d.first = $e.ts }; if ($e.ts -and (-not $d.last -or $e.ts -gt $d.last)) { $d.last = $e.ts }
    }
    $ipRows = @(foreach ($kv in $ipt.GetEnumerator()) {
        $d = $kv.Value
        [ordered]@{ ip = $kv.Key; flags = @(if ($A.Flagged.ContainsKey($kv.Key)) { $A.Flagged[$kv.Key] | Sort-Object }); country = $d.country; city = $d.city
                    asn = if ($d.asn) { $d.asn } else { '' }; provider = if ($d.asn -and $A.Hosting.ContainsKey([int]$d.asn)) { $A.Hosting[[int]$d.asn] } else { '' }
                    users = @($d.users | Where-Object { $_ } | Sort-Object); ok = $d.ok; fail = $d.fail; ual = $d.audit
                    first = Format-BtIso $d.first; last = Format-BtIso $d.last; ioc = $A.Ioc.Contains($kv.Key) }
    }) | Sort-Object { -$_.flags.Count }, { -($_.ok + $_.fail + $_.ual) }

    # timeline
    $tl = New-BtList
    # events already carry their global time order in eid: place them instead of sorting again
    $n = $A.Ual.Count + $A.Si.Count + $A.Dir.Count + $A.Mail.Count
    $slots = [object[]]::new([math]::Max($n, 1)); $extra = New-BtList
    foreach ($list in @($A.Ual, $A.Si, $A.Dir, $A.Mail)) { foreach ($e in $list) { if ($e.eid -lt $n -and $null -eq $slots[$e.eid]) { $slots[$e.eid] = $e } else { $extra.Add($e) } } }
    $all = @($slots | Where-Object { $null -ne $_ }) + @($extra)
    $fmt = $script:IsoFormat
    foreach ($e in $all) {
        $fids = if ($e.fids) { [string[]]$e.fids } else { [string[]]@() }
        $when = if ($e.ts) { $e.ts.ToString($fmt) } else { '' }
        $flag = [int](($e.ip -and $A.Flagged.ContainsKey($e.ip)) -or $fids.Count -gt 0)
        switch ($e.src) {
            'UAL' { $tl.Add(@($when, 'Audit', $e.user, $e.op, $e.ip, '', (Get-BtUalDetail $e), $flag, $fids)) }
            'Directory' {
                $tgt = if ($e.targetUpn) { $e.targetUpn } else { $e.targetName }
                $tl.Add(@($when, 'Directory', $e.actor, $e.activity, $e.ip, '', "target $tgt$(if ($e.origin -eq 'Graph') { ' · Entra audit' })", $flag, $fids))
            }
            'Mail' { $tl.Add(@($when, 'Mail', $e.sender, "Mail $($e.status)", '', '', "to $($e.recipient) · $($Q1)$($e.subject)$($Q2)", $flag, $fids)) }
            default {
                $parts = [System.Collections.Generic.List[string]]::new()
                if ($e.app) { $parts.Add($e.app) }; if ($e.client_app) { $parts.Add($e.client_app) }
                $parts.Add($e.status + $(if ($e.code -and $e.code -ne 0) { " $($e.code)" } else { '' }))
                if ($e.os -or $e.browser) { $parts.Add((($e.os, $e.browser) -ne '') -join '/') }
                if ($e.risk_level -and $e.risk_level -ne 'none') { $parts.Add("risk $($e.risk_level)") }
                if ($e.interactive -eq $false) { $parts.Add('non-interactive') }
                $tl.Add(@($when, 'Sign-in', $e.user, "Sign-in $($e.status)", $e.ip, $e.country, ($parts -join ' · '), $flag, $fids))
            }
        }
    }

    # coverage
    $notes = New-BtList; foreach ($n in $A.Notes) { $notes.Add($n) }
    $opCount = @{}; foreach ($e in $A.Ual) { $opCount[$e.op] = 1 + $opCount[$e.op] }
    $ops = New-BtList
    foreach ($kv in ($opCount.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 40)) { $ops.Add(@($kv.Key, $kv.Value)) }
    $span = { param($list) $lo = $null; $hi = $null; foreach ($e in $list) { $t = $e.ts; if ($t) { if ($null -eq $lo -or $t -lt $lo) { $lo = $t }; if ($null -eq $hi -or $t -gt $hi) { $hi = $t } } }; , @($lo, $hi) }
    $su = & $span $A.Ual; $ss = & $span $A.Si
    if (-not $A.Si.Count) { $notes.Add('No sign-in data: sign-in detections and IP correlation did not run.') }
    elseif (-not ($A.Si | Where-Object { $_.interactive -eq $false } | Select-Object -First 1)) { $notes.Add('No non-interactive sign-ins loaded. Token replay mostly shows up there; export them too.') }
    if ($A.Ual.Count -and -not ($A.Ual | Where-Object op -eq 'MailItemsAccessed' | Select-Object -First 1)) { $notes.Add('No MailItemsAccessed records: you cannot see which messages were read (Audit Premium / E5 or Microsoft''s expanded logging).') }
    if ($su[0] -and $ss[0]) {
        if ($ss[1] -lt $su[0] -or $su[1] -lt $ss[0]) { $notes.Add('The audit log and sign-in exports do not overlap in time, so correlation is limited.') }
        elseif (($ss[0] - $su[0]).TotalDays -gt 2) { $notes.Add("Sign-in data starts $([int]($ss[0] - $su[0]).TotalDays) days after the audit data. Entra keeps sign-ins for 30 days on P1/P2 (7 days on free), so early activity has no sign-in context.") }
    }
    if (-not $A.Ual.Count -and -not $A.Dir.Count) { $notes.Add('No audit log data: mailbox, OAuth and MFA-change detections did not run.') }
    foreach ($col in @($Evidence.Collections)) {
        $who = (@($col.operator.graph_account, $col.operator.graph_app, $col.operator.exchange_account) | Where-Object { $_ } | Select-Object -First 1)
        $notes.Add("Collected by BecCollect $($col.started) to $($col.finished)$(if ($who) { " as $who" }), window $($col.window). " +
            $(if ($col.verified) {
                "Every file in the folder matches its hash in collection.json (manifest SHA-256 $($col.manifest_sha256)). " +
                $(if ($col.manifest_matches_record) { 'The manifest matches collection.json.sha256; compare that value with the one noted at collection time.' }
                  else { 'Compare the manifest hash with the one noted at collection time: the file hashes only show nothing changed since the manifest was written.' })
              }
              else {
                "INTEGRITY CHECK FAILED: $(@($col.changed).Count) changed, $(@($col.missing).Count) missing, $(@($col.unlisted).Count) not in the manifest" +
                $(if ($col.manifest_matches_record -eq $false) { '; collection.json does not match its recorded hash' } else { '' }) + '.'
              }))
        foreach ($s in @($col.sources.PSObject.Properties)) {
            if ($s.Value.status -in 'failed', 'partial') { $notes.Add("Collector source $($s.Name) $($s.Value.status): $($s.Value.note)") }
        }
        foreach ($n in @($col.notes)) { if ($n) { $notes.Add("Collector: $n") } }
    }
    if ($Evidence.Lossy) { $notes.Add('An AuditData-only CSV was loaded. Its nested fields were flattened by Export-Csv, so inbox-rule, consent and MFA details may be missing.') }
    if (-not $A.Mail.Count) { $notes.Add('No message trace loaded: the report cannot list who received mail sent by the attacker.') }
    $missingSnaps = @('InboxRules', 'OAuth', 'MailboxPermissions', 'AuditStatus', 'CAPolicies', 'MFA') | Where-Object { -not $Evidence.Snap.ContainsKey($_) }
    if ($missingSnaps.Count) { $notes.Add("Not loaded: $(($missingSnaps | ForEach-Object { $script:KindLabels[$_] }) -join ', '). These catch persistence created before the audit window.") }

    $sources = @($script:KindLabels.Keys | Sort-Object | ForEach-Object {
        $k = $_
        $n = switch ($k) { 'UAL' { $Evidence.Ual.Count } 'SignIn' { $Evidence.SignIns.Count } 'DirectoryAudit' { $Evidence.Directory.Count } 'MessageTrace' { $Evidence.Mail.Count }
                           'UALFlattened' { 0 } default { if ($Evidence.Snap.ContainsKey($k)) { $Evidence.Snap[$k].Count } else { 0 } } }
        [ordered]@{ source = $script:KindLabels[$k]; records = $n }
    } | Where-Object { $_.source -notmatch 'flattened' })

    $sevCounts = [ordered]@{}; foreach ($s in 'info', 'low', 'medium', 'high', 'critical') { $sevCounts[$s] = @($indicators | Where-Object severity -eq $s).Count }
    $range = Get-BtDataRange $A
    $meta = [ordered]@{
        case = $Meta.case; tool = 'BecTriage'; version = $Meta.version; generated = Format-BtIso ([datetime]::UtcNow)
        data_range = @(if ($range) { Format-BtIso $range[0]; Format-BtIso $range[1] })
        counts = [ordered]@{ audit = $A.Ual.Count; directory = $A.Dir.Count; signins = $A.Si.Count; mail = $A.Mail.Count
                             findings = $indicators.Count; posture = @($A.Findings | Where-Object kind -eq 'posture').Count
                             users = $users.Count; flagged_ips = $A.Flagged.Count
                             likely = @($users | Where-Object verdict -eq 'Likely compromised').Count
                             suspicious = @($users | Where-Object verdict -eq 'Suspicious').Count; severity = $sevCounts }
        tenant_domains = @($A.TenantDomains | Sort-Object); home_countries = @($A.Home | Sort-Object)
        window_hours = $A.Cfg.WindowHours; runtime_s = $Meta.runtime_s; inputs_arg = $Meta.inputs
    }
    $findOut = @($A.Findings | ForEach-Object {
        $o = [ordered]@{}
        foreach ($k in $_.Keys) { $o[$k] = $_[$k] }
        $o.ts = Format-BtIso $_.ts; $o.reasons = @($_.reasons); $o.eids = @($_.eids)
        $o
    })
    return [ordered]@{
        meta = $meta; findings = $findOut; users = $users; ips = @($ipRows); timeline = $tl
        coverage = [ordered]@{
            inputs = @($Evidence.Inputs); sources = $sources; collections = @($Evidence.Collections)
            rules = @($A.Ref.Rules.Keys | ForEach-Object {
                $d = $A.Ref.Rules[$_]; $st = $A.RuleStatus[$_]
                [ordered]@{ rule = $_; name = $d[0]; source = $d[1]; mitre = $d[2]; kind = $d[3]
                            status = if ($st) { $st[0] } else { 'not run' }; note = if ($st) { $st[1] } else { '' }
                            hits = @($A.Findings | Where-Object rule -eq $_).Count } })
            notes = @($notes); warnings = @($Warnings); operations = @($ops)
        }
    }
}

function Export-BtReport {
    param($Report, [string]$OutDir, [switch]$NoHtml, [string]$TemplatePath)
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
    $json = ConvertTo-Json -InputObject ([ordered]@{ meta = $Report.meta; users = $Report.users; findings = $Report.findings }) -Depth 30
    [IO.File]::WriteAllText((Join-Path $OutDir 'findings.json'), $json, [Text.UTF8Encoding]::new($false))
    $Report.findings | ForEach-Object {
        [pscustomobject]@{ id = $_.id; time_utc = $_.ts; severity = $_.severity; kind = $_.kind; rule = $_.rule; user = (ConvertTo-BtCsvCell $_.user); ip = (ConvertTo-BtCsvCell $_.ip)
                           title = (ConvertTo-BtCsvCell $_.title); summary = (ConvertTo-BtCsvCell $_.summary); reasons = (ConvertTo-BtCsvCell ($_.reasons -join ' | ')); mitre = $_.mitre }
    } | Export-Csv -LiteralPath (Join-Path $OutDir 'findings.csv') -NoTypeInformation -Encoding utf8BOM
    $Report.timeline | ForEach-Object {
        [pscustomobject]@{ time_utc = $_[0]; source = $_[1]; user = (ConvertTo-BtCsvCell $_[2]); operation = (ConvertTo-BtCsvCell $_[3]); ip = (ConvertTo-BtCsvCell $_[4])
                           country = (ConvertTo-BtCsvCell $_[5]); detail = (ConvertTo-BtCsvCell $_[6])
                           flagged = $(if ($_[7]) { 'yes' } else { '' }); findings = ($_[8] -join ' ') }
    } | Export-Csv -LiteralPath (Join-Path $OutDir 'timeline.csv') -NoTypeInformation -Encoding utf8BOM
    if (-not $NoHtml) {
        # < > & and quotes are written as \uXXXX so no log text can end or reshape the data block
        $data = ConvertTo-Json -InputObject $Report -Depth 30 -Compress -EscapeHandling EscapeHtml
        $title = [Net.WebUtility]::HtmlEncode($(if ($Report.meta.case) { $Report.meta.case } else { 'M365 BEC triage' }))
        $template = Get-Content -LiteralPath $TemplatePath -Raw
        # the page may run its own script and nothing else: the policy names that script by hash
        $code = [regex]::Match($template, '(?s)<script>(.*?)</script>').Groups[1].Value -replace "`r`n?", "`n"
        $hash = [Convert]::ToBase64String([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($code)))
        $csp = "default-src 'none'; script-src 'sha256-$hash'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"
        $page = $template.Replace('__CSP__', $csp).Replace('__TITLE__', $title).Replace('__DATA__', $data)
        [IO.File]::WriteAllText((Join-Path $OutDir 'report.html'), $page, [Text.UTF8Encoding]::new($false))
    }
}
