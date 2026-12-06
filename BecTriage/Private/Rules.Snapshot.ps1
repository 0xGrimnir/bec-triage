# Configuration snapshots (state at collection time), message trace and Microsoft security alerts.

function Get-BtRow { param([hashtable]$Row, [string[]]$Keys) foreach ($k in $Keys) { if ($Row.ContainsKey($k) -and "$($Row[$k])" -ne '') { return $Row[$k] } } return $null }

function Get-BtDataRange {
    param($A)
    $lo = $null; $hi = $null
    foreach ($list in @($A.Ual, $A.Si, $A.Dir, $A.Mail)) {
        foreach ($e in $list) { $t = $e.ts; if ($t) { if ($null -eq $lo -or $t -lt $lo) { $lo = $t }; if ($null -eq $hi -or $t -gt $hi) { $hi = $t } } }
    }
    if ($null -eq $lo) { return $null }
    return @($lo, $hi)
}

function Invoke-BtSnapshotRules {
    param($A)
    $range = Get-BtDataRange $A
    $inRange = { param($t) $t -and $range -and $t -ge $range[0] -and $t -le $range[1] }
    $A.PwdChanged = @{}; $A.Access = @{}

    # ---- inbox rules present at collection time
    $rules = @(Get-BtSnap $A 'InboxRules')
    foreach ($r in $rules) {
        $owner = Resolve-BtMailbox $A (Get-BtRow $r @('username', 'userprincipalname', 'mailboxownerid', 'identity')) ''
        $name = "$(Get-BtRow $r @('rulename', 'name'))"
        $fwd = @(foreach ($k in 'forwardto', 'redirectto', 'forwardasattachmentto', 'forwardasattachment') { Get-BtEmails $r[$k] })
        $cond = (@('subjectcontainswords', 'subjectorbodycontainswords', 'bodycontainswords', 'from', 'subjectcontains', 'bodycontains',
                   'fromaddresscontainswords') | ForEach-Object { "$($r[$_])" }) -join ' '
        $senders = @((Get-BtEmails $r['from']) + (Get-BtEmails $r['fromaddresscontainswords']))
        $folder = "$(Get-BtRow $r @('movetofolder', 'copytofolder'))"
        $delete = @('deletemessage', 'softdeletemessage', 'delete', 'permanentdelete' | Where-Object { Test-BtTrue $r[$_] }).Count -gt 0
        $markRead = Test-BtTrue $r['markasread']
        $enabled = -not $r.ContainsKey('enabled') -or (Test-BtTrue $r['enabled'])
        $existing = $A.Findings | Where-Object { $_.rule -eq 'MBX-INBOX-RULE' -and $_.user -eq $owner -and $_.evidence['rule name'] -eq $name } | Select-Object -First 1
        if ($existing) {
            $existing.reasons.Add("still present$(if (-not $enabled) { ' (disabled)' }) when inbox rules were collected")
            $existing.evidence['present at collection'] = $true
            continue
        }
        $m = Measure-BtInboxRule $A $name $folder $delete $markRead $fwd $cond $senders
        if (-not $m[0]) { continue }
        $sev = if ($enabled) { $m[0] } else { Step-BtSeverity $m[0] -1 }
        $removed = $A.Findings | Where-Object { $_.rule -eq 'MBX-RULE-REMOVED' -and $_.user -eq $owner -and $_.evidence['rule name'] -eq $name } | Select-Object -First 1
        [void](Add-BtFinding $A 'MBX-INBOX-RULE' $sev $owner $null "Inbox rule $($Q1)$name$($Q2) $(Get-BtRuleVerb $A $fwd $delete $folder)" `
            ("Present on $owner when inbox rules were collected$(if (-not $enabled) { ' (disabled)' }): $($m[1] -join '; '). " +
             'No matching creation event is in the loaded audit log, so it was created before the audit window or the audit log for this mailbox was not loaded.') `
            -Reasons @($m[1]) -Raw $r -Evidence ([ordered]@{ 'rule name' = $name; mailbox = $owner; score = $m[2]; source = 'inbox rule snapshot'
                                                            enabled = $enabled; description = "$($r['description'])"; 'later removed' = [bool]$removed }))
    }
    if ($rules.Count) { $A.Notes.Add("Inbox rules checked for $(@($rules | ForEach-Object { Get-BtRow $_ @('username', 'userprincipalname', 'mailboxownerid') } | Sort-Object -Unique).Count) mailbox(es) from the rules snapshot.") }

    # ---- mailbox forwarding present at collection time
    foreach ($r in @(Get-BtSnap $A 'MailboxForwarding')) {
        $mbx = "$($r['userprincipalname'])".ToLowerInvariant()
        $raw = "$($r['forwardingsmtpaddress']) $($r['forwardingaddress'])".Trim()
        if (-not $raw) { continue }
        $existing = $A.Findings | Where-Object { $_.rule -eq 'MBX-FORWARDING' -and $_.user -eq $mbx -and $_.severity -ne 'info' } | Select-Object -First 1
        if ($existing) { $existing.reasons.Add('still set when mailbox configuration was collected'); $existing.evidence['present at collection'] = $true; continue }
        $targets = @(Get-BtEmails $raw); if (-not $targets.Count) { $targets = @($raw -replace '(?i)smtp:', '') }
        $ext = [bool]@($targets | Where-Object { $_ -match '@' -and (Test-BtExternal $A $_) }).Count
        $keep = Test-BtTrue $r['delivertomailboxandforward']
        [void](Add-BtFinding $A 'MBX-FORWARDING' $(if ($ext) { 'critical' } else { 'low' }) $mbx $null "$(if ($ext) { 'External' } else { 'Internal' }) forwarding on $mbx" `
            ("Forwarding to $($targets -join ', ') was set when mailbox configuration was collected$(if ($keep) { ', with a copy kept in the mailbox' }). " +
             'No matching change is in the loaded audit log, so it was set before the audit window or by a path the log did not capture.') `
            -Raw $r -Evidence ([ordered]@{ 'forward to' = $targets; 'keep copy' = $keep; source = 'mailbox configuration snapshot' }))
    }

    # ---- transport rules present at collection time
    foreach ($r in @(Get-BtSnap $A 'TransportRules')) {
        $desc = "$($r['description'])"
        $fields = (@('blindcopyto', 'redirectmessageto', 'addtorecipients', 'copyto') | ForEach-Object { "$($r[$_])" }) -join ' '
        $lines = @($desc -split "`r?`n" | Where-Object { $_ -match '(?i)carbon copy|redirect|add the recipient|forward|copy the message' })
        $tgt = @((Get-BtEmails ($lines -join ' ')) + (Get-BtEmails $fields) | Sort-Object -Unique)
        $scl = $desc -match "(?i)spam confidence level \(SCL\) to '-1'" -or "$($r['setscl'])" -eq '-1'
        if (-not $tgt.Count -and -not $scl) { continue }
        $ext = @($tgt | Where-Object { Test-BtExternal $A $_ })
        $sev = if ($ext.Count) { 'critical' } elseif ($tgt.Count) { 'medium' } else { 'low' }
        $state = "$($r['state'])"; if ($state -and $state -ne 'Enabled') { $sev = Step-BtSeverity $sev -1 }
        $changed = ConvertTo-BtUtc $r['whenchanged']
        $reasons = @(); if (& $inRange $changed) { $reasons += "changed during the investigated period ($(Format-BtHuman $changed))" }
        $what = if ($tgt.Count) { "sends copies to $($tgt -join ', ')" } else { "exempts matching mail from spam filtering (SCL -1)" }
        [void](Add-BtFinding $A 'MBX-TRANSPORT' $sev '' $changed "Transport rule $($Q1)$($r['name'])$($Q2) $what" `
            "Organisation-wide rule ($state, created by $($r['createdby'])). $(if ($ext.Count) { 'Mail leaves the organisation through it.' } elseif ($scl) { 'Phishing that matches the condition skips filtering.' } else { '' })" `
            -Reasons $reasons -Raw $r -Evidence ([ordered]@{ rule = "$($r['name'])"; state = $state; description = $desc; 'created by' = "$($r['createdby'])"; source = 'transport rule snapshot' }))
    }

    # ---- OAuth grants present at collection time
    $grants = @(Get-BtSnap $A 'OAuth')
    $appPosture = New-BtList
    foreach ($g in ($grants | Group-Object { "$($_['appdisplayname'])|$($_['permissiontype'])|$($_['clientobjectid'])" })) {
        $rows = @($g.Group); $r0 = $rows[0]
        if ("$($r0['appownerorganizationid'])" -in $A.Ref.MicrosoftTenants) { continue }
        $app = "$($r0['appdisplayname'])"; $type = "$($r0['permissiontype'])"
        $scopes = @($rows | ForEach-Object { "$($_['permission'])".Split(' ') } | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object -Unique)
        $risky = @($scopes | Where-Object { $_ -in $A.Ref.RiskyScopes })
        $abused = [bool]@($A.AbusedApps | Where-Object { $app.ToLowerInvariant().Contains($_) }).Count
        if ($type -eq 'Application') {
            if ($risky.Count) { $appPosture.Add("$app — $($risky -join ', ') (application permission, whole tenant)") }
            continue
        }
        if (-not $risky.Count -and -not $abused) { continue }
        $principals = @($rows | ForEach-Object { if ($_['consenttype'] -eq 'AllPrincipals') { 'all users' } elseif ($_['principaluserprincipalname']) { "$($_['principaluserprincipalname'])".ToLowerInvariant() } else { "$($_['principaldisplayname'])" } } | Where-Object { $_ } | Sort-Object -Unique)
        $consent = $A.Findings | Where-Object { $_.rule -eq 'ID-CONSENT' -and $_.evidence.app -eq $app } | Select-Object -First 1
        if ($consent) {
            $consent.reasons.Add('grant still in place when OAuth permissions were collected (consent not yet revoked)')
            $consent.evidence['still granted'] = $true
            continue
        }
        $created = ConvertTo-BtUtc $r0['createddatetime']
        $unverified = -not "$($r0['publishername'])"
        $sev = if ($abused) { 'critical' } elseif ($unverified) { 'high' } else { 'medium' }
        $reasons = @()
        if ($abused) { $reasons += "$($Q1)$app$($Q2) is on the list of apps reported in BEC intrusions" }
        if ($unverified) { $reasons += 'no publisher recorded (unverified app)' }
        if (& $inRange $created) { $reasons += "service principal created during the investigated period ($(Format-BtHuman $created))" }
        foreach ($p in $principals) {
            $upn = Resolve-BtMailbox $A $p $(if ($p -eq 'all users') { '' } else { $p })
            [void](Add-BtFinding $A 'ID-CONSENT' $sev $upn $created "$p has granted $($Q1)$app$($Q2) access to mail or data" `
                "Delegated grant present when collected: $($scopes -join ', '). Grants survive password resets." `
                -Reasons $reasons -Raw $r0 -Evidence ([ordered]@{ app = $app; 'service principal' = "$($r0['clientobjectid'])"; scopes = $scopes; publisher = "$($r0['publishername'])"; source = 'OAuth grant snapshot' }))
        }
    }
    if ($appPosture.Count) {
        [void](Add-BtFinding $A 'PST-APP-MAILBOX' 'high' '' $null "$($appPosture.Count) application(s) can read or send mail tenant-wide" `
            'Application permissions are not tied to a user and are not limited by MFA or sign-in policies. If one of these apps or its secret is compromised, every mailbox is exposed.' `
            -Evidence ([ordered]@{ applications = @($appPosture) }))
    }

    # ---- MFA registration
    $mfa = @(Get-BtSnap $A 'MFA')
    $noMfa = @($mfa | Where-Object { "$($_['mfastatus'])" -match '^(disabled|false|none)$' } | ForEach-Object { "$($_['user'])".ToLowerInvariant() } | Where-Object { $_ })
    foreach ($u in $noMfa) { Add-BtContextNote $A $u 'No MFA method registered.' }
    if ($noMfa.Count) {
        [void](Add-BtFinding $A 'PST-NO-MFA' 'medium' '' $null "$($noMfa.Count) account(s) have no MFA method registered" `
            'These accounts can sign in with a password alone wherever Conditional Access does not block them.' -Evidence ([ordered]@{ accounts = $noMfa }))
    }

    # ---- Conditional Access
    $ca = @(Get-BtSnap $A 'CAPolicies')
    if ($ca.Count) {
        $legacy = @($ca | Where-Object { "$($_['clientapptypes'])" -match '(?i)exchangeActiveSync|other' })
        $hasGrant = $ca[0].ContainsKey('grantcontrols')
        $enforced = @($legacy | Where-Object { "$($_['state'])" -eq 'enabled' -and (-not $hasGrant -or "$($_['grantcontrols'])" -match '(?i)block') })
        if (-not $enforced.Count) {
            [void](Add-BtFinding $A 'PST-LEGACY-AUTH' 'high' '' $null 'Legacy authentication is not blocked' `
                ('No enabled Conditional Access policy targets legacy clients (Exchange ActiveSync / other).' +
                 $(if ($legacy.Count) { " Present but not enforced: $(($legacy | ForEach-Object { "$($Q1)$($_['displayname'])$($Q2) ($($_['state']))" }) -join ', ')." } else { '' })) `
                -Reasons @(if (-not $hasGrant) { 'the export does not include grant controls, so confirm the policy actually blocks' }) -Evidence ([ordered]@{ policies = @($legacy | ForEach-Object { "$($_['displayname']) [$($_['state'])]" }) }))
        }
        foreach ($p in ($ca | Where-Object { "$($_['state'])" -eq 'enabled' -and "$($_['excludeusers'])" })) {
            $names = @([regex]::Matches("$($p['excludeusers'])", '\(([^)]+)\)') | ForEach-Object { $_.Groups[1].Value })
            if (-not $names.Count) { $names = @("$($p['excludeusers'])" -split '[;,]' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
            foreach ($n in $names) { Add-BtContextNote $A (Resolve-BtMailbox $A $n $n.ToLowerInvariant()) "Excluded from Conditional Access policy $($Q1)$($p['displayname'])$($Q2)." }
            [void](Add-BtFinding $A 'PST-CA-EXCLUSION' 'medium' '' $null "$($names.Count) account(s) excluded from $($Q1)$($p['displayname'])$($Q2)" `
                'Excluded accounts are where attackers aim password sprays, because the policy does not apply to them.' `
                -Evidence ([ordered]@{ policy = "$($p['displayname'])"; excluded = $names; 'client apps' = "$($p['clientapptypes'])" }))
        }
    }

    # ---- mailbox permissions
    foreach ($r in @(Get-BtSnap $A 'MailboxPermissions')) {
        $mbx = "$($r['userprincipalname'])".ToLowerInvariant()
        foreach ($col in 'fullaccessusers', 'sendasusers', 'sendonbehalfusers') {
            foreach ($g in (Get-BtEmails $r[$col])) {
                if (-not $A.Access.ContainsKey($g)) { $A.Access[$g] = New-BtList }
                $right = @{ fullaccessusers = 'FullAccess'; sendasusers = 'SendAs'; sendonbehalfusers = 'SendOnBehalf' }[$col]
                $A.Access[$g].Add("$mbx ($right)")
            }
        }
        $inbox = "$($r['inboxpermissions']) $($r['inboxusers'])"
        if ($inbox -match '(?i)\b(Default|Anonymous)\b[^|;]*?(Reviewer|Editor|Author|Owner|ReadItems|PublishingEditor|NonEditingAuthor)') {
            $exists = $A.Findings | Where-Object { $_.rule -eq 'MBX-DELEGATION' -and $_.user -eq $mbx -and $_.evidence.grantee -in 'Default', 'Anonymous' }
            if (-not $exists) {
                [void](Add-BtFinding $A 'MBX-DELEGATION' 'medium' $mbx $null "$($Matches[1]) has $($Matches[2]) rights on $mbx's Inbox" `
                    'Folder permission present when collected. Default/Anonymous rights let every user (or anyone) read the folder; attackers use this to keep reading mail after losing the account.' `
                    -Raw $r -Evidence ([ordered]@{ grantee = $Matches[1]; rights = $Matches[2]; permissions = "$($r['inboxpermissions'])"; source = 'mailbox permission snapshot' }))
            }
        }
    }

    # ---- mailbox audit configuration
    $audit = @(Get-BtSnap $A 'AuditStatus')
    $bad = @($audit | Where-Object { -not (Test-BtTrue $_['auditenabled']) -or (Test-BtTrue $_['auditbypassenabled']) })
    foreach ($r in $bad) {
        $u = "$($r['userprincipalname'])".ToLowerInvariant()
        Add-BtContextNote $A $u $(if (Test-BtTrue $r['auditbypassenabled']) { 'Mailbox audit bypass is on: actions in this mailbox are not in the audit log.' } else { 'Mailbox auditing is off.' })
    }
    if ($bad.Count) {
        [void](Add-BtFinding $A 'PST-AUDIT' 'high' '' $null "Mailbox auditing is off or bypassed for $($bad.Count) mailbox(es)" `
            'Nothing these mailboxes do appears in the Unified Audit Log, so the detections above cannot see attacker activity in them. Attackers enable audit bypass to hide.' `
            -Evidence ([ordered]@{ mailboxes = @($bad | ForEach-Object { "$($_['userprincipalname']) (enabled: $($_['auditenabled']), bypass: $($_['auditbypassenabled']))" }) }))
    }
    $noMia = @($audit | Where-Object { "$($_['ownerauditactions'])" -and "$($_['ownerauditactions'])" -notmatch 'MailItemsAccessed' })
    if ($noMia.Count) { $A.Notes.Add("$($noMia.Count) mailbox(es) do not audit MailItemsAccessed for the owner, so mail reads by an attacker using the account are invisible.") }

    # ---- users, roles, devices
    foreach ($r in @(Get-BtSnap $A 'Users')) {
        $u = "$($r['userprincipalname'])".ToLowerInvariant()
        $pc = ConvertTo-BtUtc $r['lastpasswordchangedatetime']; if ($pc) { $A.PwdChanged[$u] = $pc }
        $created = ConvertTo-BtUtc $r['createddatetime']
        if ((& $inRange $created) -and -not ($A.Findings | Where-Object { $_.rule -eq 'ID-USER-CREATED' -and $_.user -eq $u })) {
            [void](Add-BtFinding $A 'ID-USER-CREATED' 'low' $u $created "Account $u created during the investigated period" `
                'Created inside the time range of the loaded logs; no matching directory audit event was loaded. Confirm it was requested.' -Raw $r)
        }
    }
    foreach ($r in @(Get-BtSnap $A 'RoleAssignments')) {
        $start = ConvertTo-BtUtc $r['startdatetime']; $u = "$($r['userprincipalname'])".ToLowerInvariant()
        if ((& $inRange $start) -and -not ($A.Findings | Where-Object { $_.rule -eq 'ID-ROLE' -and $_.user -eq $u })) {
            [void](Add-BtFinding $A 'ID-ROLE' 'medium' $u $start "$u assigned $($r['rolename'])" `
                "Role assignment ($($r['assignmenttype'])) started during the investigated period. Confirm it was a planned change." -Raw $r)
        }
    }
    $newDev = @(Get-BtSnap $A 'Devices' | Where-Object { & $inRange (ConvertTo-BtUtc $_['createddatetime']) })
    if ($newDev.Count) {
        [void](Add-BtFinding $A 'PST-NEW-DEVICE' 'low' '' $null "$($newDev.Count) device(s) registered during the investigated period" `
            'Attackers register devices to satisfy device-based Conditional Access. The export has no owner column, so match these against the sign-in logs by device ID.' `
            -Evidence ([ordered]@{ devices = @($newDev | ForEach-Object { "$($_['displayname']) — $($_['operatingsystem']), compliant: $($_['iscompliant']), created $($_['createddatetime']), id $($_['deviceid'])" }) }))
    }

    foreach ($k in 'PST-NO-MFA', 'PST-LEGACY-AUTH', 'PST-CA-EXCLUSION', 'PST-AUDIT', 'PST-APP-MAILBOX', 'PST-NEW-DEVICE') {
        $src = @{ 'PST-NO-MFA' = 'MFA'; 'PST-LEGACY-AUTH' = 'CAPolicies'; 'PST-CA-EXCLUSION' = 'CAPolicies'; 'PST-AUDIT' = 'AuditStatus'; 'PST-APP-MAILBOX' = 'OAuth'; 'PST-NEW-DEVICE' = 'Devices' }[$k]
        if ($A.Snap.ContainsKey($src)) { Set-BtRuleStatus $A $k 'ran' } else { Set-BtRuleStatus $A $k 'skipped' "no $($script:KindLabels[$src]) export loaded" }
    }
}

function Invoke-BtAlertRules {
    param($A)
    $alerts = @(Get-BtSnap $A 'SecurityAlerts')
    if (-not $alerts.Count) { Set-BtRuleStatus $A 'EXT-ALERT' 'skipped' 'no security alerts export loaded'; return }
    $seen = @{}
    foreach ($r in $alerts) {
        $u = "$($r['affecteduser'])".ToLowerInvariant(); $title = "$($r['title'])"
        if (-not $u -or $seen["$u|$title"]) { continue }; $seen["$u|$title"] = 1
        $sev = switch -regex ("$($r['severity'])") { 'high' { 'high' } 'medium' { 'medium' } 'low' { 'low' } default { 'info' } }
        if ("$($r['status'])" -match 'resolved' -and "$($r['feedback'])" -match 'false') { $sev = 'info' }
        [void](Add-BtFinding $A 'EXT-ALERT' $sev $u (ConvertTo-BtUtc ($r['eventdatetime'] ?? $r['createddatetime'])) "Microsoft alert: $title" `
            "$($r['provider']) raised $($Q1)$title$($Q2) ($($r['severity']), $($r['status'])) for $u. $($r['description'])" -Raw $r `
            -Evidence ([ordered]@{ provider = "$($r['provider'])"; category = "$($r['category'])"; status = "$($r['status'])"; source = "$($r['detectionsource'])" }))
    }
    Set-BtRuleStatus $A 'EXT-ALERT' 'ran'
}

function Invoke-BtMailRules {
    param($A)
    if (-not $A.Mail.Count) {
        Set-BtRuleStatus $A 'MAIL-BURST' 'skipped' 'no message trace loaded'; Set-BtRuleStatus $A 'MAIL-FRAUD-RCPT' 'skipped' 'no message trace loaded'; return
    }
    $w = [timespan]::FromMinutes($A.Cfg.MailBurstWindowMin)
    $outbound = @($A.Mail | Where-Object { $_.ts -and $_.sender -and -not (Test-BtExternal $A $_.sender) })
    foreach ($g in ($outbound | Group-Object { $_.sender })) {
        $evs = @($g.Group); $i = 0
        while ($i -lt $evs.Count) {
            $j = $i; $rc = [System.Collections.Generic.HashSet[string]]::new()
            while ($j -lt $evs.Count -and ($evs[$j].ts - $evs[$i].ts) -le $w) { [void]$rc.Add($evs[$j].recipient); $j++ }
            if ($rc.Count -ge $A.Cfg.MailBurstRecipients) {
                $burst = @($evs[$i..($j - 1)])
                $ext = @($rc | Where-Object { Test-BtExternal $A $_ })
                $subjects = @($burst.subject | Group-Object | Sort-Object Count -Descending | Select-Object -First 3 | ForEach-Object { "$($_.Name) ($($_.Count))" })
                $c = Get-BtCorrelatedSeverity $A 'high' $g.Name $burst[0].ts ''
                [void](Add-BtFinding $A 'MAIL-BURST' $c[0] $g.Name $burst[0].ts "$($g.Name) mailed $($rc.Count) recipients in $([int]($burst[-1].ts - $burst[0].ts).TotalMinutes) minutes" `
                    "$($burst.Count) messages to $($rc.Count) recipients ($($ext.Count) external) between $(Format-BtHuman $burst[0].ts) and $(Format-BtHuman $burst[-1].ts). Compromised mailboxes are used to phish the victim's contacts, who trust the sender." `
                    -Reasons $c[1] -Events $burst -Evidence ([ordered]@{ subjects = $subjects; 'external recipients' = @($ext | Sort-Object); 'internal recipients' = @($rc | Where-Object { $_ -notin $ext } | Sort-Object)
                                                                       failed = @($burst | Where-Object { $_.status -match 'fail' }).Count }))
                $i = $j
            }
            else { $i++ }
        }
    }
    Set-BtRuleStatus $A 'MAIL-BURST' 'ran'

    foreach ($g in ($outbound | Group-Object { $_.sender })) {
        $u = $g.Name
        if (-not $A.Windows.ContainsKey($u)) { continue }
        $attackerSubjects = @($A.Findings | Where-Object { $_.rule -eq 'MBX-FLAGGED-IP' -and $_.user -eq $u -and $_.evidence.corroborated } | ForEach-Object { $_.evidence['sent subjects'] }) | Where-Object { $_ }
        $inWin = @($g.Group | Where-Object { $m = $_; (Test-BtExternal $A $m.recipient) -and @($A.Windows[$u] | Where-Object { $_.a -le $m.ts -and $m.ts -le $_.b }).Count })
        if (-not $inWin.Count) { continue }
        $matched = @($inWin | Where-Object { $_.subject -in $attackerSubjects })
        $rcpts = @($inWin.recipient | Sort-Object -Unique)
        $first = $inWin[0].ts
        # replies = inbound mail from those recipients whose subject continues a thread sent during the window
        $norm = { param($t) ("$t" -replace '^\s*((re|fw|fwd|aw|sv)\s*:\s*)+', '').Trim().ToLowerInvariant() }
        $threads = [System.Collections.Generic.HashSet[string]]::new()
        foreach ($m in $(if ($matched.Count) { $matched } else { $inWin })) { [void]$threads.Add((& $norm $m.subject)) }
        $replies = @($A.Mail | Where-Object { $_.recipient -eq $u -and $_.sender -in $rcpts -and $_.ts -gt $first -and $threads.Contains((& $norm $_.subject)) } |
            ForEach-Object { "$(Format-BtIso $_.ts)  $($_.sender)  $($Q1)$($_.subject)$($Q2)" })
        $sev = if ($matched.Count) { 'critical' } else { 'high' }
        $reasons = @()
        if ($matched.Count) { $reasons += "$($matched.Count) message(s) match subjects sent from attacker IPs in the audit log" }
        if ($replies.Count) { $reasons += "$($replies.Count) repl(ies) came back from these recipients — a payment conversation may be under way" }
        [void](Add-BtFinding $A 'MAIL-FRAUD-RCPT' $sev $u $first "$($rcpts.Count) external recipient(s) got mail from $u during suspicious activity" `
            ("$($inWin.Count) external message(s) sent inside suspicious windows. Some may be the real user's mail; " +
             $(if ($matched.Count) { "those matching attacker-sent subjects are confirmed." } else { 'compare against the user before contacting recipients.' })) `
            -Reasons $reasons -Events $inWin -Evidence ([ordered]@{
                'confirmed fraud messages' = @($matched | ForEach-Object { "$(Format-BtIso $_.ts)  $($_.recipient)  $($Q1)$($_.subject)$($Q2)" })
                recipients = $rcpts; replies = $replies }))
    }
    Set-BtRuleStatus $A 'MAIL-FRAUD-RCPT' 'ran'
}
