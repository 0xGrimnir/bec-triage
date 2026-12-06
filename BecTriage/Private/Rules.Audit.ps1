# Unified Audit Log mailbox detections and directory-change detections
# (directory changes come from UAL AzureActiveDirectory records and/or Graph directory audits).

function Merge-BtDirectory {
    # Split UAL directory records out of the mailbox stream and merge them with Graph directory audits.
    param($A)
    $mailbox = New-BtList; $fromUal = New-BtList; $logons = New-BtList
    foreach ($e in $A.Ual) {
        if ($e.op -in 'UserLoggedIn', 'UserLoginFailed') { $logons.Add($e); continue }
        if ($e.workload -eq 'AzureActiveDirectory') { $fromUal.Add((ConvertTo-BtDirEventFromUal $e)) } else { $mailbox.Add($e) }
    }
    $A.Ual = $mailbox
    # Sign-ins rebuilt from UAL logons only when no Entra sign-in export was loaded
    if ($A.Si.Count -eq 0 -and $logons.Count) {
        $A.Si = [System.Collections.Generic.List[object]]@($logons | ForEach-Object { ConvertTo-BtSignInFromUalLogon $_ })
        $A.Notes.Add('No Entra sign-in export was loaded; sign-ins were rebuilt from UAL UserLoggedIn records, which carry no location, ASN or risk data. Load the Entra sign-in logs for full coverage.')
    }
    $key = { param($d) '{0}|{1}|{2}|{3:yyyyMMddHHmm}' -f $d.activity.ToLowerInvariant(), $d.actor, $(if ($d.targetUpn) { $d.targetUpn } else { $d.targetName.ToLowerInvariant() }), $d.ts }
    $index = @{}
    foreach ($d in $A.Dir) { $index[(& $key $d)] = $d }
    $dupes = 0
    foreach ($d in $fromUal) {
        $k = & $key $d
        if ($index.ContainsKey($k)) {
            $g = $index[$k]; $dupes++
            if (-not $g.ip -and $d.ip) { $g.ip = $d.ip }
            continue
        }
        $index[$k] = $d; $A.Dir.Add($d)
    }
    if ($dupes) { $A.Notes.Add("$dupes directory change(s) appeared in both the audit log and the Entra directory audit export; each was counted once.") }
    $A.Dir = [System.Collections.Generic.List[object]]@($A.Dir | Sort-Object { if ($_.ts) { $_.ts } else { [datetime]::MinValue } })
}

# ---------------------------------------------------------------- inbox rules

function Measure-BtInboxRule {
    # Score an inbox rule. Returns @(severity or $null, reasons, points)
    param($A, [string]$Name, [string]$Folder, [bool]$Delete, [bool]$MarkRead, [string[]]$Forward, [string]$Conditions, [string[]]$Senders)
    $ref = $A.Ref; $pts = 0; $reasons = New-BtList
    $fl = "$Folder".Replace('/', '\').Split('\')[-1].Trim().ToLowerInvariant()
    if ($fl -in $ref.StrongHideFolders) { $pts += 2; $reasons.Add("moves mail to a folder people rarely open ($Folder)") }
    elseif ($fl -in $ref.WeakHideFolders) { $pts += 1; $reasons.Add("moves mail to $Folder") }
    elseif ($fl.Length -gt 30 -and -not $fl.Contains(' ')) { $pts += 1; $reasons.Add('moves mail to a folder referenced only by ID') }
    if ($Delete) { $pts += 2; $reasons.Add('deletes matching mail') }
    if ($MarkRead) { $pts += 1; $reasons.Add('marks matching mail as read') }
    $ext = @($Forward | Where-Object { $_ -and (Test-BtExternal $A $_) })
    if ($ext.Count) { $pts += 3; $reasons.Add('forwards or redirects to external address: ' + ($ext -join ', ')) }
    elseif (@($Forward | Where-Object { $_ }).Count) { $pts += 1; $reasons.Add('forwards or redirects internally: ' + ($Forward -join ', ')) }
    $kw = @($script:KeywordRegex.Matches("$Conditions") | ForEach-Object { $_.Value.ToLowerInvariant() } | Sort-Object -Unique)
    if ($kw.Count) { $pts += 2; $reasons.Add('matches payment or security terms: ' + ($kw -join ', ')) }
    $n = "$Name".Trim()
    if ($n -eq '' -or $n.Length -le 2 -or $n -match '^[\W_]+$' -or @($n.ToLowerInvariant().ToCharArray() | Sort-Object -Unique).Count -eq 1) {
        $pts += 2; $reasons.Add("rule name is meaningless ($($Q1)$Name$($Q2))")
    }
    if (@($Senders | Where-Object { $_ }).Count -and ($Delete -or $fl -in $ref.StrongHideFolders)) {
        $pts += 1; $reasons.Add('hides mail from specific sender(s): ' + ($Senders -join ', '))
    }
    $sev = if ($pts -ge 6) { 'critical' } elseif ($pts -ge 4) { 'high' } elseif ($pts -ge 2) { 'medium' } elseif ($pts -eq 1) { 'low' } else { $null }
    return @($sev, [string[]]$reasons, $pts)
}

function Get-BtRuleVerb {
    param($A, [string[]]$Forward, [bool]$Delete, [string]$Folder)
    if (@($Forward | Where-Object { $_ -and (Test-BtExternal $A $_) }).Count) { return 'forwards mail out' }
    if ($Delete) { return 'deletes mail' }
    if ($Folder) { return 'hides mail' }
    return 'changes mail handling'
}

function Invoke-BtInboxRuleRules {
    param($A)
    foreach ($e in $A.Ual) {
        $op = $e.op.ToLowerInvariant(); $ad = $e.data
        if ($op -in 'new-inboxrule', 'set-inboxrule', 'enable-inboxrule') {
            $P = ConvertTo-BtNameValue (Get-BtValue $ad 'Parameters')
            $ident = "$($P['Identity'])"
            $name = "$($P['Name'])"
            if (-not $name -and $ident.Contains('\')) { $name = $ident.Split('\')[-1] }
            if (-not $name) { $name = "$(Get-BtValue $ad 'ObjectId')".Split('\')[-1] }
            $owner = Resolve-BtMailbox $A ($P['Mailbox'] ?? $(if ($ident.Contains('\')) { $ident } else { Get-BtValue $ad 'ObjectId' })) $e.user
            $fwd = @(foreach ($k in 'ForwardTo', 'RedirectTo', 'ForwardAsAttachmentTo') { Get-BtEmails $P[$k] })
            $cond = (@('SubjectContainsWords', 'BodyContainsWords', 'SubjectOrBodyContainsWords', 'FromAddressContainsWords',
                       'HeaderContainsWords', 'From', 'RecipientAddressContainsWords') | ForEach-Object { "$($P[$_])" }) -join ' '
            $senders = @((Get-BtEmails $P['From']) + (Get-BtEmails $P['FromAddressContainsWords']))
            $folder = "$($P['MoveToFolder'] ?? $P['CopyToFolder'])"
            $delete = (Test-BtTrue $P['DeleteMessage']) -or (Test-BtTrue $P['SoftDeleteMessage'])
            $markRead = Test-BtTrue $P['MarkAsRead']
            $detail = [ordered]@{}; foreach ($k in $P.Keys) { if ($k -notin 'AlwaysDeleteOutlookRulesBlob', 'Force') { $detail[$k] = $P[$k] } }
        }
        elseif ($op -eq 'updateinboxrules') {
            $props = ConvertTo-BtNameValue (Get-BtValue $ad 'OperationProperties')
            $ruleOp = "$($props['RuleOperation'])".ToLowerInvariant()
            $name = "$($props['RuleName'])"
            $owner = Resolve-BtMailbox $A (Get-BtValue $ad 'MailboxOwnerUPN') $e.user
            if ($ruleOp -match 'remove|delete') { Add-BtRuleRemoved $A $e $owner $name; continue }
            $actions = "$($props['RuleActions'])"; $al = $actions.ToLowerInvariant()
            $cond = "$($props['RuleCondition'])"
            $folder = if ($actions -match '(?i)folder"?\s*[:=]\s*"?([^",}\]]+)') { $Matches[1] } else { @($A.Ref.StrongHideFolders + $A.Ref.WeakHideFolders | Where-Object { $al.Contains($_) })[0] }
            $delete = $al.Contains('delete'); $markRead = $al.Contains('markasread') -or $al.Contains('mark as read')
            $fwd = if ($al -match 'forward|redirect') { @(Get-BtEmails $actions) } else { @() }
            $senders = @(Get-BtEmails $cond); $detail = $props
        }
        elseif ($op -in 'remove-inboxrule', 'disable-inboxrule') {
            $P = ConvertTo-BtNameValue (Get-BtValue $ad 'Parameters')
            $ident = "$($P['Identity'] ?? (Get-BtValue $ad 'ObjectId'))"
            Add-BtRuleRemoved $A $e (Resolve-BtMailbox $A ($P['Mailbox'] ?? $ident) $e.user) $ident.Split('\')[-1] -Disabled:($op -eq 'disable-inboxrule')
            continue
        }
        else { continue }
        $m = Measure-BtInboxRule $A $name $folder $delete $markRead $fwd $cond $senders
        if (-not $m[0]) { continue }
        $c = Get-BtCorrelatedSeverity $A $m[0] $owner $e.ts $e.ip
        $actor = if ($owner -ne $e.user) { " Created by $($e.user)." } else { '' }
        [void](Add-BtFinding $A 'MBX-INBOX-RULE' $c[0] $owner $e.ts "Inbox rule $($Q1)$name$($Q2) $(Get-BtRuleVerb $A $fwd $delete $folder)" `
            "$($e.op) on $owner from $(if ($e.ip) { $e.ip } else { 'unknown IP' }): $($m[1] -join '; ').$actor" `
            -Ip $e.ip -Reasons (@($m[1]) + @($c[1])) -Raw $ad -Events @($e) `
            -Evidence ([ordered]@{ 'rule name' = $name; mailbox = $owner; operation = $e.op; parameters = $detail; score = $m[2]; source = 'audit log' }))
    }
    Set-BtRuleStatus $A 'MBX-RULE-REMOVED' 'ran'
}

function Add-BtRuleRemoved {
    param($A, $E, [string]$Owner, [string]$Name, [switch]$Disabled)
    [void](Add-BtFinding $A 'MBX-RULE-REMOVED' 'info' $Owner $E.ts "Inbox rule $($Q1)$Name$($Q2) $(if ($Disabled) { 'disabled' } else { 'removed' })" `
        "$($E.op) by $($E.user) from $(if ($E.ip) { $E.ip } else { 'unknown IP' }). Usually remediation; if the actor is the attacker it is cleanup." `
        -Ip $E.ip -Raw $E.data -Events @($E) -Evidence ([ordered]@{ 'rule name' = $Name; actor = $E.user }))
}

# ---------------------------------------------------------------- mailbox configuration

function Invoke-BtMailboxConfigRules {
    param($A)
    foreach ($e in $A.Ual) {
        $op = $e.op.ToLowerInvariant(); $ad = $e.data
        if ($op -notin 'set-mailbox', 'add-mailboxpermission', 'add-recipientpermission', 'add-mailboxfolderpermission',
            'set-mailboxfolderpermission', 'new-transportrule', 'set-transportrule') { continue }
        $P = ConvertTo-BtNameValue (Get-BtValue $ad 'Parameters')
        switch ($op) {
            'set-mailbox' {
                $owner = Resolve-BtMailbox $A ($P['Identity'] ?? (Get-BtValue $ad 'ObjectId')) $e.user
                if ($P.ContainsKey('ForwardingSmtpAddress') -or $P.ContainsKey('ForwardingAddress')) {
                    $rawT = "$($P['ForwardingSmtpAddress'] ?? $P['ForwardingAddress'])"
                    if ($rawT.Trim().ToLowerInvariant() -in '', '$null', 'null') {
                        [void](Add-BtFinding $A 'MBX-FORWARDING' 'info' $owner $e.ts "Forwarding cleared on $owner" "Set-Mailbox by $($e.user) removed mailbox forwarding." -Ip $e.ip -Raw $ad -Events @($e))
                    }
                    else {
                        $targets = @(Get-BtEmails $rawT); if (-not $targets.Count) { $targets = @($rawT -replace '(?i)^smtp:', '') }
                        $ext = [bool]@($targets | Where-Object { $_ -match '@' -and (Test-BtExternal $A $_) }).Count
                        $keep = Test-BtTrue $P['DeliverToMailboxAndForward']
                        $c = Get-BtCorrelatedSeverity $A $(if ($ext) { 'critical' } else { 'medium' }) $owner $e.ts $e.ip
                        [void](Add-BtFinding $A 'MBX-FORWARDING' $c[0] $owner $e.ts "$(if ($ext) { 'External' } else { 'Internal' }) forwarding set on $owner" `
                            ("All mail to $owner is forwarded to $($targets -join ', ')" + $(if ($keep) { ' (a copy stays in the mailbox, so the user notices nothing)' } else { '' }) + ". Set by $($e.user) from $(if ($e.ip) { $e.ip } else { 'unknown IP' }).") `
                            -Ip $e.ip -Reasons $c[1] -Raw $ad -Events @($e) -Evidence ([ordered]@{ 'forward to' = $targets; 'keep copy' = $keep }))
                    }
                }
                if ($P['GrantSendOnBehalfTo']) { Add-BtDelegation $A $e $owner "$($P['GrantSendOnBehalfTo'])" 'SendOnBehalf' }
            }
            { $_ -in 'add-mailboxpermission', 'add-recipientpermission' } {
                $owner = Resolve-BtMailbox $A ($P['Identity'] ?? (Get-BtValue $ad 'ObjectId')) $e.user
                Add-BtDelegation $A $e $owner "$($P['User'] ?? $P['Trustee'] ?? '?')" "$($P['AccessRights'])"
            }
            { $_ -in 'add-mailboxfolderpermission', 'set-mailboxfolderpermission' } {
                $ident = "$($P['Identity'])"; $who = "$($P['User'] ?? '?')"; $rights = "$($P['AccessRights'])"
                Add-BtDelegation $A $e (Resolve-BtMailbox $A $ident.Split(':')[0] $e.user) $who "$rights on $ident" `
                    -Broad:($who -in 'Default', 'Anonymous' -and $rights -notin '', 'None')
            }
            default {
                $tgt = @(foreach ($k in 'BlindCopyTo', 'RedirectMessageTo', 'AddToRecipients', 'CopyTo') { Get-BtEmails $P[$k] })
                $scl = "$($P['SetSCL'])" -eq '-1'
                if (-not $tgt.Count -and -not $scl) { continue }
                $ext = @($tgt | Where-Object { Test-BtExternal $A $_ })
                $base = if ($ext.Count) { 'critical' } elseif ($tgt.Count) { 'medium' } else { 'medium' }
                $c = Get-BtCorrelatedSeverity $A $base $e.user $e.ts $e.ip
                $what = if ($tgt.Count) { "sends copies to $($tgt -join ', ')" } else { 'bypasses spam filtering (SCL -1)' }
                [void](Add-BtFinding $A 'MBX-TRANSPORT' $c[0] $e.user $e.ts "Transport rule $($Q1)$($P['Name'])$($Q2) $what" `
                    "$($e.op) by $($e.user) from $(if ($e.ip) { $e.ip } else { 'unknown IP' }) applies organisation-wide$(if ($ext.Count) { ' and sends mail to an external address' })." `
                    -Ip $e.ip -Reasons $c[1] -Raw $ad -Events @($e) -Evidence ([ordered]@{ parameters = $P; source = 'audit log' }))
            }
        }
    }
    foreach ($r in 'MBX-FORWARDING', 'MBX-DELEGATION', 'MBX-TRANSPORT') { Set-BtRuleStatus $A $r 'ran' }
}

function Add-BtDelegation {
    param($A, $E, [string]$Owner, [string]$Who, [string]$Rights, [switch]$Broad)
    $c = Get-BtCorrelatedSeverity $A $(if ($Broad) { 'high' } else { 'low' }) $Owner $E.ts $E.ip
    if (-not $c[1].Count) {
        $c2 = Get-BtCorrelation $A $E.user $E.ts $E.ip
        if ($c2[0]) { $c = @((Step-BtSeverity $c[0]), $c2[1]) }
    }
    [void](Add-BtFinding $A 'MBX-DELEGATION' $c[0] $Owner $E.ts "$Who granted $(if ($Rights) { $Rights } else { 'access' }) on $Owner" `
        ("$($E.op) by $($E.user) from $(if ($E.ip) { $E.ip } else { 'unknown IP' })." + $(if ($Broad) { ' Granting Default/Anonymous access to a folder exposes it to everyone.' } else { ' Confirm the change was requested.' })) `
        -Ip $E.ip -Reasons $c[1] -Raw $E.data -Events @($E) -Evidence ([ordered]@{ grantee = $Who; rights = $Rights; actor = $E.user }))
}

# ---------------------------------------------------------------- searches, deletion, sharing, attacker activity

function Invoke-BtSearchRules {
    param($A)
    $ops = @($A.Ual.op | Sort-Object -Unique)
    $groups = $A.Ual | Where-Object { $_.op -in 'SearchQueryPerformed', 'SearchQueryInitiated', 'Search' } | Group-Object { $_.user }
    foreach ($g in $groups) {
        $hits = @(foreach ($e in $g.Group) {
            $props = ConvertTo-BtNameValue (Get-BtValue $e.data 'OperationProperties')
            $q = "$(Get-BtFirst $e.data @('QueryText', 'SearchQuery', 'Query'))"; if (-not $q) { $q = "$($props['QueryText'] ?? $props['SearchQuery'])" }
            if ($q -and $script:KeywordRegex.IsMatch($q)) { @{ e = $e; q = $q } }
        })
        if (-not $hits.Count) { continue }
        $notes = @(); $sev = 'medium'
        foreach ($h in $hits) { $c = Get-BtCorrelation $A $g.Name $h.e.ts $h.e.ip; if ($c[0]) { $sev = 'high'; $notes = $c[1]; break } }
        [void](Add-BtFinding $A 'MBX-SEARCH' $sev $g.Name $hits[0].e.ts "$($g.Name) mailbox searched for payment terms" `
            ("$($hits.Count) searches for terms such as " + (($hits | Select-Object -First 5 | ForEach-Object { "$($Q1)$($_.q)$($Q2)" }) -join ', ') + '. Attackers search for invoices and bank details to pick a payment to divert.') `
            -Ip $hits[0].e.ip -Reasons $notes -Events @($hits.e) `
            -Evidence ([ordered]@{ queries = @($hits | ForEach-Object { "$(Format-BtIso $_.e.ts)  $(if ($_.e.ip) { $_.e.ip } else { '-' })  $($_.q)" }) }))
    }
    $has = $ops -contains 'SearchQueryPerformed' -or $ops -contains 'SearchQueryInitiated'
    Set-BtRuleStatus $A 'MBX-SEARCH' $(if ($has) { 'ran' } else { 'partial' }) $(if ($has) { '' } else { 'no SearchQueryPerformed records (needs Audit Premium and search auditing enabled)' })
}

function Invoke-BtMassDeleteRules {
    param($A)
    $w = [timespan]::FromMinutes($A.Cfg.MassDeleteWindowMin)
    $byUser = $A.Ual | Where-Object { $_.ts -and $_.op -in 'SoftDelete', 'HardDelete', 'MoveToDeletedItems' } |
        Group-Object { Resolve-BtMailbox $A (Get-BtValue $_.data 'MailboxOwnerUPN') $_.user }
    foreach ($g in $byUser) {
        $evs = @($g.Group | ForEach-Object { $n = @(Get-BtValue $_.data 'AffectedItems').Count; @{ e = $_; n = [math]::Max(1, $n) } })
        $i = 0
        while ($i -lt $evs.Count) {
            $j = $i; $total = 0
            while ($j -lt $evs.Count -and ($evs[$j].e.ts - $evs[$i].e.ts) -le $w) { $total += $evs[$j].n; $j++ }
            if ($total -ge $A.Cfg.MassDeleteItems) {
                $burst = @($evs[$i..($j - 1)].e)
                $folders = [ordered]@{}; $subjects = New-BtList
                foreach ($bi in $burst) {
                    foreach ($it in @(Get-BtValue $bi.data 'AffectedItems')) {
                        $fp = "$(Get-BtValue $it 'ParentFolder.Path')"; $folders[$fp] = 1 + $folders[$fp]
                        $sj = Get-BtValue $it 'Subject'; if ($sj -and -not $subjects.Contains($sj)) { $subjects.Add($sj) }
                    }
                }
                $ips = @($burst.ip | Where-Object { $_ } | Sort-Object -Unique)
                $c = Get-BtCorrelatedSeverity $A 'medium' $g.Name $burst[0].ts $(if ($ips.Count) { $ips[0] } else { '' })
                $top = ($folders.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 1).Key
                [void](Add-BtFinding $A 'MBX-MASS-DELETE' $c[0] $g.Name $burst[0].ts "$total items deleted from $($g.Name)" `
                    ("$total items deleted in $($burst.Count) operations between $(Format-BtHuman $burst[0].ts) and $(Format-BtHuman $burst[-1].ts)" + $(if ($top) { ", mostly from $top" } else { '' }) + '. Deleting sent fraud mail is a common cover-up step.') `
                    -Ip $(if ($ips.Count) { $ips[0] } else { '' }) -Reasons $c[1] -Events $burst `
                    -Evidence ([ordered]@{ folders = $folders; subjects = @($subjects | Select-Object -First 10); IPs = $ips }))
                $i = $j
            }
            else { $i++ }
        }
    }
    Set-BtRuleStatus $A 'MBX-MASS-DELETE' 'ran'
}

function Invoke-BtSharingRules {
    param($A)
    foreach ($e in $A.Ual) {
        if ($e.op -notin 'AnonymousLinkCreated', 'AnonymousLinkUpdated') { continue }
        $c = Get-BtCorrelation $A $e.user $e.ts $e.ip
        if (-not $c[0]) { continue }
        $file = "$(Get-BtFirst $e.data @('SourceFileName', 'ObjectId'))"
        [void](Add-BtFinding $A 'SP-ANON-LINK' 'medium' $e.user $e.ts "Anonymous link to $($Q1)$file$($Q2)" `
            "$($e.user) created an anyone-with-the-link share during suspicious activity. Attackers host phishing lures in the victim's OneDrive to send to the victim's contacts." `
            -Ip $e.ip -Reasons $c[1] -Raw $e.data -Events @($e) -Evidence ([ordered]@{ file = "$(Get-BtValue $e.data 'ObjectId')" }))
    }
    Set-BtRuleStatus $A 'SP-ANON-LINK' 'ran'
}

function Invoke-BtFlaggedActivityRules {
    param($A)
    $ops = @($A.Ual.op | Sort-Object -Unique)
    $groups = $A.Ual | Where-Object { $_.ip -and $A.Flagged.ContainsKey($_.ip) } |
        Group-Object { Resolve-BtMailbox $A (Get-BtValue $_.data 'MailboxOwnerUPN') $_.user }
    foreach ($g in $groups) {
      # activity from corroborated addresses is one finding; activity from addresses with a single weak
      # indicator (a hosting network, an odd user agent) is reported separately and rated lower
      foreach ($firm in $true, $false) {
        $evs = @($g.Group | Where-Object { (Test-BtCorroborated $A $_.ip) -eq $firm })
        if (-not $evs.Count) { continue }
        $opc = [ordered]@{}; foreach ($o in ($evs | Group-Object { $_.op } | Sort-Object Count -Descending)) { $opc[$o.Name] = $o.Count }
        $items = 0; foreach ($e in $evs) { if ($e.op -eq 'MailItemsAccessed') { $n = ConvertTo-BtInt (Get-BtValue $e.data 'OperationCount'); $items += $(if ($n) { $n } else { 1 }) } }
        $sent = @($evs | Where-Object { $_.op -in 'Send', 'SendAs', 'SendOnBehalf' } | ForEach-Object { "$(Get-BtValue $_.data 'Item.Subject')" })
        $files = @($evs | Where-Object { $_.op -like 'File*' } | ForEach-Object { "$(Get-BtValue $_.data 'SourceFileName')" } | Where-Object { $_ } | Sort-Object -Unique)
        $ips = @($evs.ip | Sort-Object -Unique)
        $parts = @($opc.GetEnumerator() | Select-Object -First 8 | ForEach-Object { "$($_.Value)× $($_.Key)" })
        $sev = if (-not $firm) { 'medium' } elseif ($sent.Count) { 'critical' } else { 'high' }
        $title = if ($firm) { "Mailbox activity for $($g.Name) from flagged IPs" } else { "Mailbox activity for $($g.Name) from an address with one weak indicator" }
        [void](Add-BtFinding $A 'MBX-FLAGGED-IP' $sev $g.Name $evs[0].ts $title `
            ("$($evs.Count) audit events from $($ips -join ', ') between $(Format-BtHuman $evs[0].ts) and $(Format-BtHuman $evs[-1].ts): $($parts -join ', ')." +
             $(if ($items) { " About $items mail items were read." } else { '' }) + $(if ($sent.Count) { " $($sent.Count) message(s) were sent." } else { '' }) +
             $(if (-not $firm) { ' Nothing else ties the address to an intruder, and a VPN or the user''s own tooling would look the same, so confirm with the user before acting.' } else { '' })) `
            -Ip $ips[0] -Reasons @($ips | ForEach-Object { "${_}: $((@($A.Flagged[$_]) | Sort-Object) -join ', ')" }) -Events $evs `
            -Evidence ([ordered]@{ operations = $opc; 'mail items accessed' = $items; 'sent subjects' = $sent; files = $files
                                   first = Format-BtIso $evs[0].ts; last = Format-BtIso $evs[-1].ts; corroborated = $firm }))
      }
    }
    $has = $ops -contains 'MailItemsAccessed'
    Set-BtRuleStatus $A 'MBX-FLAGGED-IP' $(if ($has) { 'ran' } else { 'partial' }) $(if ($has) { '' } else { 'no MailItemsAccessed records, so mail reads are not visible' })
}

# ---------------------------------------------------------------- directory changes

function Invoke-BtDirectoryRules {
    param($A)
    $ref = $A.Ref
    foreach ($d in $A.Dir) {
        $act = $d.activity.ToLowerInvariant()
        if ($act -eq 'consent to application') {
            $perms = "$($d.props['ConsentAction.Permissions'])"
            $scopes = @([regex]::Matches($perms, 'Scope:\s*([^,\]]+)') | ForEach-Object { $_.Groups[1].Value -split '\s+' } | Where-Object { $_ } |
                ForEach-Object { $_.ToLowerInvariant() } | Sort-Object -Unique)
            $app = if ($d.targetName) { $d.targetName } else { "$($d.targetId)" }
            $admin = Test-BtTrue $d.props['ConsentContext.IsAdminConsent']
            $risky = @($scopes | Where-Object { $_ -in $ref.RiskyScopes })
            $abused = [bool]@($A.AbusedApps | Where-Object { $app.ToLowerInvariant().Contains($_) }).Count
            $base = if ($abused) { 'critical' } elseif ($risky.Count) { 'high' } else { 'medium' }
            $c = Get-BtCorrelatedSeverity $A $base $d.actor $d.ts $d.ip
            $reasons = @()
            if ($abused) { $reasons += "$($Q1)$app$($Q2) is on the list of apps reported in BEC intrusions" }
            if ($risky.Count) { $reasons += 'grants mailbox / data access: ' + ($risky -join ', ') }
            if ($admin) { $reasons += 'admin consent: applies to the whole tenant' }
            [void](Add-BtFinding $A 'ID-CONSENT' $c[0] $d.actor $d.ts "$($d.actor) consented to $($Q1)$app$($Q2)" `
                "OAuth consent granted to $app with scopes $(if ($scopes.Count) { $scopes -join ', ' } else { '(not recorded)' })$(if ($d.ip) { " from $($d.ip)" }). The app keeps access after a password reset until the grant is removed." `
                -Ip $d.ip -Reasons ($reasons + @($c[1])) -Raw $d.raw -Events @($d) `
                -Evidence ([ordered]@{ app = $app; 'service principal' = $d.targetId; scopes = $scopes; 'admin consent' = $admin; source = $d.origin }))
        }
        elseif ($act -match 'security info|authentication method|strongauthentication' -or
                ($act -eq 'update user' -and @($d.props.Keys | Where-Object { $_ -match 'StrongAuthentication' }).Count)) {
            $target = if ($d.targetUpn) { $d.targetUpn } else { $d.actor }
            $detail = "$($d.details['additionalDetails'] ?? $d.details['Method'])"
            if (-not $detail) { $detail = (@($d.props.Keys | Where-Object { $_ -match 'StrongAuth' }) -join ', ') }
            $c = Get-BtCorrelatedSeverity $A 'medium' $target $d.ts $d.ip
            [void](Add-BtFinding $A 'ID-MFA-CHANGE' $c[0] $target $d.ts "$($d.activity) — $target" `
                ("$(if ($detail) { $detail } else { $d.activity }). Attackers add their own authenticator so they can sign back in after a password reset." + $(if ($d.actor -ne $target) { " Performed by $($d.actor)." } else { '' })) `
                -Ip $d.ip -Reasons $c[1] -Raw $d.raw -Events @($d) -Evidence ([ordered]@{ activity = $d.activity; detail = $detail; actor = $d.actor; source = $d.origin }))
        }
        elseif ($act -match '^add (eligible )?member to role') {
            $target = if ($d.targetUpn) { $d.targetUpn } else { $d.targetName }
            $role = "$($d.props['Role.DisplayName'])"; if (-not $role) { $role = 'a directory role' }
            $c = Get-BtCorrelatedSeverity $A 'high' $d.actor $d.ts $d.ip
            [void](Add-BtFinding $A 'ID-ROLE' $c[0] $target $d.ts "$target added to $role" "Role assignment by $($d.actor). Confirm it was a planned change." `
                -Ip $d.ip -Reasons $c[1] -Raw $d.raw -Events @($d) -Evidence ([ordered]@{ role = $role; actor = $d.actor; source = $d.origin }))
        }
        elseif ($act -match 'add service principal credentials|certificates and secrets management') {
            $c = Get-BtCorrelatedSeverity $A 'high' $d.actor $d.ts $d.ip
            [void](Add-BtFinding $A 'ID-APP-CREDS' $c[0] $d.actor $d.ts "Credentials added to $($Q1)$(if ($d.targetName) { $d.targetName } else { $d.targetId })$($Q2) by $($d.actor)" `
                "$($d.activity). New secrets give persistent access outside any user account." -Ip $d.ip -Reasons $c[1] -Raw $d.raw -Events @($d))
        }
        elseif ($act -match 'conditional access policy') {
            $state = (@($d.props.Values) -join ' ')
            $weakened = $act.StartsWith('delete') -or $state -match '"state"\s*:\s*"(disabled|enabledForReportingButNotEnforced)"'
            $base = if ($weakened) { 'medium' } else { 'low' }
            $c = Get-BtCorrelatedSeverity $A $base $d.actor $d.ts $d.ip
            if ($c[1].Count) { $c[0] = Step-BtSeverity $c[0] }
            $verb = @{ add = 'added'; update = 'updated'; delete = 'deleted' }[$d.activity.Split(' ')[0].ToLowerInvariant()]
            [void](Add-BtFinding $A 'ID-CA-CHANGE' $c[0] $d.actor $d.ts "Conditional Access policy $($Q1)$($d.targetName)$($Q2) $(if ($verb) { $verb } else { 'changed' })" `
                ("$($d.actor) $($d.activity.ToLowerInvariant()) $($Q1)$($d.targetName)$($Q2)" + $(if ($weakened) { '; the policy is no longer enforced.' } else { '.' })) `
                -Ip $d.ip -Reasons $c[1] -Raw $d.raw -Events @($d) -Evidence ([ordered]@{ policy = $d.targetName; change = $state; actor = $d.actor }))
        }
        elseif ($act -match 'domain authentication|federation settings|set domain|add unverified domain|verify domain') {
            [void](Add-BtFinding $A 'ID-FEDERATION' 'critical' $d.actor $d.ts "$($d.activity): $($d.targetName)" `
                "$($d.actor) changed how a domain authenticates. A rogue federation lets an attacker sign in as any user in that domain without a password." `
                -Ip $d.ip -Raw $d.raw -Events @($d) -Evidence ([ordered]@{ domain = $d.targetName; actor = $d.actor; changes = $d.props }))
        }
        elseif ($act -eq 'add user') {
            $c = Get-BtCorrelation $A $d.actor $d.ts $d.ip
            $sev = if ($c[0]) { 'high' } else { 'low' }
            $who = if ($d.targetUpn) { $d.targetUpn } else { $d.targetName }
            [void](Add-BtFinding $A 'ID-USER-CREATED' $sev $who $d.ts "Account $who created by $($d.actor)" `
                "New account created$(if ($c[0]) { ' during suspicious activity by the creator' } else { '; confirm it was requested' })." `
                -Ip $d.ip -Reasons $c[1] -Raw $d.raw -Events @($d) -Evidence ([ordered]@{ actor = $d.actor; source = $d.origin }))
        }
    }
    $has = $A.Dir.Count -gt 0
    foreach ($r in 'ID-CONSENT', 'ID-MFA-CHANGE', 'ID-ROLE', 'ID-APP-CREDS', 'ID-CA-CHANGE', 'ID-FEDERATION', 'ID-USER-CREATED') {
        Set-BtRuleStatus $A $r $(if ($has) { 'ran' } else { 'skipped' }) $(if ($has) { '' } else { 'no directory audit records (UAL AzureActiveDirectory or Entra audit logs)' })
    }
}
