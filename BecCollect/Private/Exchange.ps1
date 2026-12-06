# Exchange Online collectors (ExchangeOnlineManagement module). Only Get-* and Search-* cmdlets are used.

function Get-BcMailboxes {
    # All user and shared mailboxes with the properties the snapshots need (one call, cached)
    param($Ctx)
    if ($Ctx.Mailboxes) { return $Ctx.Mailboxes }
    $props = 'UserPrincipalName', 'PrimarySmtpAddress', 'DisplayName', 'RecipientTypeDetails', 'ForwardingSmtpAddress', 'ForwardingAddress',
             'DeliverToMailboxAndForward', 'GrantSendOnBehalfTo', 'AuditEnabled', 'AuditOwner', 'AuditDelegate', 'AuditAdmin', 'DefaultAuditSet'
    $Ctx.Mailboxes = @(Invoke-BcExo 'Get-EXOMailbox' @{ ResultSize = 'Unlimited'; RecipientTypeDetails = @('UserMailbox', 'SharedMailbox'); Properties = $props })
    return $Ctx.Mailboxes
}

function Get-BcTargetMailboxes {
    # Accounts under investigation plus every shared mailbox (a common, quiet BEC target); everything with -AllMailboxes
    param($Ctx, [switch]$All)
    $mbx = Get-BcMailboxes $Ctx
    if ($All -or -not $Ctx.Users.Count) { return $mbx }
    return @($mbx | Where-Object { "$($_.UserPrincipalName)" -in $Ctx.Users -or "$($_.PrimarySmtpAddress)" -in $Ctx.Users -or $_.RecipientTypeDetails -eq 'SharedMailbox' })
}

function Get-BcAuditLog {
    # Search-UnifiedAuditLog with ReturnLargeSet. Slices that hit the 50,000-record session cap are split and retried.
    # Each slice is checked against the count the search reported; a short slice is searched again in a new
    # session, and anything still missing is reported instead of passing silently.
    param($Ctx, [switch]$TenantWide)
    $file = Get-BcPath $Ctx 'UnifiedAuditLog/UAL.jsonl'
    $state = @{ n = 0; slices = 0; split = 0; short = 0; shortSlices = 0; capped = 0 }
    $base = @{}
    if ($Ctx.Users.Count -and -not $TenantWide) { $base.UserIds = $Ctx.Users }
    $slice = $null
    $slice = {
        param([datetime]$From, [datetime]$To, [hashtable]$Extra)
        $best = $null; $total = 0; $when = "$(Format-BcIso $From) to $(Format-BcIso $To)"
        for ($try = 1; $try -le 3; $try++) {
            $p = @{ StartDate = $From; EndDate = $To; SessionId = [guid]::NewGuid().ToString(); SessionCommand = 'ReturnLargeSet'; ResultSize = 5000 } + $base + $Extra
            $page = @(Invoke-BcExo 'Search-UnifiedAuditLog' $p)
            if (-not $page.Count) { if ($try -eq 1) { return }; continue }
            $total = [math]::Max($total, [int]$page[0].ResultCount)
            if ($try -eq 1 -and $total -ge 50000 -and ($To - $From).TotalMinutes -gt 10) {
                $state.split++
                $mid = $From.AddTicks([long](($To - $From).Ticks / 2))
                & $slice $From $mid $Extra; & $slice $mid $To $Extra
                return
            }
            # a session can repeat records across pages: count and keep each record once
            $seen = [System.Collections.Generic.HashSet[string]]::new(); $buf = [System.Collections.Generic.List[object]]::new()
            while ($page.Count) {
                foreach ($r in $page) {
                    $total = [math]::Max($total, [int]$r.ResultCount)
                    $key = if ($r.Identity) { "$($r.Identity)" } else { "$($r.AuditData)" }
                    if ($seen.Add($key)) { $buf.Add($r.AuditData) }
                }
                if ($buf.Count -ge $total) { break }
                $page = @(Invoke-BcExo 'Search-UnifiedAuditLog' $p)
            }
            if ($null -eq $best -or $buf.Count -gt $best.Count) { $best = $buf }
            if ($best.Count -ge [math]::Min($total, 50000)) { break }
            Write-BcLog $Ctx 'WARN' "[AuditLog] $($when): the search reported $total records and returned $($buf.Count) (attempt $try of 3)"
        }
        if ($null -eq $best) { return }
        $state.slices++
        $state.n += Add-BcJsonLines $file $best
        if ($total -ge 50000) {
            $state.capped++
            Write-BcLog $Ctx 'WARN' "[AuditLog] $($when): still at the 50,000-record search cap in a 10-minute slice; records beyond the cap were not collected"
        }
        elseif ($best.Count -lt $total) {
            $state.short += ($total - $best.Count); $state.shortSlices++
            Write-BcLog $Ctx 'WARN' "[AuditLog] $($when): $($total - $best.Count) of $total records were not returned after 3 attempts"
        }
    }
    # one-day slices keep each search well under the cap for typical BEC scopes
    $from = $Ctx.Start
    while ($from -lt $Ctx.End) {
        $to = [datetime]::new([math]::Min($from.AddDays(1).Ticks, $Ctx.End.Ticks), 'Utc')
        & $slice $from $to @{}
        $from = $to
    }
    # admin actions on the accounts (rule removal, forwarding, permissions) are logged under the admin's ID
    $note = ''
    if ($base.ContainsKey('UserIds')) {
        $saved = $base; $base = @{}
        $from = $Ctx.Start
        while ($from -lt $Ctx.End) {
            $to = [datetime]::new([math]::Min($from.AddDays(7).Ticks, $Ctx.End.Ticks), 'Utc')
            & $slice $from $to @{ RecordType = 'ExchangeAdmin' }
            $from = $to
        }
        $base = $saved
        $note = 'accounts under investigation plus tenant-wide ExchangeAdmin records'
    }
    else { $note = 'tenant-wide' }
    if ($state.split) { $note += "; $($state.split) slice(s) split to stay under the 50,000-record search cap" }
    if ($state.short) { $note += "; INCOMPLETE: the search reported $($state.short) more record(s) than it returned across $($state.shortSlices) time slice(s) after 3 attempts each (times are in collection.log; collect those again)" }
    if ($state.capped) { $note += "; INCOMPLETE: $($state.capped) ten-minute slice(s) stayed at the 50,000-record cap (times are in collection.log)" }
    if ($Ctx.Start -lt [datetime]::UtcNow.AddDays(-180)) { $Ctx.Notes.Add('Audit log retention is 180 days by default (longer with Audit Premium); older records may not exist.') }
    return @{ records = $state.n; note = $note; status = $(if ($state.short -or $state.capped) { 'partial' } else { 'ok' }) }
}

function Get-BcInboxRules {
    param($Ctx, [switch]$All)
    # JSON lines: rule names and conditions are text the account holder (or an intruder) typed
    $file = Get-BcPath $Ctx 'Exchange/InboxRules.jsonl'
    $hidden = (Get-Command Get-InboxRule -ErrorAction SilentlyContinue).Parameters.ContainsKey('IncludeHidden')
    $n = 0; $failed = 0; $mbxs = Get-BcTargetMailboxes $Ctx -All:$All
    foreach ($m in $mbxs) {
        $id = "$($m.UserPrincipalName)"
        try { $rules = @(Invoke-BcExo 'Get-InboxRule' $(if ($hidden) { @{ Mailbox = $id; IncludeHidden = $true } } else { @{ Mailbox = $id } })) }
        catch { $failed++; Write-BcLog $Ctx 'WARN' "[InboxRules] $id`: $($_.Exception.Message)"; continue }
        $n += Add-BcJsonLines $file @(foreach ($r in $rules) {
            [pscustomobject][ordered]@{
                UserName = $id; RuleName = $r.Name; Enabled = $r.Enabled; Priority = $r.Priority; RuleIdentity = $r.RuleIdentity
                StopProcessingRules = $r.StopProcessingRules; CopyToFolder = ($r.CopyToFolder -join ', '); MoveToFolder = ($r.MoveToFolder -join ', ')
                RedirectTo = ($r.RedirectTo -join ', '); ForwardTo = ($r.ForwardTo -join ', '); ForwardAsAttachmentTo = ($r.ForwardAsAttachmentTo -join ', ')
                ApplyCategory = ($r.ApplyCategory -join ', '); MarkImportance = $r.MarkImportance; MarkAsRead = $r.MarkAsRead
                DeleteMessage = $r.DeleteMessage; SoftDeleteMessage = $r.SoftDeleteMessage; From = ($r.From -join ', ')
                SubjectContainsWords = ($r.SubjectContainsWords -join ', '); SubjectOrBodyContainsWords = ($r.SubjectOrBodyContainsWords -join ', ')
                BodyContainsWords = ($r.BodyContainsWords -join ', '); HasAttachment = $r.HasAttachment; Description = $r.Description
                InError = $r.InError; ErrorType = $r.ErrorType
            }
        })
    }
    return @{ records = $n; status = $(if ($failed -and $failed -eq $mbxs.Count) { 'failed' } elseif ($failed) { 'partial' } else { 'ok' })
              note = "$($mbxs.Count) mailbox(es)$(if ($failed) { ", $failed failed" })" }
}

function Get-BcTransportRules {
    param($Ctx)
    $rows = foreach ($r in @(Invoke-BcExo 'Get-TransportRule' @{ ResultSize = 'Unlimited' })) {
        [pscustomobject][ordered]@{
            Name = $r.Name; Description = $r.Description; CreatedBy = $r.CreatedBy
            WhenChanged = $(if ($r.WhenChanged) { Format-BcIso $r.WhenChanged } else { '' }); State = $r.State; Priority = $r.Priority; Mode = $r.Mode
            BlindCopyTo = ($r.BlindCopyTo -join ', '); RedirectMessageTo = ($r.RedirectMessageTo -join ', ')
            AddToRecipients = ($r.AddToRecipients -join ', '); CopyTo = ($r.CopyTo -join ', '); SetSCL = $r.SetSCL
        }
    }
    return @{ records = (Export-BcCsv (Get-BcPath $Ctx 'Exchange/TransportRules.csv') $rows) }
}

function Get-BcMailboxConfig {
    # Forwarding on every mailbox, and audit configuration including audit bypass
    param($Ctx)
    $mbx = Get-BcMailboxes $Ctx
    $fwd = foreach ($m in $mbx) {
        if (-not $m.ForwardingSmtpAddress -and -not $m.ForwardingAddress -and "$($m.UserPrincipalName)" -notin $Ctx.Users) { continue }
        [pscustomobject][ordered]@{
            UserPrincipalName = $m.UserPrincipalName; DisplayName = $m.DisplayName; RecipientTypeDetails = $m.RecipientTypeDetails
            ForwardingSmtpAddress = $m.ForwardingSmtpAddress; ForwardingAddress = $m.ForwardingAddress; DeliverToMailboxAndForward = $m.DeliverToMailboxAndForward
        }
    }
    $nf = Export-BcCsv (Get-BcPath $Ctx 'Exchange/MailboxForwarding.csv') $fwd
    $bypass = @{}
    foreach ($b in @(Invoke-BcExo 'Get-MailboxAuditBypassAssociation' @{ ResultSize = 'Unlimited' })) {
        if ($b.AuditBypassEnabled) { $bypass["$($b.Name)"] = $true; $bypass["$($b.Identity)"] = $true }
    }
    $audit = foreach ($m in $mbx) {
        $by = $bypass.ContainsKey("$($m.UserPrincipalName)") -or $bypass.ContainsKey("$($m.DisplayName)") -or $bypass.ContainsKey("$($m.PrimarySmtpAddress)")
        [pscustomobject][ordered]@{
            UserPrincipalName = $m.UserPrincipalName; DisplayName = $m.DisplayName; RecipientTypeDetails = $m.RecipientTypeDetails
            AuditEnabled = $m.AuditEnabled; AuditBypassEnabled = $by; DefaultAuditSet = ($m.DefaultAuditSet -join ', ')
            OwnerAuditActions = ($m.AuditOwner -join ', '); OwnerAuditActionsCount = @($m.AuditOwner).Count
            DelegateAuditActions = ($m.AuditDelegate -join ', '); DelegateAuditActionsCount = @($m.AuditDelegate).Count
            AdminAuditActions = ($m.AuditAdmin -join ', '); AdminAuditActionsCount = @($m.AuditAdmin).Count
            EffectiveAuditState = $(if ($by) { 'Bypassed' } elseif ($m.AuditEnabled) { 'Enabled' } else { 'Disabled' })
        }
    }
    $na = Export-BcCsv (Get-BcPath $Ctx 'Exchange/MailboxAuditStatus.csv') $audit
    return @{ records = $nf + $na; note = "$(@($mbx).Count) mailboxes; $(@($fwd | Where-Object { $_.ForwardingSmtpAddress -or $_.ForwardingAddress }).Count) with forwarding; $($bypass.Count / 2) audit bypass" }
}

function Get-BcMailboxPermissions {
    param($Ctx, [switch]$All)
    $mbxs = Get-BcTargetMailboxes $Ctx -All:$All
    $fmt = { param($u) if ("$u" -match '@') { "$u ($u)" } else { "$u" } }
    $rows = foreach ($m in $mbxs) {
        $id = "$($m.UserPrincipalName)"
        $full = @(Invoke-BcExo 'Get-MailboxPermission' @{ Identity = $id } | Where-Object { -not $_.IsInherited -and "$($_.User)" -notmatch 'NT AUTHORITY|S-1-5-' -and "$($_.AccessRights)" -match 'FullAccess' -and -not $_.Deny })
        $sendAs = @(Invoke-BcExo 'Get-RecipientPermission' @{ Identity = $id } | Where-Object { "$($_.Trustee)" -notmatch 'NT AUTHORITY|S-1-5-' -and "$($_.AccessRights)" -match 'SendAs' })
        $inbox = @(try { Invoke-BcExo 'Get-MailboxFolderPermission' @{ Identity = "$($id):\Inbox" } } catch { @() }) |
            Where-Object { "$($_.AccessRights)" -ne 'None' -and "$($_.User)" -ne 'Owner@local' }
        if (-not ($full.Count + $sendAs.Count + @($m.GrantSendOnBehalfTo).Count + $inbox.Count)) { continue }
        [pscustomobject][ordered]@{
            UserPrincipalName = $id; DisplayName = $m.DisplayName; RecipientTypeDetails = $m.RecipientTypeDetails
            FullAccessUsers = (@($full | ForEach-Object { & $fmt $_.User }) -join '; ')
            FullAccessPermissions = (@($full | ForEach-Object { "$(& $fmt $_.User) - Rights: $($_.AccessRights -join ','), Deny: $($_.Deny), Inheritance: $($_.InheritanceType)" }) -join ' | ')
            SendAsUsers = (@($sendAs | ForEach-Object { & $fmt $_.Trustee }) -join '; ')
            SendAsPermissions = (@($sendAs | ForEach-Object { "$(& $fmt $_.Trustee) - Type: $($_.AccessControlType), Rights: $($_.AccessRights -join ',')" }) -join ' | ')
            SendOnBehalfUsers = (@($m.GrantSendOnBehalfTo | ForEach-Object { & $fmt $_ }) -join '; ')
            CalendarUsers = ''; CalendarPermissions = ''
            InboxUsers = (@($inbox | ForEach-Object { "$($_.User) () - $($_.AccessRights -join ',')" }) -join '; ')
            InboxPermissions = (@($inbox | ForEach-Object { "$($_.User): $($_.AccessRights -join ',')" }) -join ' | ')
            FullAccessCount = $full.Count; SendAsCount = $sendAs.Count; SendOnBehalfCount = @($m.GrantSendOnBehalfTo).Count
            CalendarPermissionCount = 0; InboxPermissionCount = $inbox.Count
        }
    }
    return @{ records = (Export-BcCsv (Get-BcPath $Ctx 'Exchange/MailboxPermissions.csv') $rows); note = "$(@($mbxs).Count) mailbox(es) checked" }
}

function Get-BcMessageTrace {
    # Get-MessageTraceV2: at most 10 days per query and 5,000 rows per call; page backwards by Received.
    param($Ctx)
    if (-not $Ctx.Users.Count) { return @{ status = 'skipped'; note = 'needs -UserPrincipalName' } }
    $floor = [datetime]::UtcNow.AddDays(-90)
    $start = if ($Ctx.Start -lt $floor) { $Ctx.Notes.Add('Message trace covers the last 90 days only; earlier mail was not traced.'); $floor } else { $Ctx.Start }
    $total = 0
    foreach ($u in $Ctx.Users) {
        $file = Get-BcPath $Ctx "MessageTrace/$(Get-BcSafeName $u)-MTL.jsonl"
        foreach ($dir in 'SenderAddress', 'RecipientAddress') {
            $from = $start
            while ($from -lt $Ctx.End) {
                $to = [datetime]::new([math]::Min($from.AddDays(10).Ticks, $Ctx.End.Ticks), 'Utc')
                $cursor = $to
                while ($true) {
                    $page = @(Invoke-BcExo 'Get-MessageTraceV2' @{ $dir = $u; StartDate = $from; EndDate = $cursor; ResultSize = 5000 })
                    $total += Add-BcJsonLines $file @(foreach ($m in $page) {
                        [pscustomobject][ordered]@{
                            Received = Format-BcIso $m.Received; SenderAddress = $m.SenderAddress; RecipientAddress = $m.RecipientAddress
                            Subject = $m.Subject; Status = $m.Status; ToIP = $m.ToIP; FromIP = $m.FromIP; Size = $m.Size
                            MessageId = $m.MessageId; MessageTraceId = $m.MessageTraceId
                        }
                    })
                    if ($page.Count -lt 5000) { break }
                    $next = ([datetime]($page | Sort-Object Received | Select-Object -First 1).Received).ToUniversalTime()
                    if ($next -ge $cursor) { break }
                    $cursor = $next
                }
                $from = $to
            }
        }
    }
    return @{ records = $total; note = 'sent and received; overlapping pages are de-duplicated by BecTriage' }
}
