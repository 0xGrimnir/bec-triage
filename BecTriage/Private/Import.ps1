# Reading evidence files: format detection and normalisation.
# Every file is identified by its content, never by its name.

function ConvertTo-BtKey { param([string]$Header) ($Header -replace "^﻿", '' -replace '\s+', ' ').Trim().Trim('"').ToLowerInvariant() }

function ConvertTo-BtRow {
    # One record (CSV row or flat JSON object) -> case-insensitive hashtable keyed by normalised header
    param($Record)
    $h = @{}
    foreach ($p in $Record.PSObject.Properties) { $h[(ConvertTo-BtKey $p.Name)] = $p.Value }
    return $h
}

function Read-BtJsonDocuments {
    # Handles a single JSON document, concatenated arrays (Extractor-Suite appends one array per page),
    # JSONL / NDJSON and Graph {"value":[...]} wrappers. Returns a list of PSCustomObjects.
    param([string]$Path, [ref]$Errors)
    $out = New-BtList
    $sr = [IO.StreamReader]::new($Path, $true)
    try {
        $jr = [Newtonsoft.Json.JsonTextReader]::new($sr)
        $jr.SupportMultipleContent = $true
        $jr.DateParseHandling = [Newtonsoft.Json.DateParseHandling]::None
        while ($true) {
            try { if (-not $jr.Read()) { break } } catch { $Errors.Value++; break }
            if ($jr.TokenType -in @('Comment', 'None')) { continue }
            try { $tok = [Newtonsoft.Json.Linq.JToken]::ReadFrom($jr) } catch { $Errors.Value++; break }
            if ($tok -is [Newtonsoft.Json.Linq.JValue]) {
                # a JSON string that itself holds JSON (AuditData-only exports)
                $inner = "$($tok.Value)"
                if ($inner.TrimStart().StartsWith('{')) {
                    try { $out.Add((ConvertFrom-Json -InputObject $inner -Depth 100)) } catch { $Errors.Value++ }
                }
                continue
            }
            $text = $tok.ToString([Newtonsoft.Json.Formatting]::None)
            try { $parsed = ConvertFrom-Json -InputObject $text -Depth 100 -NoEnumerate } catch { $Errors.Value++; continue }
            if ($parsed -is [array]) { foreach ($x in $parsed) { if ($null -ne $x) { $out.Add($x) } } }
            elseif ($parsed.PSObject.Properties['value'] -and $parsed.value -is [array]) { foreach ($x in $parsed.value) { $out.Add($x) } }
            else { $out.Add($parsed) }
        }
    }
    finally { $sr.Dispose() }
    return , $out
}

function Get-BtCsvKind {
    param([string[]]$H)
    $has = { param($k) $H -contains $k }
    if (& $has 'auditdata') { return 'UAL' }
    if ((& $has 'creationtime') -and (& $has 'operation') -and (& $has 'workload')) { return 'UALFlattened' }
    if (((& $has 'ip address') -and ((& $has 'date (utc)') -or (& $has 'date'))) -or
        ((& $has 'createddatetime') -and (& $has 'ipaddress') -and (& $has 'userprincipalname'))) { return 'SignIn' }
    if ((& $has 'forwardingsmtpaddress') -and (& $has 'delivertomailboxandforward')) { return 'MailboxForwarding' }
    if ((& $has 'senderaddress') -and (& $has 'recipientaddress') -and ((& $has 'received') -or (& $has 'date'))) { return 'MessageTrace' }
    if ((& $has 'rulename') -and ((& $has 'movetofolder') -or (& $has 'forwardto'))) { return 'InboxRules' }
    if ((& $has 'mailboxownerid') -and (& $has 'movetofolder')) { return 'InboxRules' }
    if ((& $has 'description') -and (& $has 'mode') -and (& $has 'state')) { return 'TransportRules' }
    if ((& $has 'blindcopyto') -and (& $has 'redirectmessageto')) { return 'TransportRules' }
    if ((& $has 'permissiontype') -and (& $has 'permission') -and (& $has 'appdisplayname')) { return 'OAuth' }
    if (& $has 'mfastatus') { return 'MFA' }
    if ((& $has 'riskeventtype')) { return 'RiskDetections' }
    if ((& $has 'riskstate') -and (& $has 'risklastupdateddatetime')) { return 'RiskyUsers' }
    if ((& $has 'includeusers') -and (& $has 'clientapptypes')) { return 'CAPolicies' }
    if (& $has 'fullaccessusers') { return 'MailboxPermissions' }
    if (& $has 'auditbypassenabled') { return 'AuditStatus' }
    if ((& $has 'deviceownership') -or ((& $has 'deviceid') -and (& $has 'iscompliant') -and (& $has 'operatingsystem'))) { return 'Devices' }
    if ((& $has 'rolename') -and (& $has 'assignmenttype')) { return 'RoleAssignments' }
    if ((& $has 'role') -and (& $has 'username')) { return 'AdminRoles' }
    if ((& $has 'lastpasswordchangedatetime') -and (& $has 'userprincipalname')) { return 'Users' }
    if ((& $has 'affecteduser') -and (& $has 'severity') -and (& $has 'title')) { return 'SecurityAlerts' }
    if ((& $has 'isverified') -and (& $has 'authenticationtype')) { return 'Domains' }
    return $null
}

function Get-BtJsonKind {
    param($Record)
    if ($null -eq $Record -or -not ($Record -is [psobject])) { return $null }
    $k = @($Record.PSObject.Properties.Name | ForEach-Object { $_.ToLowerInvariant() })
    if ($k -contains 'auditdata') { return 'UAL' }
    if ($k -contains 'operation' -and ($k -contains 'creationtime' -or $k -contains 'workload')) { return 'UAL' }
    if ($k -contains 'activitydisplayname' -and $k -contains 'activitydatetime') { return 'DirectoryAudit' }
    if ($k -contains 'createddatetime' -and ($k -contains 'userprincipalname' -or $k -contains 'ipaddress')) { return 'SignIn' }
    return $null
}

$script:KindLabels = @{
    UAL = 'Unified Audit Log'; UALFlattened = 'Unified Audit Log (flattened AuditData-only CSV)'; SignIn = 'Entra sign-ins'
    DirectoryAudit = 'Entra directory audit'; MessageTrace = 'Message trace'; InboxRules = 'Inbox rules (snapshot)'
    TransportRules = 'Transport rules (snapshot)'; OAuth = 'OAuth permission grants (snapshot)'; MFA = 'MFA status (snapshot)'
    RiskDetections = 'Risk detections'; RiskyUsers = 'Risky users (snapshot)'; CAPolicies = 'Conditional Access policies (snapshot)'
    MailboxPermissions = 'Mailbox permissions (snapshot)'; AuditStatus = 'Mailbox audit status (snapshot)'
    Devices = 'Devices (snapshot)'; RoleAssignments = 'Role assignments (snapshot)'; AdminRoles = 'Admin role members (snapshot)'
    Users = 'Users (snapshot)'; SecurityAlerts = 'Security alerts'; MailboxForwarding = 'Mailbox forwarding (snapshot)'
    Domains = 'Tenant domains (snapshot)'
}

# ---------------------------------------------------------------- normalisers

function ConvertTo-BtUalEvent {
    # Hot path: direct property access (PSCustomObject lookups are case-insensitive)
    param($AuditData, $Row)
    $ts = ConvertTo-BtUtc $AuditData.CreationTime
    if (-not $ts -and $Row) { $ts = ConvertTo-BtUtc (Get-BtFirst $Row @('creationdate', 'createddatetime')) }
    $op = $AuditData.Operation
    if (-not $op -and $Row) { $op = Get-BtFirst $Row @('operation', 'operations') }
    $user = $AuditData.UserId
    if (-not $user -and $Row) { $user = Get-BtFirst $Row @('userid', 'userids', 'userprincipalname') }
    $ip = $AuditData.ClientIP; if (-not $ip) { $ip = $AuditData.ClientIPAddress }; if (-not $ip) { $ip = $AuditData.ActorIpAddress }
    @{
        src = 'UAL'; ts = $ts; op = "$op"; user = "$user".ToLowerInvariant(); ip = $(if ($ip) { ConvertTo-BtIp $ip } else { '' })
        workload = "$($AuditData.Workload)"; data = $AuditData; fids = $null; eid = 0
    }
}

function ConvertFrom-BtAuditDataBatch {
    # Parse many AuditData JSON strings in one ConvertFrom-Json call (far faster than one call per row).
    param([System.Collections.Generic.List[object]]$Rows, [string]$Column, [ref]$Errors)
    $texts = foreach ($r in $Rows) { $t = "$($r.$Column)".Trim(); if ($t.StartsWith('{')) { $t } else { 'null' } }
    try { $parsed = ConvertFrom-Json -InputObject ('[' + ($texts -join ',') + ']') -Depth 100 -NoEnumerate }
    catch {
        $parsed = foreach ($t in $texts) { try { ConvertFrom-Json -InputObject $t -Depth 100 } catch { $null } }
        $parsed = @($parsed)
    }
    for ($i = 0; $i -lt $Rows.Count; $i++) {
        $ad = $parsed[$i]
        if ($null -eq $ad) { $Errors.Value++; continue }
        ConvertTo-BtUalEvent $ad $Rows[$i]
    }
}

function Get-BtStatus {
    param($Code, $Text, $Ref)
    if ($Text) {
        $t = "$Text".ToLowerInvariant()
        if ($t.StartsWith('succ')) { return 'success' }
        if ($t.Contains('interrupt')) { return 'interrupted' }
        if ($t.Contains('fail')) { return 'failure' }
    }
    if ($null -eq $Code) { return 'unknown' }
    if ($Code -eq 0) { return 'success' }
    if ($Code -in $Ref.InterruptCodes) { return 'interrupted' }
    return 'failure'
}

function ConvertTo-BtSignIn {
    # Graph / portal JSON sign-in record. Hot path: direct property access.
    param($R, $Hint, $Ref)
    $st = $R.status; $loc = $R.location; $dev = $R.deviceDetail
    $code = ConvertTo-BtInt $(if ($null -ne $st) { $st.errorCode } else { $R.errorCode })
    $re = $R.riskEventTypes_v2; if ($null -eq $re) { $re = $R.riskEventTypes }
    $re = @(foreach ($x in @(if ($re -is [string]) { $re -split '[;,]' } else { $re })) { if ($x -and "$x" -ne 'none') { "$x".Trim() } })
    $inter = $R.isInteractive
    if ($null -eq $inter) {
        $types = @($R.signInEventTypes)
        $inter = if ($types -contains 'nonInteractiveUser') { $false } elseif ($types -contains 'interactiveUser') { $true } else { $Hint }
    }
    elseif ($inter -is [string]) { $inter = Test-BtTrue $inter }
    $geo = if ($loc) { $loc.geoCoordinates } else { $null }
    $lat = if ($geo) { $geo.latitude } else { $null }; $lon = if ($geo) { $geo.longitude } else { $null }
    $details = foreach ($d in @($R.authenticationDetails)) { if ($d) { (@($d.authenticationMethod, $d.authenticationStepResultDetail) | Where-Object { $_ }) -join ' ' } }
    $upn = $R.userPrincipalName; if (-not $upn) { $upn = $R.signInIdentifier }
    $risk = $R.riskLevelDuringSignIn; if (-not $risk) { $risk = $R.riskLevelAggregated }
    $asn = $R.autonomousSystemNumber
    $rid = $R.id; if (-not $rid) { $rid = $R.requestId }
    @{
        src = 'SignIn'; ts = ConvertTo-BtUtc $R.createdDateTime; user = "$upn".ToLowerInvariant(); display = "$($R.userDisplayName)"
        ip = ConvertTo-BtIp $R.ipAddress
        country = if ($loc) { "$($loc.countryOrRegion)".ToUpperInvariant() } else { '' }
        city = if ($loc) { "$($loc.city)" } else { '' }; state = if ($loc) { "$($loc.state)" } else { '' }
        lat = if ($null -ne $lat -and "$lat" -ne '') { [double]$lat } else { $null }
        lon = if ($null -ne $lon -and "$lon" -ne '') { [double]$lon } else { $null }
        asn = if ($asn) { ConvertTo-BtInt $asn } else { $null }
        app = "$($R.appDisplayName)"; resource = "$($R.resourceDisplayName)"; client_app = "$($R.clientAppUsed)"; ua = "$($R.userAgent)"
        code = $code; status = Get-BtStatus $code $null $Ref
        reason = if ($st) { "$($st.failureReason)" } else { "$($R.failureReason)" }
        device_id = if ($dev) { "$($dev.deviceId)" } else { '' }; os = if ($dev) { "$($dev.operatingSystem)" } else { '' }
        browser = if ($dev) { "$($dev.browser)" } else { '' }
        compliant = [bool]($dev -and (Test-BtTrue $dev.isCompliant)); managed = [bool]($dev -and (Test-BtTrue $dev.isManaged))
        risk_level = "$risk".ToLowerInvariant(); risk_events = $re; session = "$($R.sessionId)"; rid = "$rid"
        interactive = $inter; auth_detail = ($details -join '; '); raw = $R; fids = $null; eid = 0
    }
}

function ConvertTo-BtSignInFromCsv {
    # Entra portal CSV download (normalised headers)
    param([hashtable]$Row, $Hint, $Ref)
    $g = { param([string[]]$names) foreach ($n in $names) { if ($Row.ContainsKey($n) -and "$($Row[$n])" -ne '') { return $Row[$n] } } $null }
    $loc = "$(& $g @('location'))"
    $parts = @(if ($loc) { $loc.Split(',') | ForEach-Object { $_.Trim() } })
    $country = "$(& $g @('country'))"; if (-not $country -and $parts.Count) { $country = $parts[-1] }
    $code = ConvertTo-BtInt (& $g @('sign-in error code', 'error code', 'errorcode'))
    $inter = & $g @('is interactive', 'isinteractive')
    $re = "$(& $g @('risk event types', 'risk event types v2', 'riskeventtypes_v2'))"
    $lat = & $g @('latitude'); $lon = & $g @('longitude')
    @{
        src = 'SignIn'; ts = ConvertTo-BtUtc (& $g @('date (utc)', 'createddatetime', 'date'))
        user = "$(& $g @('username', 'user principal name', 'userprincipalname', 'sign-in identifier'))".ToLowerInvariant()
        display = "$(& $g @('user', 'userdisplayname'))"; ip = ConvertTo-BtIp (& $g @('ip address', 'ipaddress'))
        country = if ($country.Length -le 3) { $country.ToUpperInvariant() } else { '' }
        city = if ($parts.Count -ge 2) { $parts[0] } else { '' }; state = if ($parts.Count -ge 3) { $parts[1] } else { '' }
        lat = if ($lat) { [double]$lat } else { $null }; lon = if ($lon) { [double]$lon } else { $null }
        asn = ConvertTo-BtInt (& $g @('autonomous system number', 'asn'))
        app = "$(& $g @('application', 'appdisplayname'))"; resource = "$(& $g @('resource'))"
        client_app = "$(& $g @('client app', 'clientappused'))"; ua = "$(& $g @('user agent', 'useragent'))"
        code = $code; status = Get-BtStatus $code (& $g @('status')) $Ref
        reason = "$(& $g @('failure reason'))"; device_id = "$(& $g @('device id', 'deviceid'))"
        os = "$(& $g @('operating system'))"; browser = "$(& $g @('browser'))"
        compliant = Test-BtTrue (& $g @('compliant')); managed = Test-BtTrue (& $g @('managed'))
        risk_level = "$(& $g @('risk level (during sign-in)', 'risk level during sign-in'))".ToLowerInvariant()
        risk_events = @($re -split '[;,]' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne 'none' })
        session = "$(& $g @('session id', 'sessionid'))"; rid = "$(& $g @('request id', 'id'))"
        interactive = if ($null -ne $inter) { Test-BtTrue $inter } else { $Hint }
        auth_detail = (@((& $g @('multifactor authentication result')), (& $g @('multifactor authentication auth method')),
                         (& $g @('multifactor authentication auth detail'))) | Where-Object { $_ }) -join ' '
        raw = $Row; fids = $null; eid = 0
    }
}

function ConvertTo-BtSignInFromUalLogon {
    param($E)
    $ad = $E.data
    $ext = ConvertTo-BtNameValue (Get-BtValue $ad 'ExtendedProperties')
    $dev = ConvertTo-BtNameValue (Get-BtValue $ad 'DeviceProperties')
    $ok = $E.op -eq 'UserLoggedIn'
    $code = ConvertTo-BtInt (Get-BtValue $ad 'ErrorNumber'); if ($null -eq $code) { $code = if ($ok) { 0 } else { -1 } }
    @{
        src = 'SignIn'; ts = $E.ts; user = $E.user; display = ''; ip = $E.ip; country = ''; city = ''; state = ''
        lat = $null; lon = $null; asn = $null; app = "$(Get-BtValue $ad 'ApplicationId')"; resource = ''; client_app = ''
        ua = "$($ext['UserAgent'])"; code = $code; status = if ($ok) { 'success' } else { 'failure' }
        reason = "$(Get-BtValue $ad 'LogonError')"; device_id = "$($dev['Id'])"; os = "$($dev['OS'])"; browser = "$($dev['BrowserType'])"
        compliant = Test-BtTrue $dev['IsCompliant']; managed = Test-BtTrue $dev['IsManaged']; risk_level = 'none'; risk_events = @()
        session = "$($dev['SessionId'])"; rid = "$(Get-BtValue $ad 'Id')"; interactive = $null; auth_detail = "$($ext['ResultStatusDetail'])"
        raw = $ad; fids = $null; eid = 0; from_ual = $true
    }
}

function ConvertTo-BtDirEventFromGraph {
    param($R)
    $targets = @(Get-BtValue $R 'targetResources')
    $t0 = if ($targets.Count) { $targets[0] } else { $null }
    $props = @{}
    foreach ($t in $targets) { foreach ($kv in (ConvertTo-BtNameValue (Get-BtValue $t 'modifiedProperties')).GetEnumerator()) { $props[$kv.Key] = $kv.Value } }
    $actor = Get-BtFirst $R @('initiatedBy.user.userPrincipalName', 'initiatedBy.app.displayName')
    @{
        src = 'Directory'; origin = 'Graph'; ts = ConvertTo-BtUtc (Get-BtValue $R 'activityDateTime')
        activity = "$(Get-BtValue $R 'activityDisplayName')".Trim().TrimEnd('.')
        actor = "$actor".ToLowerInvariant(); ip = ConvertTo-BtIp (Get-BtValue $R 'initiatedBy.user.ipAddress')
        targetName = "$(Get-BtValue $t0 'displayName')"; targetUpn = "$(Get-BtValue $t0 'userPrincipalName')".ToLowerInvariant()
        targetId = "$(Get-BtValue $t0 'id')"; targetType = "$(Get-BtValue $t0 'type')"
        props = $props; details = ConvertTo-BtNameValue (Get-BtValue $R 'additionalDetails')
        result = "$(Get-BtValue $R 'result')"; raw = $R; fids = $null; eid = 0
    }
}

function ConvertTo-BtDirEventFromUal {
    param($E)
    $ad = $E.data
    $obj = "$(Get-BtValue $ad 'ObjectId')"
    $name = ''; $upn = ''
    foreach ($t in @(Get-BtValue $ad 'Target')) {
        $id = "$(Get-BtValue $t 'ID')"
        if (-not $upn -and $id -match '@') { $upn = $id.ToLowerInvariant() }
        if (-not $name -and (Get-BtValue $t 'Type') -eq 1 -and $id -and $id -notmatch '^[0-9a-fA-F-]{36}$' -and $id -notmatch '@') { $name = $id }
    }
    if (-not $upn -and $obj -match '@') { $upn = $obj.ToLowerInvariant() }
    @{
        src = 'Directory'; origin = 'UAL'; ts = $E.ts; activity = $E.op.Trim().TrimEnd('.'); actor = $E.user; ip = $E.ip
        targetName = $name; targetUpn = $upn; targetId = $obj; targetType = ''
        props = ConvertTo-BtNameValue (Get-BtValue $ad 'ModifiedProperties')
        details = ConvertTo-BtNameValue (Get-BtValue $ad 'ExtendedProperties')
        result = "$(Get-BtValue $ad 'ResultStatus')"; raw = $ad; fids = $null; eid = 0
    }
}

function ConvertTo-BtMessage {
    param([hashtable]$Row)
    @{
        src = 'Mail'; ts = ConvertTo-BtUtc ($Row['received'] ?? $Row['date'])
        sender = "$($Row['senderaddress'])".ToLowerInvariant(); recipient = "$($Row['recipientaddress'])".ToLowerInvariant()
        subject = "$($Row['subject'])"; status = "$($Row['status'])"; fromIp = ConvertTo-BtIp $Row['fromip']
        msgId = "$($Row['messageid'])"; traceId = "$($Row['messagetraceid'])"; fids = $null; eid = 0
    }
}

function Get-BtInteractiveHint {
    param([string]$Name)
    $n = ($Name -replace '[_\-\s]', '').ToLowerInvariant()
    if ($n.Contains('noninteractive')) { return $false }
    if ($n.Contains('interactive')) { return $true }
    return $null
}

# ---------------------------------------------------------------- loader

function Add-BtRows {
    # File rows of a recognised tabular kind (CSV, or flat JSON records with the same fields) into the evidence set
    param($Ev, [string]$Kind, $Rows, $Info, [string]$FileName, $Hint, $Ref, [scriptblock]$Warn)
    switch ($Kind) {
        'UALFlattened' {
            $Ev.Lossy = $true
            foreach ($row in $Rows) { $Ev.Ual.Add((ConvertTo-BtUalEvent ([pscustomobject]$row) $row)); $Info.records++ }
            & $Warn "$($FileName): AuditData-only CSV; nested fields (rule parameters, consent scopes, MFA detail) were flattened to 'System.Object[]' by Export-Csv. Re-collect as CSV without -AuditDataOnly, or as JSON."
        }
        'SignIn' { foreach ($row in $Rows) { $Ev.SignIns.Add((ConvertTo-BtSignInFromCsv $row $Hint $Ref)); $Info.records++ } }
        'MessageTrace' { foreach ($row in $Rows) { $Ev.Mail.Add((ConvertTo-BtMessage $row)); $Info.records++ } }
        default {
            if (-not $Ev.Snap.ContainsKey($Kind)) { $Ev.Snap[$Kind] = New-BtList }
            foreach ($row in $Rows) { $row['__file'] = $FileName; $Ev.Snap[$Kind].Add($row); $Info.records++ }
        }
    }
}

function Import-BtEvidence {
    param([string[]]$Path, $Ref, [scriptblock]$Warn)
    $ev = [ordered]@{
        Ual = (New-BtList); SignIns = (New-BtList); Directory = (New-BtList); Mail = (New-BtList)
        Snap = @{}; Inputs = (New-BtList); Lossy = $false; Collections = (New-BtList)
    }
    $files = foreach ($p in $Path) {
        if (Test-Path -LiteralPath $p -PathType Container) {
            Get-ChildItem -LiteralPath $p -Recurse -File | Where-Object { $_.Extension -in '.csv', '.json', '.jsonl', '.ndjson' } | Sort-Object FullName
        }
        elseif (Test-Path -LiteralPath $p -PathType Leaf) { Get-Item -LiteralPath $p }
        else { & $Warn "Input not found: $p" }
    }
    # BecCollect manifests: verify every listed file against its recorded hash, then skip the manifest and log
    $skip = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($mf in @($files | Where-Object { $_.Name -eq 'collection.json' })) {
        [void]$skip.Add($mf.FullName)
        $log = Join-Path $mf.DirectoryName 'collection.log'; [void]$skip.Add($log)
        try { $m = Get-Content -LiteralPath $mf.FullName -Raw | ConvertFrom-Json } catch { & $Warn "$($mf.FullName): manifest could not be read"; continue }
        if ($m.tool -ne 'BecCollect') { continue }
        $bad = New-BtList; $missing = New-BtList; $unlisted = New-BtList
        $listed = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($entry in @($m.files)) {
            $fp = Join-Path $mf.DirectoryName $entry.path
            [void]$listed.Add([IO.Path]::GetFullPath($fp))
            if (-not (Test-Path -LiteralPath $fp)) { $missing.Add($entry.path); continue }
            if ((Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash.ToLowerInvariant() -ne "$($entry.sha256)".ToLowerInvariant()) { $bad.Add($entry.path) }
        }
        # evidence files that sit in the collection folder but were never in the manifest
        $prefix = $mf.DirectoryName.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
        foreach ($f in $files) {
            if ($f.FullName.StartsWith($prefix) -and $f.Name -ne 'collection.json' -and -not $listed.Contains($f.FullName)) {
                $unlisted.Add([IO.Path]::GetRelativePath($mf.DirectoryName, $f.FullName).Replace('\', '/'))
            }
        }
        # the manifest's own hash, and the copy BecCollect wrote beside it
        $mHash = (Get-FileHash -LiteralPath $mf.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $side = "$($mf.FullName).sha256"; $sealed = $null
        if (Test-Path -LiteralPath $side -PathType Leaf) {
            $recorded = "$((Get-Content -LiteralPath $side -TotalCount 1) -split '\s+' | Select-Object -First 1)".ToLowerInvariant()
            $sealed = ($recorded -eq $mHash)
        }
        # ConvertFrom-Json turns ISO times into DateTime values; write them back as ISO, not in a culture's date order
        $iso = { param($v) $t = ConvertTo-BtUtc $v; if ($t) { Format-BtIso $t } else { "$v" } }
        $ev.Collections.Add([ordered]@{ folder = $mf.DirectoryName; case = "$($m.case)"; started = (& $iso $m.started); finished = (& $iso $m.finished)
            window = "$(& $iso $m.window.start) to $(& $iso $m.window.end)"; accounts = @($m.accounts); operator = $m.operator
            tenant = "$($m.operator.tenant_id)"; tenant_domains = @($m.tenant_domains | Where-Object { $_ })
            verified = (-not $bad.Count -and -not $missing.Count -and -not $unlisted.Count -and $sealed -ne $false)
            changed = @($bad); missing = @($missing); unlisted = @($unlisted)
            manifest_sha256 = $mHash; manifest_matches_record = $sealed
            sources = $m.sources; notes = @($m.notes) })
        if ($bad.Count) { & $Warn "Evidence changed after collection (hash mismatch): $($bad -join ', ')" }
        if ($missing.Count) { & $Warn "Files listed in the collection manifest are missing: $($missing -join ', ')" }
        if ($unlisted.Count) { & $Warn "Files in the collection folder are not in the manifest (added after collection): $($unlisted -join ', ')" }
        if ($sealed -eq $false) { & $Warn "collection.json does not match the hash recorded in collection.json.sha256: the manifest was changed after collection" }
    }
    foreach ($f in $files) {
        if ($skip.Contains($f.FullName)) { continue }
        $info = [ordered]@{ file = $f.Name; path = $f.FullName; sha256 = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
                            bytes = $f.Length; kind = 'unrecognised'; records = 0; errors = 0 }
        $ev.Inputs.Add($info)
        $hint = Get-BtInteractiveHint $f.Name
        try {
            if ($f.Extension -eq '.csv') {
                $raw = @(Import-Csv -LiteralPath $f.FullName)
                if ($raw.Count -eq 0) { continue }
                $names = @($raw[0].PSObject.Properties.Name)
                $kind = Get-BtCsvKind ([string[]]@($names | ForEach-Object { ConvertTo-BtKey $_ }))
                if ($kind -eq 'UAL') {
                    $info.kind = $script:KindLabels[$kind]
                    $col = @($names | Where-Object { (ConvertTo-BtKey $_) -eq 'auditdata' })[0]
                    $errs = 0; $batch = New-BtList
                    foreach ($row in $raw) {
                        $batch.Add($row)
                        if ($batch.Count -ge 2000) { foreach ($e in (ConvertFrom-BtAuditDataBatch $batch $col ([ref]$errs))) { $ev.Ual.Add($e) }; $batch = New-BtList }
                    }
                    if ($batch.Count) { foreach ($e in (ConvertFrom-BtAuditDataBatch $batch $col ([ref]$errs))) { $ev.Ual.Add($e) } }
                    $info.errors += $errs; $info.records = $raw.Count - $errs
                    continue
                }
                if (-not $kind) { & $Warn "$($f.Name): CSV columns not recognised; skipped"; continue }
                $info.kind = $script:KindLabels[$kind]
                $rows = New-BtList
                foreach ($r in $raw) { $rows.Add((ConvertTo-BtRow $r)) }
                Add-BtRows $ev $kind $rows $info $f.Name $hint $Ref $Warn
            }
            else {
                $errs = 0
                $recs = Read-BtJsonDocuments $f.FullName ([ref]$errs)
                $info.errors += $errs
                if (-not $recs.Count -and -not $errs) { continue }
                $kinds = @($recs | Select-Object -First 50 | ForEach-Object { Get-BtJsonKind $_ } | Where-Object { $_ }) | Group-Object | Sort-Object Count -Descending
                $kind = if ($kinds) { $kinds[0].Name } else { $null }
                if (-not $kind -and $recs.Count -and $recs[0] -is [psobject]) {
                    # flat JSON records with the fields of a tabular export (message trace, inbox rules, snapshots)
                    $tab = Get-BtCsvKind ([string[]]@($recs[0].PSObject.Properties.Name | ForEach-Object { ConvertTo-BtKey $_ }))
                    if ($tab -and $tab -ne 'UAL') {
                        $info.kind = $script:KindLabels[$tab] + ' (JSON)'
                        $rows = New-BtList
                        foreach ($r in $recs) { if ($r -is [psobject]) { $rows.Add((ConvertTo-BtRow $r)) } }
                        Add-BtRows $ev $tab $rows $info $f.Name $hint $Ref $Warn
                        continue
                    }
                }
                if (-not $kind) { & $Warn "$($f.Name): JSON content not recognised; skipped"; continue }
                $info.kind = $script:KindLabels[$kind] + ' (JSON)'
                foreach ($r in $recs) {
                    switch ($kind) {
                        'UAL' {
                            $ad = Get-BtValue $r 'AuditData'
                            if ($ad -is [string]) { try { $ad = ConvertFrom-Json -InputObject $ad -Depth 100 } catch { $info.errors++; continue } }
                            if ($null -eq $ad) { $ad = $r }
                            $ev.Ual.Add((ConvertTo-BtUalEvent $ad $r))
                        }
                        'SignIn' { $ev.SignIns.Add((ConvertTo-BtSignIn $r $hint $Ref)) }
                        'DirectoryAudit' { $ev.Directory.Add((ConvertTo-BtDirEventFromGraph $r)) }
                    }
                    $info.records++
                }
            }
        }
        catch { & $Warn "$($f.Name): could not be read ($($_.Exception.Message))" }
        if ($info.errors) { & $Warn "$($f.Name): $($info.errors) record(s) could not be parsed" }
    }
    return $ev
}
