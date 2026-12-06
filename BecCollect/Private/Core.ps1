# Collection plumbing: context, logging, writers, manifest, throttling-aware Graph and Exchange calls.

$script:IsoFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'"

function Format-BcIso { param($Ts) if ($null -eq $Ts) { return '' } ([datetime]$Ts).ToUniversalTime().ToString($script:IsoFormat) }

function Get-BcSafeName { param([string]$Name) ($Name -replace '@', '_' -replace '[^A-Za-z0-9._\-]', '_') }

function New-BcContext {
    param([string]$OutDir, [datetime]$Start, [datetime]$End, [string[]]$Users, [string]$Case)
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
    $ctx = [ordered]@{
        OutDir = (Resolve-Path $OutDir).Path; Start = $Start; End = $End; Users = @($Users); Case = $Case
        Log = Join-Path (Resolve-Path $OutDir).Path 'collection.log'
        Sources = [ordered]@{}; Notes = [System.Collections.Generic.List[string]]::new()
        Started = [datetime]::UtcNow; UserMap = $null; Domains = @()
    }
    Write-BcLog $ctx 'INFO' "Collection started. Window $(Format-BcIso $Start) to $(Format-BcIso $End). Accounts: $(if ($Users) { $Users -join ', ' } else { '(tenant-wide)' })"
    return $ctx
}

function Write-BcLog {
    param($Ctx, [string]$Level, [string]$Message)
    $line = '{0} [{1}] {2}' -f ([datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss')), $Level, $Message
    Add-Content -LiteralPath $Ctx.Log -Value $line -Encoding utf8
    switch ($Level) {
        'WARN' { Write-Warning $Message }
        'ERROR' { Write-Warning $Message }
        default { Write-Verbose $Message }
    }
}

function Get-BcPath {
    param($Ctx, [string]$Relative)
    $p = Join-Path $Ctx.OutDir $Relative
    New-Item -ItemType Directory -Path (Split-Path $p -Parent) -Force | Out-Null
    return $p
}

function Add-BcJsonLines {
    # Append records as compact JSON lines (lossless: nested fields survive, unlike Export-Csv)
    param([string]$Path, $Records)
    $sw = [IO.StreamWriter]::new($Path, $true, [Text.UTF8Encoding]::new($false))
    $n = 0
    try {
        foreach ($r in $Records) {
            if ($null -eq $r) { continue }
            if ($r -is [string]) { $sw.WriteLine($r.Trim()) } else { $sw.WriteLine((ConvertTo-Json -InputObject $r -Depth 30 -Compress)) }
            $n++
        }
    }
    finally { $sw.Dispose() }
    return $n
}

function Export-BcCsv {
    param([string]$Path, $Rows, [switch]$Append)
    $rows = @($Rows | Where-Object { $null -ne $_ })
    if (-not $rows.Count) { return 0 }
    $rows | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding utf8 -Append:$Append
    return $rows.Count
}

function Invoke-BcSource {
    # Run one source; a failure is recorded and the collection carries on.
    param($Ctx, [string]$Name, [scriptblock]$Body)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    Write-BcLog $Ctx 'INFO' "[$Name] started"
    $entry = [ordered]@{ status = 'ok'; records = 0; note = ''; seconds = 0 }
    $Ctx.Sources[$Name] = $entry
    try {
        $result = @(& $Body) | Select-Object -Last 1
        if ($result -is [hashtable] -or $result -is [System.Collections.Specialized.OrderedDictionary]) {
            foreach ($k in $result.Keys) { $entry[$k] = $result[$k] }
        }
        elseif ($null -ne $result) { $entry.records = [int]($result | Select-Object -Last 1) }
    }
    catch {
        $entry.status = 'failed'; $entry.note = $_.Exception.Message
        Write-BcLog $Ctx 'ERROR' "[$Name] failed: $($_.Exception.Message)"
    }
    $entry.seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    Write-BcLog $Ctx 'INFO' "[$Name] $($entry.status), $($entry.records) record(s)$(if ($entry.note) { ": $($entry.note)" })"
}

function Get-BcHttpStatus {
    param($ErrorRecord)
    $resp = $ErrorRecord.Exception.Response
    if ($resp -and $resp.StatusCode) { return [int]$resp.StatusCode }
    if ("$($ErrorRecord.Exception.Message) $($ErrorRecord.ErrorDetails)" -match '\b(429|503|504|403|404|400)\b') { return [int]$Matches[1] }
    return 0
}

function Invoke-BcGraph {
    # Graph request with retry on throttling and transient errors (Retry-After honoured).
    param([string]$Uri, [string]$Method = 'GET', $Body, [int]$MaxAttempts = 6)
    for ($attempt = 1; ; $attempt++) {
        try {
            $params = @{ Method = $Method; Uri = $Uri; OutputType = 'PSObject'; ErrorAction = 'Stop' }
            if ($null -ne $Body) { $params.Body = ($Body | ConvertTo-Json -Depth 10); $params.ContentType = 'application/json' }
            return Invoke-MgGraphRequest @params
        }
        catch {
            $code = Get-BcHttpStatus $_
            if ($attempt -ge $MaxAttempts -or $code -notin 0, 429, 500, 502, 503, 504) { throw }
            if ($code -eq 0 -and "$($_.Exception.Message)" -notmatch 'timeout|timed out|temporar|connection') { throw }
            $wait = [math]::Min(120, [math]::Pow(2, $attempt))
            $ra = $_.Exception.Response.Headers.RetryAfter
            if ($ra -and $ra.Delta) { $wait = [math]::Max($wait, $ra.Delta.TotalSeconds) }
            Start-Sleep -Seconds $wait
        }
    }
}

function Invoke-BcGraphPaged {
    # Follow @odata.nextLink; hand each page to $OnPage so large result sets never sit in memory.
    param([string]$Uri, [scriptblock]$OnPage)
    $next = $Uri; $n = 0
    while ($next) {
        $resp = Invoke-BcGraph -Uri $next
        $items = @($resp.value)
        if ($items.Count) { & $OnPage $items; $n += $items.Count }
        $next = $resp.'@odata.nextLink'
    }
    return $n
}

function Get-BcGraphAll {
    param([string]$Uri)
    $all = [System.Collections.Generic.List[object]]::new()
    [void](Invoke-BcGraphPaged -Uri $Uri -OnPage { param($page) foreach ($p in $page) { $all.Add($p) } })
    return , $all
}

function Invoke-BcExo {
    # Exchange Online cmdlet with retry on throttling / transient server errors.
    param([string]$Command, [hashtable]$Parameters = @{}, [int]$MaxAttempts = 5)
    for ($attempt = 1; ; $attempt++) {
        try { return & $Command @Parameters -ErrorAction Stop }
        catch {
            $m = "$($_.Exception.Message)"
            if ($attempt -ge $MaxAttempts -or $m -notmatch '(?i)throttl|too many|server busy|try again|timeout|timed out|temporar|503|429|backoff') { throw }
            Start-Sleep -Seconds ([math]::Min(120, 5 * [math]::Pow(2, $attempt - 1)))
        }
    }
}

function Test-BcGraphConnected { try { return [bool](Get-MgContext -ErrorAction Stop) } catch { return $false } }
function Test-BcExoConnected {
    if (-not (Get-Command Get-ConnectionInformation -ErrorAction SilentlyContinue)) { return $false }
    try { return [bool](@(Get-ConnectionInformation -ErrorAction Stop | Where-Object { $_.State -eq 'Connected' }).Count) } catch { return $false }
}

function Write-BcManifest {
    param($Ctx, [hashtable]$Parameters)
    $Ctx.Finished = [datetime]::UtcNow
    Write-BcLog $Ctx 'INFO' 'Collection finished; hashing files'
    $files = Get-ChildItem -LiteralPath $Ctx.OutDir -Recurse -File | Where-Object { $_.Name -ne 'collection.json' } | Sort-Object FullName | ForEach-Object {
        [ordered]@{ path = [IO.Path]::GetRelativePath($Ctx.OutDir, $_.FullName).Replace('\', '/'); bytes = $_.Length
                    sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
    }
    $mg = try { Get-MgContext -ErrorAction Stop } catch { $null }
    $exo = try { @(Get-ConnectionInformation -ErrorAction Stop)[0] } catch { $null }
    $manifest = [ordered]@{
        tool = 'BecCollect'; version = $script:ModuleVersion; schema = 1; case = $Ctx.Case
        started = Format-BcIso $Ctx.Started; finished = Format-BcIso $Ctx.Finished
        window = [ordered]@{ start = Format-BcIso $Ctx.Start; end = Format-BcIso $Ctx.End }
        accounts = $Ctx.Users
        operator = [ordered]@{
            host = [Environment]::MachineName; os_user = [Environment]::UserName
            graph_account = if ($mg) { "$($mg.Account)" } else { '' }; graph_app = if ($mg) { "$($mg.ClientId)" } else { '' }
            graph_auth = if ($mg) { "$($mg.AuthType)" } else { '' }; tenant_id = if ($mg) { "$($mg.TenantId)" } else { '' }
            exchange_account = if ($exo) { "$($exo.UserPrincipalName)" } else { '' }; exchange_org = if ($exo) { "$($exo.Organization)" } else { '' }
        }
        tenant_domains = @($Ctx.Domains)
        parameters = $Parameters; sources = $Ctx.Sources; notes = @($Ctx.Notes); files = @($files)
    }
    $path = Join-Path $Ctx.OutDir 'collection.json'
    [IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $manifest -Depth 10), [Text.UTF8Encoding]::new($false))
    # The manifest's own hash goes beside it (not in the log, which the manifest already covers).
    # Noted in the case record at collection time, it is what shows the manifest was not rewritten later.
    $manifest['manifest_sha256'] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText("$path.sha256", "$($manifest['manifest_sha256'])  collection.json`n", [Text.UTF8Encoding]::new($false))
    return $manifest
}
