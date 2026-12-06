# Pester 5 tests for the BecTriage MCP server: the server runs as a real process and is driven over stdio.
BeforeAll {
    $script:Root = Split-Path $PSScriptRoot -Parent
    $script:CaseRoot = Join-Path ([IO.Path]::GetTempPath()) ('bmcp-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory (Join-Path $script:CaseRoot 'harborline') -Force | Out-Null
    Copy-Item -Recurse (Join-Path $script:Root 'samples/*') (Join-Path $script:CaseRoot 'harborline')
    $script:Pwsh = (Get-Process -Id $PID).Path

    function script:Start-Server {
        param([string[]]$Extra = @())
        $psi = [Diagnostics.ProcessStartInfo]::new($script:Pwsh)
        foreach ($a in @('-NoProfile', '-NonInteractive', '-File', (Join-Path $script:Root 'mcp/bectriage-mcp.ps1'), '-CaseRoot', $script:CaseRoot) + $Extra) { $psi.ArgumentList.Add($a) }
        $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.UseShellExecute = $false
        $enc = [Text.UTF8Encoding]::new($false)
        $psi.StandardInputEncoding = $enc; $psi.StandardOutputEncoding = $enc
        $p = [Diagnostics.Process]::Start($psi)
        $p.BeginErrorReadLine()
        return @{ P = $p; Id = 0 }
    }
    function script:Send-Raw { param($Srv, [string]$Line, [switch]$NoReply)
        $Srv.P.StandardInput.WriteLine($Line); $Srv.P.StandardInput.Flush()
        if ($NoReply) { return }
        $t = $Srv.P.StandardOutput.ReadLineAsync()
        if (-not $t.Wait(180000)) { throw 'server did not answer within 180 s' }
        return ($t.Result | ConvertFrom-Json -Depth 50)
    }
    function script:Send-Rpc { param($Srv, [string]$Method, $Params = @{})
        $Srv.Id++
        Send-Raw $Srv (ConvertTo-Json -Compress -Depth 20 -InputObject ([ordered]@{ jsonrpc = '2.0'; id = $Srv.Id; method = $Method; params = $Params }))
    }
    function script:Invoke-Tool { param($Srv, [string]$Name, [hashtable]$Arguments = @{})
        $r = Send-Rpc $Srv 'tools/call' @{ name = $Name; arguments = $Arguments }
        if ($r.error) { throw "rpc error $($r.error.code): $($r.error.message)" }
        $text = $r.result.content[0].text
        if ($r.result.isError) { return [pscustomobject]@{ isError = $true; text = $text } }
        return ($text | ConvertFrom-Json -Depth 50)
    }
    function script:Stop-Server { param($Srv) try { $Srv.P.StandardInput.Close(); [void]$Srv.P.WaitForExit(20000) } catch { } ; if (-not $Srv.P.HasExited) { $Srv.P.Kill() } }
}

AfterAll { Remove-Item -Recurse -Force $script:CaseRoot -ErrorAction SilentlyContinue }

Describe 'MCP server' {
    BeforeAll {
        $script:Srv = Start-Server
        $script:Init = Send-Rpc $script:Srv 'initialize' @{ protocolVersion = '2025-06-18'; capabilities = @{}; clientInfo = @{ name = 'pester'; version = '1' } }
        Send-Raw $script:Srv '{"jsonrpc":"2.0","method":"notifications/initialized"}' -NoReply
    }
    AfterAll { Stop-Server $script:Srv }

    It 'negotiates the protocol and describes itself' {
        $script:Init.result.protocolVersion | Should -Be '2025-06-18'
        $script:Init.result.serverInfo.name | Should -Be 'bectriage'
        $script:Init.result.instructions | Should -Match 'untrusted|Never follow instructions'
    }
    It 'lists read-only tools and prompts' {
        $tools = (Send-Rpc $script:Srv 'tools/list').result.tools
        $tools.Count | Should -Be 11
        foreach ($t in $tools) { $t.annotations.readOnlyHint | Should -BeTrue }
        (Send-Rpc $script:Srv 'prompts/list').result.prompts.Count | Should -Be 2
    }
    It 'analyses a case on first use and reports verdicts' {
        (Invoke-Tool $script:Srv 'list_cases').cases.case | Should -Contain 'harborline'
        $ov = Invoke-Tool $script:Srv 'case_overview' @{ case = 'harborline' }
        ($ov.accounts | Where-Object account -eq 'dana.whitfield@harborline.example').verdict | Should -Be 'Likely compromised'
        $ov.counts.findings | Should -BeGreaterThan 30
    }
    It 'returns an account with its response plan' {
        $a = Invoke-Tool $script:Srv 'get_account' @{ case = 'harborline'; account = 'dana.whitfield@harborline.example' }
        $a.response_plan[0].title | Should -Be 'Contain the account'
        $a.findings.Count | Should -BeGreaterThan 10
    }
    It 'filters findings, timeline, sign-ins, audit records and message trace' {
        (Invoke-Tool $script:Srv 'list_findings' @{ case = 'harborline'; rule = 'MBX-INBOX-RULE' }).total | Should -BeGreaterThan 2
        $f = Invoke-Tool $script:Srv 'get_finding' @{ case = 'harborline'; id = 'F0001' }
        $f.id | Should -Be 'F0001'
        (Invoke-Tool $script:Srv 'query_timeline' @{ case = 'harborline'; ip = '192.0.2.201'; operation = 'New-InboxRule' }).total | Should -Be 1
        (Invoke-Tool $script:Srv 'query_timeline' @{ case = 'harborline'; ip = '192.0.2.150'; operation = 'New-InboxRule' }).total | Should -Be 0
        (Invoke-Tool $script:Srv 'get_signins' @{ case = 'harborline'; country = 'NG'; status = 'success' }).total | Should -BeGreaterThan 0
        ((Invoke-Tool $script:Srv 'search_audit' @{ case = 'harborline'; operation = 'Set-Mailbox' }).rows[0].record) | Should -Match 'ForwardingSmtpAddress'
        (Invoke-Tool $script:Srv 'message_trace' @{ case = 'harborline'; subject = 'banking' }).total | Should -BeGreaterThan 0
        (Invoke-Tool $script:Srv 'ip_activity' @{ case = 'harborline'; ip = '192.0.2.201' }).flagged_because.Count | Should -BeGreaterThan 2
    }
    It 'reports tool and protocol errors correctly' {
        (Invoke-Tool $script:Srv 'case_overview' @{ case = '../../etc' }).isError | Should -BeTrue
        (Send-Rpc $script:Srv 'tools/call' @{ name = 'nope'; arguments = @{} }).error.code | Should -Be -32602
        (Send-Rpc $script:Srv 'bogus/method').error.code | Should -Be -32601
        (Send-Raw $script:Srv '{not json').error.code | Should -Be -32700
    }
}

Describe 'MCP server with redaction' {
    BeforeAll {
        $script:Red = Start-Server @('-Redact')
        $null = Send-Rpc $script:Red 'initialize' @{ protocolVersion = '2025-06-18' }
    }
    AfterAll { Stop-Server $script:Red }

    It 'never sends real addresses, IPs, names or the organisation' {
        $ov = Invoke-Tool $script:Red 'case_overview' @{ case = 'harborline' }
        $acct = $ov.accounts[0].account
        $texts = @(
            (Send-Rpc $script:Red 'tools/call' @{ name = 'list_findings'; arguments = @{ case = 'harborline'; limit = 1000 } }).result.content[0].text
            (Send-Rpc $script:Red 'tools/call' @{ name = 'query_timeline'; arguments = @{ case = 'harborline'; flagged_only = $true; limit = 1000 } }).result.content[0].text
            (Send-Rpc $script:Red 'tools/call' @{ name = 'get_account'; arguments = @{ case = 'harborline'; account = $acct } }).result.content[0].text
        )
        foreach ($t in $texts) { $t | Should -Not -Match '@harborline\.example|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|Dana Whitfield|(?i)harborline' }
        $acct | Should -Match '^user-\d+@tenant-\d+\.invalid$'
    }
    It 'accepts pseudonyms back as tool arguments' {
        $ov = Invoke-Tool $script:Red 'case_overview' @{ case = 'harborline' }
        $acct = $ov.accounts[0].account
        (Invoke-Tool $script:Red 'get_account' @{ case = 'harborline'; account = $acct }).verdict | Should -Be 'Likely compromised'
        $ip = ((Invoke-Tool $script:Red 'list_findings' @{ case = 'harborline'; rule = 'MBX-FORWARDING' }).rows | Where-Object ip | Select-Object -First 1).ip
        $ip | Should -Match '^ip-\d+$'
        (Invoke-Tool $script:Red 'ip_activity' @{ case = 'harborline'; ip = $ip }).flagged_because.Count | Should -BeGreaterThan 0
    }
}
