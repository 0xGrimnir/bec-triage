# Pester 5 tests for BecCollect, run against a fake tenant built from samples/ (no network access).
BeforeAll {
    $script:Root = Split-Path $PSScriptRoot -Parent
    $script:Samples = Join-Path $script:Root 'samples'
    . (Join-Path $PSScriptRoot 'FakeTenant.ps1') -Samples $script:Samples
    Import-Module (Join-Path $script:Root 'BecCollect/BecCollect.psd1') -Force
    Import-Module (Join-Path $script:Root 'BecTriage/BecTriage.psd1') -Force
    $script:Accounts = @('dana.whitfield@harborline.example', 'marcus.reyes@harborline.example', 'priya.nair@harborline.example', 'svc.scanner@harborline.example')
    function script:New-Out { Join-Path ([IO.Path]::GetTempPath()) ('bcol-' + [guid]::NewGuid().ToString('N').Substring(0, 8)) }
    function script:Invoke-FakeCollection {
        param([hashtable]$Extra = @{})
        $out = New-Out
        $r = Invoke-BecCollection -UserPrincipalName $script:Accounts -StartDate ([datetime]'2026-11-01T00:00:00Z').ToUniversalTime() `
            -EndDate ([datetime]'2026-11-25T00:00:00Z').ToUniversalTime() -OutputPath $out -Case 'Fake tenant' -WarningAction SilentlyContinue @Extra
        [pscustomobject]@{ Out = $out; Result = $r; Manifest = (Get-Content (Join-Path $out 'collection.json') -Raw | ConvertFrom-Json) }
    }
}

Describe 'Collection from the fake tenant' {
    BeforeAll {
        $global:FakeCalls.Clear()
        $global:FakePageSize = 50; $global:FakeUalPage = 200      # small pages force nextLink and audit-session paging
        try { $script:C = Invoke-FakeCollection } finally { $global:FakePageSize = 300; $global:FakeUalPage = 5000 }
    }
    It 'collects every source successfully' {
        foreach ($s in $script:C.Manifest.sources.PSObject.Properties) { "$($s.Name)=$($s.Value.status)" | Should -Be "$($s.Name)=ok" }
        @($script:C.Manifest.sources.PSObject.Properties).Count | Should -Be 18
    }
    It 'only ever reads' {
        @($global:FakeCalls | Where-Object { $_ -like 'GRAPH *' -and $_ -notlike 'GRAPH GET *' }) | Should -HaveCount 0
        @($global:FakeCalls | Where-Object { $_ -like 'EXO *' -and $_ -notmatch '^EXO (Get|Search)-' }) | Should -HaveCount 0
    }
    It 'follows Graph paging and audit-search sessions to the end' {
        @($global:FakeCalls | Where-Object { $_ -like '*skiptoken=*' }).Count | Should -BeGreaterThan 0
        $signins = @(Get-ChildItem (Join-Path $script:C.Out 'EntraID/SignInLogs') -Filter 'SignIns-dana*' | Get-Content)
        $signins.Count | Should -Be @($global:FakeGraph['auditLogs/signIns'] | Where-Object { $_.userPrincipalName -eq 'dana.whitfield@harborline.example' -and $_.createdDateTime -lt [datetime]'2026-11-25' }).Count
        $ual = @(Get-Content (Join-Path $script:C.Out 'UnifiedAuditLog/UAL.jsonl'))
        $expected = @($global:FakeUal | Where-Object { $_.UserIds -in $script:Accounts -or $_.RecordType -eq 'ExchangeAdmin' }).Count
        @($ual | ForEach-Object { ($_ | ConvertFrom-Json).Id } | Sort-Object -Unique).Count | Should -Be $expected
    }
    It 'hashes every file into the manifest' {
        foreach ($f in $script:C.Manifest.files) {
            (Get-FileHash (Join-Path $script:C.Out $f.path) -Algorithm SHA256).Hash.ToLowerInvariant() | Should -Be $f.sha256
        }
        @($script:C.Manifest.files.path) | Should -Contain 'collection.log'
        $script:C.Manifest.operator.graph_account | Should -Be 'analyst@harborline.example'
    }
    It 'captures tenant-wide password failures so a spray is visible' {
        Test-Path (Join-Path $script:C.Out 'EntraID/SignInLogs/SignIns-failures-all-users.jsonl') | Should -BeTrue
    }
    It 'collects inbox rules for shared mailboxes as well as the accounts' {
        (Get-Content (Join-Path $script:C.Out 'Exchange/InboxRules.jsonl') | ConvertFrom-Json).UserName | Should -Contain 'ap-shared@harborline.example'
    }
    It 'writes text that people outside the tenant can set (rule names, subjects) as JSON lines, not spreadsheet cells' {
        @(Get-ChildItem (Join-Path $script:C.Out 'MessageTrace') -Filter '*-MTL.jsonl').Count | Should -BeGreaterThan 0
        @(Get-ChildItem $script:C.Out -Recurse -Filter '*.csv' | Where-Object { $_.Name -match 'InboxRules|MTL' }) | Should -HaveCount 0
    }
    It 'records the tenant''s verified domains' {
        (@($script:C.Manifest.tenant_domains) -join ', ') | Should -Be 'harborline.example, harborline.onmicrosoft.example'
    }
    It 'returns the manifest hash and writes it beside the manifest' {
        $actual = (Get-FileHash (Join-Path $script:C.Out 'collection.json') -Algorithm SHA256).Hash.ToLowerInvariant()
        $script:C.Result.ManifestSha256 | Should -Be $actual
        (Get-Content (Join-Path $script:C.Out 'collection.json.sha256') -Raw) | Should -Match "^$actual  collection\.json"
    }
}

Describe 'Collected evidence analysed by BecTriage' {
    BeforeAll {
        $script:C2 = Invoke-FakeCollection
        $script:Rep = New-Out
        $null = Invoke-BecTriage -Path $script:C2.Out -OutputPath $script:Rep -WarningAction SilentlyContinue
        $script:D = Get-Content (Join-Path $script:Rep 'findings.json') -Raw | ConvertFrom-Json
        $script:H = Get-Content (Join-Path $script:Rep 'report.html') -Raw
    }
    It 'reaches the same verdicts as the sample data' {
        $v = @{}; foreach ($u in $script:D.users) { $v[$u.user] = $u.verdict }
        $v['dana.whitfield@harborline.example'] | Should -Be 'Likely compromised'
        $v['svc.scanner@harborline.example'] | Should -Be 'Likely compromised'
        $v['ap-shared@harborline.example'] | Should -Be 'Suspicious'
        $v['marcus.reyes@harborline.example'] | Should -Be 'Suspicious'
    }
    It 'sees the spray, the fraud recipients and the still-active forwarding' {
        $rules = @($script:D.findings | ForEach-Object rule)
        $rules | Should -Contain 'SI-SPRAY-SUCCESS'
        $rules | Should -Contain 'MAIL-FRAUD-RCPT'
        $fwd = $script:D.findings | Where-Object { $_.rule -eq 'MBX-FORWARDING' -and $_.user -eq 'dana.whitfield@harborline.example' -and $_.severity -ne 'info' }
        $fwd.evidence.'present at collection' | Should -BeTrue
    }
    It 'confirms legacy authentication is unblocked from the grant controls' {
        $f = $script:D.findings | Where-Object { $_.rule -eq 'PST-LEGACY-AUTH' }
        $f | Should -Not -BeNullOrEmpty
        ($f.reasons -join ' ') | Should -Not -Match 'grant controls'
    }
    It 'reports the collection and verifies its hashes' {
        $script:H | Should -Match 'Every file in the folder matches its hash in collection\.json \(manifest SHA-256 [0-9a-f]{64}\)'
        $script:H | Should -Match 'The manifest matches collection\.json\.sha256'
        $script:H | Should -Not -Match 'INTEGRITY CHECK FAILED'
    }
    It 'takes the tenant domains from the collection instead of guessing' {
        $script:D.meta.tenant_domains | Should -Contain 'harborline.onmicrosoft.example'
        $script:H | Should -Match 'Tenant domains taken from the collected directory data'
    }
}

Describe 'Collection safeguards' {
    It 'flags evidence changed after collection' {
        $c = Invoke-FakeCollection
        Add-Content (Join-Path $c.Out 'Exchange/InboxRules.jsonl') '{"UserName":"x@harborline.example","RuleName":"tampered","MoveToFolder":"RSS Feeds"}'
        $rep = New-Out
        $null = Invoke-BecTriage -Path $c.Out -OutputPath $rep -WarningAction SilentlyContinue
        (Get-Content (Join-Path $rep 'report.html') -Raw) | Should -Match 'INTEGRITY CHECK FAILED: 1 changed, 0 missing, 0 not in the manifest'
    }
    It 'flags evidence added to the folder after collection' {
        $c = Invoke-FakeCollection
        Set-Content (Join-Path $c.Out 'UnifiedAuditLog/extra.jsonl') '{"CreationTime":"2026-11-10T10:00:00","Id":"added-1","Operation":"Send","Workload":"Exchange","UserId":"dana.whitfield@harborline.example"}'
        $rep = New-Out
        $warn = @(Invoke-BecTriage -Path $c.Out -OutputPath $rep 3>&1 | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
        ($warn -join "`n") | Should -Match 'not in the manifest \(added after collection\): UnifiedAuditLog/extra\.jsonl'
        (Get-Content (Join-Path $rep 'report.html') -Raw) | Should -Match 'INTEGRITY CHECK FAILED: 0 changed, 0 missing, 1 not in the manifest'
    }
    It 'flags a manifest rewritten after collection' {
        $c = Invoke-FakeCollection
        $mf = Join-Path $c.Out 'collection.json'
        (Get-Content $mf -Raw).Replace('"Fake tenant"', '"Another case"') | Set-Content $mf -NoNewline
        $rep = New-Out
        $null = Invoke-BecTriage -Path $c.Out -OutputPath $rep -WarningAction SilentlyContinue
        (Get-Content (Join-Path $rep 'report.html') -Raw) | Should -Match 'collection\.json does not match its recorded hash'
    }
    It 'searches a short audit slice again and collects all of it' {
        $global:FakeUalShort = 1; $global:FakeShortSessions = @{}
        try { $c = Invoke-FakeCollection } finally { $global:FakeUalShort = 0 }
        $c.Manifest.sources.AuditLog.status | Should -Be 'ok'
        $expected = @($global:FakeUal | Where-Object { $_.UserIds -in $script:Accounts -or $_.RecordType -eq 'ExchangeAdmin' }).Count
        @(Get-Content (Join-Path $c.Out 'UnifiedAuditLog/UAL.jsonl') | ForEach-Object { ($_ | ConvertFrom-Json).Id } | Sort-Object -Unique).Count | Should -Be $expected
        (Get-Content (Join-Path $c.Out 'collection.log') -Raw) | Should -Match 'the search reported \d+ records and returned \d+ \(attempt 1 of 3\)'
    }
    It 'says so when the audit search keeps returning fewer records than it reported' {
        $global:FakeUalShort = 100000; $global:FakeShortSessions = @{}
        try { $c = Invoke-FakeCollection } finally { $global:FakeUalShort = 0 }
        $c.Manifest.sources.AuditLog.status | Should -Be 'partial'
        $c.Manifest.sources.AuditLog.note | Should -Match 'INCOMPLETE: the search reported \d+ more record'
        $rep = New-Out
        $null = Invoke-BecTriage -Path $c.Out -OutputPath $rep -WarningAction SilentlyContinue
        (Get-Content (Join-Path $rep 'report.html') -Raw) | Should -Match 'Collector source AuditLog partial'
    }
    It 'records a failing source and carries on' {
        $global:FakeFail = @('identity/conditionalAccess')
        try { $c = Invoke-FakeCollection } finally { $global:FakeFail = @() }
        $c.Manifest.sources.ConditionalAccess.status | Should -Be 'failed'
        $c.Manifest.sources.SignIns.status | Should -Be 'ok'
        (Get-Content (Join-Path $c.Out 'collection.log') -Raw) | Should -Match 'ConditionalAccess\] failed'
    }
    It 'needs named accounts unless -TenantWide is given' {
        { Invoke-BecCollection -OutputPath (New-Out) } | Should -Throw
    }
    It 'refuses to write into a folder that already has files' {
        $o = New-Out; New-Item -ItemType Directory $o | Out-Null; Set-Content (Join-Path $o 'x.txt') 'x'
        { Invoke-BecCollection -UserPrincipalName 'a@b.example' -OutputPath $o } | Should -Throw
    }
    It 'reports access per source' {
        $r = @(Test-BecCollectorAccess)
        $r.Count | Should -Be 18
        @($r | Where-Object { $_.Status -ne 'OK' }) | Should -HaveCount 0
    }
}
