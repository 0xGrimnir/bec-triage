# Small helpers shared by every part of the module.

# typographic quotes for report text (PowerShell treats literal curly quotes as string delimiters)
$script:Q1 = [string][char]0x201C
$script:Q2 = [string][char]0x201D
$script:EmailRegex = [regex]::new("[A-Za-z0-9._%+'\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", 'Compiled')
$script:IsoFormat  = "yyyy-MM-dd'T'HH:mm:ss'Z'"
$script:TsFormats  = [string[]]@(
    'yyyy-MM-ddTHH:mm:ss.FFFFFFFK', 'yyyy-MM-dd HH:mm:ss.FFFFFFFK', 'M/d/yyyy h:mm:ss tt', 'M/d/yyyy H:mm:ss',
    'M/d/yyyy, h:mm:ss tt', 'M/d/yyyy H:mm', 'yyyy-MM-dd'
)

function ConvertTo-BtUtc {
    # Any timestamp shape seen in M365 exports -> UTC DateTime. Values without a zone are treated as UTC.
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) {
        switch ($Value.Kind) {
            'Utc'   { return $Value }
            'Local' { return $Value.ToUniversalTime() }
            default { return [datetime]::SpecifyKind($Value, 'Utc') }
        }
    }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime }
    $s = "$Value".Trim()
    if (-not $s) { return $null }
    if ($s -match '^/Date\((\d+)') { return [datetimeoffset]::FromUnixTimeMilliseconds([long]$Matches[1]).UtcDateTime }
    $styles = [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal
    $out = [datetime]::MinValue
    $inv = [Globalization.CultureInfo]::InvariantCulture
    if ([datetime]::TryParseExact($s, $script:TsFormats, $inv, $styles, [ref]$out)) { return [datetime]::SpecifyKind($out, 'Utc') }
    if ([datetime]::TryParse($s, $inv, $styles, [ref]$out)) { return [datetime]::SpecifyKind($out, 'Utc') }
    return $null
}

function Format-BtIso { param($Ts) if ($null -eq $Ts) { return '' } $Ts.ToString($script:IsoFormat) }
function Format-BtHuman { param($Ts) if ($null -eq $Ts) { return '?' } $Ts.ToString("yyyy-MM-dd HH:mm 'UTC'") }

function ConvertTo-BtIp {
    param($Value)
    if (-not $Value) { return '' }
    $s = "$Value".Trim()
    if ($s.StartsWith('[')) { $s = $s.Substring(1).Split(']')[0] }
    elseif ($s.Split(':').Count -eq 2) { $s = $s.Split(':')[0] }   # IPv4:port
    if ($s -match '^::ffff:(\d+\.\d+\.\d+\.\d+)$') { $s = $Matches[1] }
    return $s.ToLowerInvariant()
}

function Get-BtValue {
    # Case-insensitive dotted lookup into PSCustomObjects and dictionaries.
    param($Object, [string]$Path)
    $cur = $Object
    foreach ($part in $Path.Split('.')) {
        if ($null -eq $cur) { return $null }
        if ($cur -is [System.Collections.IDictionary]) {
            if ($cur.Contains($part)) { $cur = $cur[$part]; continue }
            $hit = $null
            foreach ($k in $cur.Keys) { if ("$k" -eq $part) { $hit = $cur[$k]; break } }
            $cur = $hit
            continue
        }
        if ($cur -is [psobject] -or $cur -is [pscustomobject]) {
            $p = $cur.PSObject.Properties[$part]
            $cur = if ($p) { $p.Value } else { $null }
            continue
        }
        return $null
    }
    return $cur
}

function Get-BtFirst {
    # First non-empty value among several paths.
    param($Object, [string[]]$Paths)
    foreach ($p in $Paths) {
        $v = Get-BtValue $Object $p
        if ($null -ne $v -and "$v" -ne '' -and -not ($v -is [array] -and $v.Count -eq 0)) { return $v }
    }
    return $null
}

function Get-BtEmails {
    param($Text)
    if (-not $Text) { return @() }
    @(foreach ($m in $script:EmailRegex.Matches("$Text")) { $m.Value.Trim("'", '"').ToLowerInvariant() })
}

function Test-BtTrue { param($Value) return ("$Value".Trim().ToLowerInvariant() -in @('true', '1', 'yes', '$true')) }

function ConvertTo-BtInt {
    param($Value)
    $n = 0
    if ([int]::TryParse("$Value".Trim(), [ref]$n)) { return $n }
    return $null
}

function ConvertTo-BtNameValue {
    # [{Name;Value}] / [{displayName;newValue}] / [{key;value}] -> case-insensitive hashtable
    param($Items)
    $out = @{}
    foreach ($it in @($Items)) {
        if ($null -eq $it) { continue }
        $n = Get-BtFirst $it @('Name', 'displayName', 'key')
        if ($null -eq $n) { continue }
        $v = Get-BtValue $it 'Value'
        if ($null -eq $v) { $v = Get-BtValue $it 'NewValue' }
        $out["$n"] = if ($null -eq $v) { '' } else { Remove-BtJsonQuotes $v }
    }
    return $out
}

function Remove-BtJsonQuotes {
    # Graph directory audits wrap values in JSON quotes: "\"False\"" -> False
    param($Value)
    $s = "$Value"
    if ($s.Length -ge 2 -and $s.StartsWith('"') -and $s.EndsWith('"')) {
        try { return [string](ConvertFrom-Json -InputObject $s) } catch { return $s.Trim('"') }
    }
    return $s
}

function Get-BtHaversineKm {
    param([double]$Lat1, [double]$Lon1, [double]$Lat2, [double]$Lon2)
    $r = 6371.0
    $p1 = $Lat1 * [math]::PI / 180; $p2 = $Lat2 * [math]::PI / 180
    $dp = $p2 - $p1; $dl = ($Lon2 - $Lon1) * [math]::PI / 180
    $h = [math]::Pow([math]::Sin($dp / 2), 2) + [math]::Cos($p1) * [math]::Cos($p2) * [math]::Pow([math]::Sin($dl / 2), 2)
    return 2 * $r * [math]::Asin([math]::Sqrt($h))
}

function Get-BtShort {
    param($Value, [int]$Max = 160)
    $s = if ($Value -is [string]) { $Value } else { ConvertTo-Json -InputObject $Value -Depth 6 -Compress }
    if ($s.Length -le $Max) { return $s }
    return $s.Substring(0, $Max - 1) + '…'
}

function ConvertTo-BtPsLiteral {
    # Single-quoted PowerShell literal. PowerShell accepts typographic quotes as string delimiters too,
    # so every quote form is doubled, not just the straight one.
    param($Value)
    "'" + [System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent("$Value") + "'"
}

function ConvertTo-BtCsvCell {
    # Text for a CSV cell that a spreadsheet will open: a leading apostrophe keeps values that start
    # with = + - @ (or a tab / carriage return) as text.
    param($Value)
    $s = "$Value"
    if ($s.Length -and '=+-@'.Contains($s[0]) -or $s.StartsWith("`t") -or $s.StartsWith("`r")) { return "'" + $s }
    return $s
}

function Get-BtSeverityRank { param([string]$Severity) [array]::IndexOf(@('info', 'low', 'medium', 'high', 'critical'), $Severity) }

function Step-BtSeverity {
    param([string]$Severity, [int]$By = 1)
    $levels = @('info', 'low', 'medium', 'high', 'critical')
    $i = [math]::Max(0, [math]::Min(4, (Get-BtSeverityRank $Severity) + $By))
    return $levels[$i]
}

function New-BtList { return , [System.Collections.Generic.List[object]]::new() }
