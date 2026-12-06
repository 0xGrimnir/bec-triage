function Start-BecTriageMcpServer {
    <#
    .SYNOPSIS
    Run BecTriage as a Model Context Protocol (MCP) server over stdio.

    .DESCRIPTION
    Lets an MCP client (Claude Desktop, Claude Code, or any other) query analysed cases with read-only tools:
    case overview, findings, accounts and response plans, timeline, sign-ins, raw audit records, IP activity and
    message trace. Cases are folders of evidence (a BecCollect collection or any export folder BecTriage reads).
    The server only reads cases under -CaseRoot or named with -Case.

    -Redact replaces email addresses, IP addresses and display names with consistent pseudonyms before anything is
    sent to the client, and maps them back when the model passes them as tool arguments. Free-text fields such as
    subjects and rule names can still contain personal data.

    .EXAMPLE
    Start-BecTriageMcpServer -CaseRoot D:\Cases -Redact
    #>
    [CmdletBinding()]
    param(
        [string[]]$CaseRoot,
        [string[]]$Case,
        [switch]$Redact,
        [switch]$Preload,
        [string]$LogPath
    )
    if (-not $CaseRoot -and -not $Case) { throw 'Give -CaseRoot (a folder of case folders) and/or -Case (case folders).' }
    $ErrorActionPreference = 'Stop'; $WarningPreference = 'SilentlyContinue'; $InformationPreference = 'SilentlyContinue'
    $ProgressPreference = 'SilentlyContinue'; $VerbosePreference = 'SilentlyContinue'
    $utf8 = [Text.UTF8Encoding]::new($false)
    $S = @{
        Roots = @($CaseRoot | Where-Object { $_ } | ForEach-Object { (Resolve-Path -LiteralPath $_).Path })
        Cases = @($Case | Where-Object { $_ } | ForEach-Object { (Resolve-Path -LiteralPath $_).Path })
        Loaded = @{}; Redactor = (New-BtMcpRedactor -Enabled:$Redact); Log = $LogPath
        In = [IO.StreamReader]::new([Console]::OpenStandardInput(), $utf8)
        Out = [IO.StreamWriter]::new([Console]::OpenStandardOutput(), $utf8)
    }
    if ($Preload) {
        foreach ($name in (Get-BtMcpCaseList $S).Keys) {
            try { [void](Get-BtMcpCase $S $name); [Console]::Error.WriteLine("bectriage-mcp: analysed $name") }
            catch { [Console]::Error.WriteLine("bectriage-mcp: $name failed: $($_.Exception.Message)") }
        }
    }
    [Console]::Error.WriteLine("bectriage-mcp $script:ModuleVersion ready ($(@((Get-BtMcpCaseList $S).Keys).Count) case(s)$(if ($Redact) { ', redaction on' }))")
    Start-BtMcpLoop $S
}
