# Launcher for MCP clients:  pwsh -NoProfile -File <repo>/mcp/bectriage-mcp.ps1 -CaseRoot <folder> [-Redact]
param([string[]]$CaseRoot, [string[]]$Case, [switch]$Redact, [switch]$Preload, [string]$LogPath)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '../BecTriage/BecTriage.psd1') -Force -WarningAction SilentlyContinue | Out-Null
Start-BecTriageMcpServer -CaseRoot $CaseRoot -Case $Case -Redact:$Redact -Preload:$Preload -LogPath $LogPath
