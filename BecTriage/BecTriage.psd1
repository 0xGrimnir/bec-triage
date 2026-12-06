@{
    RootModule           = 'BecTriage.psm1'
    ModuleVersion        = '0.4.0'
    GUID                 = '6f1d6a2e-3c1b-4b8e-9f63-2b7a4f0c9d51'
    Author               = 'Tyler Lee Jones'
    Copyright            = '(c) 2026 Tyler Lee Jones. Apache License 2.0.'
    Description          = 'Offline triage of Microsoft 365 business email compromise from Unified Audit Log, Entra ID logs, message trace and configuration snapshots. Reads Microsoft-Extractor-Suite output and hand exports; writes a self-contained HTML case report.'
    PowerShellVersion    = '7.2'
    CompatiblePSEditions = @('Core')
    FunctionsToExport    = @('Invoke-BecTriage', 'Import-BecEvidence', 'Get-BecTriageRule', 'Start-BecTriageMcpServer')
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
    PrivateData          = @{
        PSData = @{
            Tags         = @('DFIR', 'IncidentResponse', 'Microsoft365', 'EntraID', 'BEC', 'UnifiedAuditLog', 'Forensics', 'ThreatHunting')
            LicenseUri   = 'https://github.com/0xGrimnir/bec-triage/blob/main/LICENSE'
            ProjectUri   = 'https://github.com/0xGrimnir/bec-triage'
            ReleaseNotes = '0.4.0: usual-address baselines, weak and strong IP indicators, verdicts that need a high or critical finding, tenant domains from directory data, fuller collection checks, wider pseudonymisation in the MCP server. 0.3.0: MCP server for AI-assisted investigation, with optional redaction. 0.2.0: PowerShell module with directory audit, message trace and configuration snapshot analysis.'
        }
    }
}
