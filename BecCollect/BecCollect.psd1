@{
    RootModule           = 'BecCollect.psm1'
    ModuleVersion        = '0.2.0'
    GUID                 = 'b8f2c4d1-7e3a-4f6b-9a25-1c0d8e6f3a72'
    Author               = 'Tyler Lee Jones'
    Copyright            = '(c) 2026 Tyler Lee Jones. Apache License 2.0.'
    Description          = 'Read-only evidence collection for Microsoft 365 business email compromise investigations: Entra ID and Exchange Online logs and configuration, hashed into a manifest, ready for BecTriage.'
    PowerShellVersion    = '7.2'
    CompatiblePSEditions = @('Core')
    FunctionsToExport    = @('Connect-BecTenant', 'Invoke-BecCollection', 'Test-BecCollectorAccess', 'Get-BecCollectionSource')
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
    PrivateData          = @{
        PSData = @{
            Tags                       = @('DFIR', 'IncidentResponse', 'Microsoft365', 'EntraID', 'ExchangeOnline', 'BEC', 'Forensics', 'Collection')
            LicenseUri                 = 'https://github.com/0xGrimnir/bec-triage/blob/main/LICENSE'
            ProjectUri                 = 'https://github.com/0xGrimnir/bec-triage'
            ExternalModuleDependencies = @('Microsoft.Graph.Authentication', 'ExchangeOnlineManagement')
            ReleaseNotes               = '0.2.0: verified tenant domains, completeness check on audit log searches, manifest hash record, message trace and inbox rules as JSON lines. 0.1.0: read-only collection of Entra ID and Exchange Online evidence with a hashed manifest.'
        }
    }
}
