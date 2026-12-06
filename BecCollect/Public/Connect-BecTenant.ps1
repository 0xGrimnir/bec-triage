$script:GraphScopes = @(
    'AuditLog.Read.All', 'Directory.Read.All', 'IdentityRiskEvent.Read.All', 'IdentityRiskyUser.Read.All', 'Policy.Read.All',
    'UserAuthenticationMethod.Read.All', 'SecurityAlert.Read.All', 'Application.Read.All', 'RoleManagement.Read.Directory'
)

function Connect-BecTenant {
    <#
    .SYNOPSIS
    Connect to Microsoft Graph and Exchange Online for read-only collection.

    .DESCRIPTION
    Interactive (default), device code, or app-only with a certificate. App-only suits repeated collection across
    tenants: register one application per tenant with the read-only permissions listed in docs/collector.md.

    .EXAMPLE
    Connect-BecTenant -TenantId contoso.onmicrosoft.com

    .EXAMPLE
    Connect-BecTenant -TenantId contoso.onmicrosoft.com -AppId $appId -CertificateThumbprint $thumb -Organization contoso.onmicrosoft.com
    #>
    [CmdletBinding(DefaultParameterSetName = 'Interactive')]
    param(
        [Parameter(Mandatory)] [string]$TenantId,
        [Parameter(ParameterSetName = 'Interactive')] [switch]$UseDeviceCode,
        [Parameter(ParameterSetName = 'Interactive')] [string]$UserPrincipalName,
        [Parameter(Mandatory, ParameterSetName = 'App')] [string]$AppId,
        [Parameter(ParameterSetName = 'App')] [string]$CertificateThumbprint,
        [Parameter(ParameterSetName = 'App')] [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
        [Parameter(Mandatory, ParameterSetName = 'App')] [string]$Organization,
        [switch]$SkipGraph,
        [switch]$SkipExchange
    )
    if (-not $SkipGraph) {
        if (-not (Get-Command Connect-MgGraph -ErrorAction SilentlyContinue)) {
            throw 'Microsoft.Graph.Authentication is not installed. Run: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
        }
        $g = @{ TenantId = $TenantId; NoWelcome = $true; ErrorAction = 'Stop' }
        if ($PSCmdlet.ParameterSetName -eq 'App') {
            $g.ClientId = $AppId
            if ($Certificate) { $g.Certificate = $Certificate } elseif ($CertificateThumbprint) { $g.CertificateThumbprint = $CertificateThumbprint }
            else { throw 'App-only sign-in needs -CertificateThumbprint or -Certificate. Client secrets are not supported for evidence collection.' }
        }
        else {
            $g.Scopes = $script:GraphScopes
            if ($UseDeviceCode) { $g.UseDeviceCode = $true }
        }
        Connect-MgGraph @g
        $mg = Get-MgContext
        Write-Verbose "Graph: $($mg.AuthType) as $(if ($mg.Account) { $mg.Account } else { $mg.ClientId }) in $($mg.TenantId)"
    }
    if (-not $SkipExchange) {
        if (-not (Get-Command Connect-ExchangeOnline -ErrorAction SilentlyContinue)) {
            throw 'ExchangeOnlineManagement is not installed. Run: Install-Module ExchangeOnlineManagement -Scope CurrentUser'
        }
        $e = @{ ShowBanner = $false; ErrorAction = 'Stop' }
        if ($PSCmdlet.ParameterSetName -eq 'App') {
            $e.AppId = $AppId; $e.Organization = $Organization
            if ($Certificate) { $e.Certificate = $Certificate } else { $e.CertificateThumbprint = $CertificateThumbprint }
        }
        else {
            if ($UseDeviceCode) { $e.Device = $true }
            if ($UserPrincipalName) { $e.UserPrincipalName = $UserPrincipalName }
        }
        Connect-ExchangeOnline @e
    }
    Test-BecCollectorAccess -Quick
}
