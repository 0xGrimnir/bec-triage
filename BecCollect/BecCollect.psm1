#Requires -Version 7.2
Set-StrictMode -Off

$script:ModuleRoot = $PSScriptRoot
$script:ModuleVersion = (Import-PowerShellDataFile (Join-Path $PSScriptRoot 'BecCollect.psd1')).ModuleVersion

foreach ($folder in 'Private', 'Public') {
    foreach ($file in Get-ChildItem -Path (Join-Path $PSScriptRoot $folder) -Filter '*.ps1' | Sort-Object Name) { . $file.FullName }
}

Export-ModuleMember -Function Connect-BecTenant, Invoke-BecCollection, Test-BecCollectorAccess, Get-BecCollectionSource
