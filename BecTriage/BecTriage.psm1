#Requires -Version 7.2
Set-StrictMode -Off

$script:ModuleRoot = $PSScriptRoot
$script:ModuleVersion = (Import-PowerShellDataFile (Join-Path $PSScriptRoot 'BecTriage.psd1')).ModuleVersion

foreach ($folder in 'Private', 'Public') {
    foreach ($file in Get-ChildItem -Path (Join-Path $PSScriptRoot $folder) -Filter '*.ps1' | Sort-Object Name) { . $file.FullName }
}

function Get-BtReference {
    if (-not $script:Reference) {
        $ref = Import-PowerShellDataFile (Join-Path $script:ModuleRoot 'Data/Reference.psd1')
        $rules = [ordered]@{}
        foreach ($r in $ref.Rules) { $rules[$r[0]] = @($r[1], $r[2], $r[3], $r[4]) }
        $ref.Rules = $rules
        $script:Reference = $ref
    }
    return $script:Reference
}

Export-ModuleMember -Function Invoke-BecTriage, Import-BecEvidence, Get-BecTriageRule, Start-BecTriageMcpServer
