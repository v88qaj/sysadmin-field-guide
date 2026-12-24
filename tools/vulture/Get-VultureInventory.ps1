<#
.SYNOPSIS
    Writes the software installed on this Windows computer to a CSV file for Vulture.

.DESCRIPTION
    Reads the Windows build and the list of installed programs from the registry.
    It changes nothing, needs no administrator rights and sends nothing over the network.
    Programs installed only for other users are not visible.

.PARAMETER OutputFolder
    Folder for the CSV file. It is created if it does not exist. The file is named
    after the computer, so one shared folder can collect many computers.

.EXAMPLE
    .\Get-VultureInventory.ps1 -OutputFolder C:\Scripts\vulture
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$OutputFolder
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Return a registry value, or an empty string when the entry does not have it
function Get-Value($Entry, [string]$Name) {
    $property = $Entry.PSObject.Properties[$Name]
    if ($property) { "$($property.Value)".Trim() } else { '' }
}

function New-Row([string]$Vendor, [string]$Product, [string]$Version) {
    [pscustomobject]@{
        host = $env:COMPUTERNAME; vendor = $Vendor; product = $Product; version = $Version; platform = 'windows'
    }
}

$rows = [System.Collections.Generic.List[object]]::new()

# Windows itself: the full build number includes the update level
$os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$build = [int](Get-Value $os 'CurrentBuildNumber')
$name = Get-Value $os 'ProductName'
if ($build -ge 22000) { $name = $name -replace '^Windows 10', 'Windows 11' }   # the registry still says 10
$major = Get-Value $os 'CurrentMajorVersionNumber'
$prefix = if ($major) { "$major.$(Get-Value $os 'CurrentMinorVersionNumber')" } else { Get-Value $os 'CurrentVersion' }
$rows.Add((New-Row 'Microsoft' "$name $(Get-Value $os 'DisplayVersion')".Trim() "$prefix.$build.$(Get-Value $os 'UBR')"))

# Installed programs: 64-bit, 32-bit and current user
$paths = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
         'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
         'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
foreach ($entry in Get-ItemProperty -Path $paths -ErrorAction SilentlyContinue) {
    $product = Get-Value $entry 'DisplayName'
    if (-not $product -or (Get-Value $entry 'ParentKeyName')) { continue }     # skip updates of other programs
    $rows.Add((New-Row (Get-Value $entry 'Publisher') $product (Get-Value $entry 'DisplayVersion')))
}

$null = New-Item -ItemType Directory -Path $OutputFolder -Force
$file = Join-Path $OutputFolder "$env:COMPUTERNAME.csv"
$rows | Sort-Object product, version -Unique | Export-Csv -Path $file -NoTypeInformation -Encoding UTF8
Write-Output "$($rows.Count) products written to $file"
