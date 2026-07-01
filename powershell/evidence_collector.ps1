<#
.SYNOPSIS
Collects basic host evidence in a safe, lab-friendly way.

.DESCRIPTION
The script only reads local system information and writes files under outputs/evidence.
It does not modify accounts, services, firewall rules, registry settings, or logs.
#>

param(
    [string]$OutputRoot = (Join-Path $PSScriptRoot "..\outputs\evidence")
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force -Path $OutputRoot | Out-Null

$summaryPath = Join-Path $OutputRoot "system_summary.txt"
$processPath = Join-Path $OutputRoot "running_processes.csv"
$networkCsvPath = Join-Path $OutputRoot "network_connections.csv"
$networkTextPath = Join-Path $OutputRoot "network_connections.txt"
$eventSummaryPath = Join-Path $OutputRoot "recent_event_summary.csv"
$eventSummaryTextPath = Join-Path $OutputRoot "recent_event_summary.txt"

try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $osSummary = "$($os.Caption) $($os.Version) build $($os.BuildNumber)"
} catch {
    $osSummary = "OS details unavailable: $($_.Exception.Message)"
}

@(
    "CollectionTime: $(Get-Date -Format s)"
    "Hostname: $env:COMPUTERNAME"
    "CurrentUser: $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)"
    "OSVersion: $osSummary"
    "PowerShellVersion: $($PSVersionTable.PSVersion)"
    "SafetyNote: Lab evidence collection only; no destructive actions performed."
) | Out-File -LiteralPath $summaryPath -Encoding utf8

Get-Process |
    Sort-Object ProcessName |
    Select-Object ProcessName, Id, CPU, StartTime -ErrorAction SilentlyContinue |
    Export-Csv -LiteralPath $processPath -NoTypeInformation

if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
    Get-NetTCPConnection |
        Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess |
        Export-Csv -LiteralPath $networkCsvPath -NoTypeInformation
} else {
    netstat -ano | Out-File -LiteralPath $networkTextPath -Encoding utf8
}

try {
    Get-WinEvent -LogName Security -MaxEvents 100 |
        Group-Object Id, ProviderName |
        ForEach-Object {
            $sample = $_.Group | Select-Object -First 1
            [pscustomobject]@{
                EventID = $sample.Id
                ProviderName = $sample.ProviderName
                Count = $_.Count
                NewestTime = ($_.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1).TimeCreated
            }
        } |
        Sort-Object Count -Descending |
        Export-Csv -LiteralPath $eventSummaryPath -NoTypeInformation
} catch {
    "Recent event summary unavailable: $($_.Exception.Message)" | Out-File -LiteralPath $eventSummaryTextPath -Encoding utf8
}

Write-Host "Evidence collection complete. Output directory: $OutputRoot"
