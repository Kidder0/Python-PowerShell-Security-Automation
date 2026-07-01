<#
.SYNOPSIS
Summarizes sanitized Windows Security event exports by event ID, account, and source IP.
#>

param(
    [string]$InputPath = (Join-Path $PSScriptRoot "..\data\sample_windows_events.csv"),
    [string]$OutputPath = (Join-Path $PSScriptRoot "..\outputs\sample_windows_event_summary.csv")
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $InputPath)) {
    throw "Input file not found: $InputPath"
}

$events = Import-Csv -LiteralPath $InputPath | ForEach-Object {
    $_ | Add-Member -NotePropertyName ParsedTimestamp -NotePropertyValue ([datetime]$_.Timestamp) -PassThru
}

$summary = [System.Collections.Generic.List[object]]::new()

foreach ($groupSpec in @("EventID", "Account", "SourceIP")) {
    $events |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_.$groupSpec) } |
        Group-Object -Property $groupSpec |
        ForEach-Object {
            $ordered = @($_.Group | Sort-Object ParsedTimestamp)
            $summary.Add([pscustomobject]@{
                SummaryType = $groupSpec
                Key = $_.Name
                Count = $_.Count
                FirstSeen = $ordered[0].ParsedTimestamp.ToString("s")
                LastSeen = $ordered[-1].ParsedTimestamp.ToString("s")
            })
        }
}

$outputDirectory = Split-Path -Parent $OutputPath
if ($outputDirectory) {
    New-Item -ItemType Directory -Force -Path $outputDirectory | Out-Null
}

$summary | Sort-Object SummaryType, Key | Export-Csv -LiteralPath $OutputPath -NoTypeInformation
Write-Host "Exported Windows event summary to $OutputPath"
