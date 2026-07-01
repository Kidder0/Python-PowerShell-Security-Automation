<#
.SYNOPSIS
Analyzes sanitized Windows Security event CSV data for suspicious login patterns.

.DESCRIPTION
This script is lab-friendly and reads sample CSV data by default. It flags repeated
failed logins, unusual account names, and successful logins after multiple failures.
#>

param(
    [string]$InputPath = (Join-Path $PSScriptRoot "..\data\sample_windows_events.csv"),
    [string]$OutputPath = (Join-Path $PSScriptRoot "..\outputs\sample_windows_login_findings.csv"),
    [int]$FailureThreshold = 3,
    [int]$WindowMinutes = 30
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $InputPath)) {
    throw "Input file not found: $InputPath"
}

$events = Import-Csv -LiteralPath $InputPath | ForEach-Object {
    $_ | Add-Member -NotePropertyName ParsedTimestamp -NotePropertyValue ([datetime]$_.Timestamp) -PassThru
}

$findings = [System.Collections.Generic.List[object]]::new()
$failures = @($events | Where-Object { $_.EventID -eq "4625" })
$successes = @($events | Where-Object { $_.EventID -eq "4624" })
$unusualAccountPattern = "^(admin|administrator|root|oracle|svc-|guest|test)"

$failures | Group-Object -Property Account, SourceIP | ForEach-Object {
    if ($_.Count -ge $FailureThreshold) {
        $ordered = @($_.Group | Sort-Object ParsedTimestamp)
        $findings.Add([pscustomobject]@{
            FindingType = "RepeatedFailedLogins"
            Timestamp = $ordered[0].ParsedTimestamp.ToString("s")
            Account = $ordered[0].Account
            SourceIP = $ordered[0].SourceIP
            EventCount = $_.Count
            Severity = "High"
            Details = "$($_.Count) failed login events for account $($ordered[0].Account) from $($ordered[0].SourceIP)."
        })
    }
}

$failures | Where-Object { $_.Account -match $unusualAccountPattern } | Group-Object -Property Account, SourceIP | ForEach-Object {
    $ordered = @($_.Group | Sort-Object ParsedTimestamp)
    $findings.Add([pscustomobject]@{
        FindingType = "UnusualAccountTargeted"
        Timestamp = $ordered[0].ParsedTimestamp.ToString("s")
        Account = $ordered[0].Account
        SourceIP = $ordered[0].SourceIP
        EventCount = $_.Count
        Severity = "Medium"
        Details = "Failed login activity targeted an unusual or sensitive account name."
    })
}

foreach ($success in $successes) {
    $windowStart = $success.ParsedTimestamp.AddMinutes(-1 * $WindowMinutes)
    $recentFailures = @(
        $failures | Where-Object {
            $_.Account -eq $success.Account -and
            $_.SourceIP -eq $success.SourceIP -and
            $_.ParsedTimestamp -ge $windowStart -and
            $_.ParsedTimestamp -le $success.ParsedTimestamp
        }
    )

    if ($recentFailures.Count -ge $FailureThreshold) {
        $findings.Add([pscustomobject]@{
            FindingType = "SuccessAfterFailures"
            Timestamp = $success.ParsedTimestamp.ToString("s")
            Account = $success.Account
            SourceIP = $success.SourceIP
            EventCount = $recentFailures.Count + 1
            Severity = "Critical"
            Details = "Successful login occurred after $($recentFailures.Count) failures within $WindowMinutes minutes."
        })
    }
}

$outputDirectory = Split-Path -Parent $OutputPath
if ($outputDirectory) {
    New-Item -ItemType Directory -Force -Path $outputDirectory | Out-Null
}

$findings | Sort-Object Timestamp, FindingType | Export-Csv -LiteralPath $OutputPath -NoTypeInformation
Write-Host "Exported $($findings.Count) suspicious login finding(s) to $OutputPath"
