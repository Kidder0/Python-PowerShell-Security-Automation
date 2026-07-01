<#
.SYNOPSIS
Audits sanitized user account CSV data for common identity hygiene issues.
#>

param(
    [string]$InputPath = (Join-Path $PSScriptRoot "..\data\sample_user_accounts.csv"),
    [string]$OutputPath = (Join-Path $PSScriptRoot "..\outputs\sample_user_account_audit.csv"),
    [datetime]$ReferenceDate = "2026-07-01",
    [int]$StaleAccountDays = 90,
    [int]$PasswordAgeDays = 120
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function ConvertTo-LabBoolean {
    param([string]$Value)

    if ([string]::IsNullOrWhiteSpace($Value)) {
        return $null
    }

    return $Value.Trim().ToLowerInvariant() -in @("true", "yes", "1")
}

if (-not (Test-Path -LiteralPath $InputPath)) {
    throw "Input file not found: $InputPath"
}

$accounts = Import-Csv -LiteralPath $InputPath
$findings = [System.Collections.Generic.List[object]]::new()

foreach ($account in $accounts) {
    $enabled = ConvertTo-LabBoolean -Value $account.Enabled
    $privileged = ConvertTo-LabBoolean -Value $account.Privileged
    $mfaEnabled = ConvertTo-LabBoolean -Value $account.MFAEnabled
    $lastLogon = [datetime]$account.LastLogon
    $passwordLastSet = [datetime]$account.PasswordLastSet
    $daysSinceLogon = [int]($ReferenceDate - $lastLogon).TotalDays
    $passwordAge = [int]($ReferenceDate - $passwordLastSet).TotalDays

    if ($enabled -eq $false) {
        $findings.Add([pscustomobject]@{
            Account = $account.Account
            FindingType = "DisabledAccount"
            Severity = "Low"
            Details = "Account is disabled; confirm it is expected and remove stale access paths."
        })
    }

    if ($enabled -eq $true -and $daysSinceLogon -ge $StaleAccountDays) {
        $findings.Add([pscustomobject]@{
            Account = $account.Account
            FindingType = "StaleEnabledAccount"
            Severity = "Medium"
            Details = "Enabled account has not logged in for $daysSinceLogon days."
        })
    }

    if ($null -eq $mfaEnabled) {
        $findings.Add([pscustomobject]@{
            Account = $account.Account
            FindingType = "MissingMFAField"
            Severity = "Medium"
            Details = "MFA field is blank in the sample account inventory."
        })
    } elseif ($mfaEnabled -eq $false -and $enabled -eq $true) {
        $findings.Add([pscustomobject]@{
            Account = $account.Account
            FindingType = "MFAFalse"
            Severity = "High"
            Details = "Enabled account is marked as not using MFA."
        })
    }

    if ($privileged -eq $true) {
        $findings.Add([pscustomobject]@{
            Account = $account.Account
            FindingType = "PrivilegedUser"
            Severity = "Medium"
            Details = "Privileged user should be reviewed for least privilege and recent activity."
        })
    }

    if ($passwordAge -ge $PasswordAgeDays) {
        $findings.Add([pscustomobject]@{
            Account = $account.Account
            FindingType = "PasswordAgeIssue"
            Severity = "Medium"
            Details = "Password was last set $passwordAge days before the lab reference date."
        })
    }
}

$outputDirectory = Split-Path -Parent $OutputPath
if ($outputDirectory) {
    New-Item -ItemType Directory -Force -Path $outputDirectory | Out-Null
}

$findings | Export-Csv -LiteralPath $OutputPath -NoTypeInformation
Write-Host "Exported $($findings.Count) account audit finding(s) to $OutputPath"
