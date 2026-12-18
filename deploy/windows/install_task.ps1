<#
.SYNOPSIS
    Install (or remove) the ProxyGateway logon scheduled task.

.DESCRIPTION
    Registers scheduled task "ProxyGateway" to run the Proxy Gateway agent at
    user logon with highest privileges, without a UAC prompt:

      * Trigger         : AtLogOn of the current user
      * Principal       : Interactive, RunLevel Highest
      * Action          : <ExePath> <Arguments>, working dir = ExePath folder
      * Settings        : RestartCount 3, RestartInterval 1 minute,
                          ExecutionTimeLimit 0 (no limit),
                          MultipleInstances IgnoreNew, start on battery
      * Idempotent      : Register-ScheduledTask -Force replaces any prior task

    ELEVATION: creating or removing a task that uses RunLevel Highest requires
    an ELEVATED PowerShell (right-click PowerShell -> Run as administrator).
    Run this script once from an elevated prompt after installing the app.
    Later logons start the task elevated automatically with no UAC prompt.

    This script is idempotent and ASCII-only. Use -WhatIf to echo what would
    be registered without touching Task Scheduler.

.PARAMETER ExePath
    Path to the app executable. Defaults to <repo>\dist\proxy-agent.exe
    (resolved relative to this script at deploy\windows).

.PARAMETER Arguments
    Command-line arguments passed to the executable. Default is empty.
    Can also be supplied as -Args.

.PARAMETER User
    Account for the logon trigger and task principal.
    Defaults to DOMAIN\USERNAME of the current user.

.PARAMETER Uninstall
    Remove the ProxyGateway task if it exists (no-op when absent).

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File deploy\windows\install_task.ps1

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File deploy\windows\install_task.ps1 -ExePath "C:\Program Files\Proxy Gateway\proxy-agent.exe" -WhatIf

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File deploy\windows\install_task.ps1 -Uninstall
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$ExePath = "",
    [Alias('Args')]
    [string]$Arguments = "",
    [string]$User = "",
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$TaskName = 'ProxyGateway'
$RestartCount = 3
$RestartIntervalMinutes = 1

function Test-IsElevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if ($Uninstall) {
    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($null -eq $existing) {
        Write-Host "Task '$TaskName' is not installed; nothing to remove."
        exit 0
    }
    if (-not (Test-IsElevated) -and -not $WhatIfPreference) {
        Write-Error "Removing '$TaskName' requires an elevated PowerShell (Run as administrator)."
        exit 1
    }
    if ($PSCmdlet.ShouldProcess($TaskName, 'Unregister scheduled task')) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "Removed scheduled task '$TaskName'."
    }
    exit 0
}

if ([string]::IsNullOrWhiteSpace($ExePath)) {
    $repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
    $ExePath = Join-Path $repoRoot 'dist\proxy-agent.exe'
}

if ([string]::IsNullOrWhiteSpace($User)) {
    if ([string]::IsNullOrWhiteSpace($env:USERDOMAIN)) {
        $User = $env:USERNAME
    } else {
        $User = "$env:USERDOMAIN\$env:USERNAME"
    }
}

$resolvedExe = $null
try {
    $resolvedExe = (Resolve-Path -LiteralPath $ExePath -ErrorAction Stop).Path
} catch {
    $resolvedExe = [System.IO.Path]::GetFullPath($ExePath)
}

if (-not (Test-Path -LiteralPath $resolvedExe -PathType Leaf)) {
    Write-Warning "Executable not found at '$resolvedExe'. Registering anyway so the task is ready once the app is built there."
}

$workDir = Split-Path -Parent $resolvedExe

if (-not (Test-IsElevated) -and -not $WhatIfPreference) {
    Write-Error "Registering a RunLevel Highest task requires an elevated PowerShell (Run as administrator)."
    exit 1
}

# New-ScheduledTaskAction rejects an empty -Argument (ValidateNotNullOrEmpty),
# so only pass it when arguments were supplied.
$actionParams = @{ Execute = $resolvedExe; WorkingDirectory = $workDir }
if (-not [string]::IsNullOrEmpty($Arguments)) {
    $actionParams['Argument'] = $Arguments
}
$action = New-ScheduledTaskAction @actionParams
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $User
$settings = New-ScheduledTaskSettingsSet `
    -RestartCount $RestartCount `
    -RestartInterval (New-TimeSpan -Minutes $RestartIntervalMinutes) `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -MultipleInstances IgnoreNew `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable
$principal = New-ScheduledTaskPrincipal -UserId $User -LogonType Interactive -RunLevel Highest

$description = "Proxy Gateway agent: Execute='$resolvedExe' Arguments='$Arguments' WorkingDirectory='$workDir' Trigger=AtLogOn($User) RunLevel=Highest RestartCount=$RestartCount RestartInterval=${RestartIntervalMinutes}m ExecutionTimeLimit=0 MultipleInstances=IgnoreNew"

if ($PSCmdlet.ShouldProcess($TaskName, "Register scheduled task ($description)")) {
    Register-ScheduledTask `
        -TaskName $TaskName `
        -Action $action `
        -Trigger $trigger `
        -Settings $settings `
        -Principal $principal `
        -Description 'Proxy Gateway auto-start at logon (highest privileges)' `
        -Force | Out-Null
    Write-Host "Registered scheduled task '$TaskName' -> '$resolvedExe' $Arguments"
    Write-Host "Trigger: AtLogOn $User; RunLevel Highest; working dir '$workDir'."
}
