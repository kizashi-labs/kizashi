#Requires -Version 5.1
<#
.SYNOPSIS
  Enable PowerShell Module Logging (event 4103) on a VERIFY endpoint.

.DESCRIPTION
  Writes the machine-wide Group Policy key that makes PowerShell emit 4103:

      HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging
        EnableModuleLogging = 1 (DWORD)
        ModuleNames\*       = "*"

  WHY THIS IS NOT A FLAG ON deploy/install/install.ps1
  ----------------------------------------------------
  This is a machine-wide policy for every PowerShell on the host, not an agent
  setting. Changing a customer endpoint's logging policy from our installer is
  overreach, so it lives here instead: a separate script you have to run on
  purpose, on a box you own.

  WHY IT MATTERS
  --------------
  Without this key, the agent's ps_module sensor has almost no input. The 4103
  channel only carries events for modules that opt into logging themselves, so
  33 SigmaHQ ps_module rules sit on an empty input and cannot fire -- including
  the sev 9 rule "Bad Opsec Powershell Code Artifacts" (8d31a8ce). That is a
  configuration gap on the Windows side, not a broken sensor: the agent's
  collector is on by default (etwSensorsEnabled, see
  agent/internal/platform/windows/psmodule_etw.go).

  Measured 2026-11-30: with the key set, that rule fired end to end for the
  first time. Measured 2026-12-08 on ENDPOINT-01: 2,203 events of 4103 in 24 hours.

  WHY IT REFUSES THE MEASUREMENT HOST
  -----------------------------------
  The detection-rate numbers are taken on ONE host (see section 3.1.1 of the
  ATT&CK detection-rate plan under docs/ -- 'ls docs/ATT&CK*.md'; its name is in
  Japanese, and THIS FILE MUST STAY ASCII, see the note at the bottom).
  Turning a sensor's input on
  there moves the numbers, so runs before and after would not be comparable.
  That rule was prose only; this script makes it a refusal. Pass -Force if you
  have decided to change the measurement surface on purpose -- and then say so
  in the measurement plan, because every earlier number was taken without it.

.PARAMETER MeasurementHosts
  Hostnames this script refuses to touch. The default is the host that section
  3.1.1 of the ATT&CK detection-rate plan ('ls docs/ATT&CK*.md') names as
  measurement-only.

.PARAMETER Force
  Write the key even on a measurement host.

.PARAMETER Revert
  Remove the key instead of writing it.

.EXAMPLE
  # From the operator side (ASCII only -- the AWS CLI decodes the paramfile as cp932):
  SSM_COMMENT="<session> enable 4103 on ENDPOINT-01" \
    deploy/scripts/ssm-run-ps.sh i-0123456789abcdef2 \
      deploy/scripts/enable-psmodule-logging.ps1 300
#>
param(
    [string[]]$MeasurementHosts = @('WIN-ENDPOINT-02'),
    [switch]$Force,
    [switch]$Revert
)

$ErrorActionPreference = 'Stop'

$key    = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
$names  = Join-Path $key 'ModuleNames'
$me     = $env:COMPUTERNAME

Write-Output ("host = " + $me)

if (-not $Force -and ($MeasurementHosts -contains $me)) {
    Write-Output ''
    Write-Output ('REFUSED: ' + $me + ' is a measurement-only host.')
    Write-Output 'Enabling 4103 here changes the sensor surface, so numbers taken'
    Write-Output 'before and after are not comparable. See section 3.1.1 of the'
    Write-Output 'ATT&CK detection-rate plan (ls docs/ATT&CK*.md). Pass -Force if'
    Write-Output 'that is intended, and record it in the measurement plan.'
    exit 3
}

# Report what is there now, so a no-op run still tells you the state.
$before = 'absent'
if (Test-Path $key) {
    $v = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
    $before = 'EnableModuleLogging=' + $v.EnableModuleLogging
}
Write-Output ('before: ' + $before)

if ($Revert) {
    if (Test-Path $key) {
        Remove-Item -Path $key -Recurse -Force
        Write-Output 'removed the ModuleLogging policy key'
    } else {
        Write-Output 'nothing to remove'
    }
} else {
    # Idempotent: New-Item -Force on an existing key keeps it.
    New-Item -Path $key   -Force | Out-Null
    New-Item -Path $names -Force | Out-Null
    New-ItemProperty -Path $key   -Name 'EnableModuleLogging' -Value 1   -PropertyType DWord  -Force | Out-Null
    New-ItemProperty -Path $names -Name '*'                   -Value '*' -PropertyType String -Force | Out-Null
    Write-Output 'wrote EnableModuleLogging=1 and ModuleNames\* = *'
}

# Read it back. **Do not report success from the write alone** -- a policy that
# did not land looks the same as one that did until something reads 4103.
Write-Output ''
Write-Output 'after:'
if (Test-Path $key) {
    $v = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
    Write-Output ('  EnableModuleLogging = ' + $v.EnableModuleLogging)
    if (Test-Path $names) {
        Get-Item $names | Select-Object -ExpandProperty Property | ForEach-Object {
            Write-Output ('  ModuleNames: ' + $_ + ' = ' + (Get-ItemProperty -Path $names -Name $_).$_)
        }
    } else {
        Write-Output '  ModuleNames: (absent)'
    }
} else {
    Write-Output '  policy key: absent'
}

# New PowerShell processes pick the policy up; running ones do not. Say so --
# otherwise "no 4103 yet" reads as "it did not work".
Write-Output ''
Write-Output 'Note: only PowerShell processes started after this change emit 4103.'
Write-Output 'Check with:'
Write-Output '  Get-WinEvent -FilterHashtable @{LogName=''Microsoft-Windows-PowerShell/Operational''; Id=4103; StartTime=(Get-Date).AddMinutes(-10)}'

# ===========================================================================
# ASCII ONLY -- do not put non-ASCII in this file, comments included.
#
# deploy/scripts/ssm-run-ps.sh checks the WHOLE file before sending and exits 2,
# because the AWS CLI decodes the request paramfile as cp932. A Japanese
# document name in a comment is enough to make the documented invocation above
# impossible to run. That happened on 2026-12-08: this script named
# 'docs/ATT&CK<...>.md' in three comments, so ssm-run-ps.sh refused it.
#
# scripts/check_ps1_ascii.py keeps this true for every .ps1 under deploy/.
# ===========================================================================
