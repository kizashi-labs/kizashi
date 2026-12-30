# probe-filename-cost-remove.ps1
#
# Take down the sampler installed by probe-filename-cost-install.ps1 and prove the
# endpoint is back to how it was: no scheduled task, no EDR-FNCost-* ETW session
# registered with the OS, no working directory left. The results files are read
# back one last time before the directory goes, so nothing measured is thrown away
# by tidying up.
#
# An ETW session that outlives its process stays registered and silently breaks
# the next start, so the session sweep here is the point of the script, not a
# nicety. The agent's own nine sessions (EDR-Agent-*) are never touched.
#
# Send with: deploy/scripts/ssm-run-ps.sh <instance-id> scripts/probe-filename-cost-remove.ps1
# ASCII only. Report comes back base64.

$ErrorActionPreference = 'Continue'

$Root     = 'C:\ProgramData\edr-fncost'
$TaskName = 'EDR-FilenameCost-Sampler'
$Prefix   = 'EDR-FNCost-'

$report = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $report.Add($s) | Out-Null }

Say "probe-filename-cost-remove"
Say ("host={0} utc={1}" -f $env:COMPUTERNAME, (Get-Date).ToUniversalTime().ToString('o'))

$del = & schtasks.exe /delete /tn $TaskName /f 2>&1
Say ("schtasks delete: exit={0} {1}" -f $LASTEXITCODE, (($del | Where-Object { "$_" -match '\S' }) -join ' / '))

# Give a window that is mid-flight a moment to finish on its own before the
# session is yanked out from under it; a half-written row is easier to read than
# a truncated ETL.
$lock = Join-Path $Root 'lock.txt'
for ($i = 0; $i -lt 18; $i++) {
  if (-not (Test-Path -LiteralPath $lock)) { break }
  Start-Sleep -Seconds 10
}
Say ("waited_for_in_flight_window={0} lock_still_there={1}" -f $i, (Test-Path -LiteralPath $lock))

$names = @()
foreach ($l in (& logman.exe query -ets 2>&1)) {
  $t = "$l".Trim()
  if ($t -like "$Prefix*") { $names += ($t -split '\s+')[0] }
}
foreach ($n in $names) {
  & logman.exe stop $n -ets 2>&1 | Out-Null
  & logman.exe delete $n -ets 2>&1 | Out-Null
  Say ("stopped+deleted {0}" -f $n)
}
Say ("sessions_swept={0}" -f $names.Count)

$win = Join-Path $Root 'windows.tsv'
if (Test-Path -LiteralPath $win) {
  $n = @(Get-Content -LiteralPath $win -Encoding UTF8).Count - 1
  Say ("windows.tsv had {0} rows; last 3:" -f $n)
  foreach ($l in (Get-Content -LiteralPath $win -Tail 3 -Encoding UTF8)) { Say ("  " + "$l".TrimEnd()) }
}

Remove-Item -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue
Say ("root_removed={0}" -f (-not (Test-Path -LiteralPath $Root)))

$left = & logman.exe query -ets 2>&1 | Select-String -SimpleMatch $Prefix
if ($left) {
  Say "[!!] FNCost SESSIONS STILL REGISTERED AFTER REMOVAL:"
  foreach ($l in $left) { Say ("     " + $l.ToString().Trim()) }
} else { Say "final: no EDR-FNCost-* session in logman query -ets" }
$q = & schtasks.exe /query /tn $TaskName /fo LIST 2>&1
Say ("final: sampler_task_present={0}" -f ($LASTEXITCODE -eq 0))
Say ("agent_etw_sessions_still_running={0}" -f (& logman.exe query -ets 2>&1 | Select-String -SimpleMatch 'EDR-Agent-').Count)

$text = ($report -join "`n")
Write-Output ("REPORT_B64:" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text)))
exit 0
