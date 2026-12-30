# etw-cost-remove.ps1
#
# Takes the etw-cost harness back off the endpoint: the built exe, the extracted
# source, the Go module and build caches it was given, and any ETW session it
# may have left registered. Reports what it found BEFORE removing it, so the run
# can be read as evidence of the state it left behind rather than as a promise.
#
# The agent's nine EDR-Agent-* sessions are never touched, and the agent body
# was never modified by this measurement (no .manual-change was written).
#
# Send with deploy/scripts/ssm-run-ps.sh <instance-id> <this file> 420.
# ASCII only. Report comes back base64.
$ErrorActionPreference = 'Continue'

$Root   = 'C:\edr-etwcost'
$InRoot = 'C:\Temp\edr-etwcost-inroot'
$Prefix = 'EDR-EtwCost-'

$report = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $report.Add($s) | Out-Null }

Say ("etw-cost-remove host={0} utc={1}" -f $env:COMPUTERNAME, (Get-Date).ToUniversalTime().ToString('o'))

# ---- what is there now ----------------------------------------------------
foreach ($d in @($Root, $InRoot)) {
  if (Test-Path -LiteralPath $d) {
    $m = Get-ChildItem -LiteralPath $d -Recurse -File -ErrorAction SilentlyContinue |
         Measure-Object -Property Length -Sum
    Say ("found {0}: {1} files, {2} MB" -f $d, $m.Count, [math]::Round($m.Sum / 1MB, 1))
  } else { Say ("absent {0}" -f $d) }
}
$found = @()
foreach ($l in (& logman.exe query -ets 2>&1)) {
  $t = "$l".Trim()
  if ($t -like "$Prefix*") { $found += ($t -split '\s+')[0] }
}
Say ("etwcost_sessions_found={0} {1}" -f $found.Count, ($found -join ','))
# Any etw-cost process still running would hold its session open; name it before
# killing it, so an abandoned run is visible in the record and not just gone.
$procs = Get-Process -Name 'etw-cost' -ErrorAction SilentlyContinue
Say ("etwcost_processes_found={0}" -f @($procs).Count)

# ---- remove -------------------------------------------------------------
foreach ($p in $procs) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
foreach ($n in $found) {
  & logman.exe stop $n -ets 2>&1 | Out-Null
  & logman.exe delete $n -ets 2>&1 | Out-Null
}
foreach ($d in @($Root, $InRoot)) {
  Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue
}

# ---- and say what is left -----------------------------------------------
Say ""
foreach ($d in @($Root, $InRoot)) {
  Say ("{0} gone={1}" -f $d, (-not (Test-Path -LiteralPath $d)))
}
$left = (& logman.exe query -ets 2>&1 | Select-String -SimpleMatch $Prefix).Count
Say ("etwcost_sessions_left={0} (expected 0)" -f $left)
Say ("agent_etw_sessions={0} (expected 9)" -f `
     (& logman.exe query -ets 2>&1 | Select-String -SimpleMatch 'EDR-Agent-').Count)
$ap = Get-Process -Name 'edr-agent' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($null -eq $ap) { Say "[!] edr-agent is NOT running" }
else {
  Say ("agent pid={0} start={1} sha256={2}" -f $ap.Id,
       $ap.StartTime.ToUniversalTime().ToString('o'),
       (Get-FileHash -LiteralPath $ap.Path -Algorithm SHA256).Hash.ToLower())
}
# * Both must be False, but do NOT say "the body was never swapped" here: this
# script also runs after a swap that agent-swap-out.ps1 has undone, and claiming
# nothing was ever swapped would be false in exactly the case where the reader
# most needs the truth. What these two lines assert is narrower and checkable:
# no marker is left behind, and no update is left staged.
foreach ($m in @('C:\Program Files\EDR Agent\.manual-change',
                 'C:\Program Files\EDR Agent\.update-pending')) {
  Say ("{0} present={1} (both must be False: no marker left, no update left staged)" -f $m, (Test-Path -LiteralPath $m))
}
try { Say ("free_C_gb={0}" -f [math]::Round((Get-PSDrive -Name C).Free / 1GB, 1)) } catch { }

$text = ($report -join "`n")
Write-Output ("REPORT_B64:" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text)))
exit 0
