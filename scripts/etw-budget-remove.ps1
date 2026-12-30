# etw-budget-remove.ps1
#
# Tears down what etw-budget-measure.ps1 put on the endpoint and PROVES it is
# gone: the sessions, the harness process, the churn, the build tree.
#
# Takes the rows with it, so run scripts/etw-budget-collect.ps1 first -- and keep
# what it printed. There is no copy anywhere else.
#
# The order matters. Kill the harness and the generator FIRST, then sweep the
# sessions: a session whose consumer is still alive can be recreated a moment
# after the sweep. Then re-query and say what is left, because a sweep that was
# refused and a sweep that found nothing print the same thing otherwise.
#
# EDR-Agent-* is never touched. Their count is reported before and after.
param(
  [string] $Root = 'C:\edr-budget',
  [switch] $KeepRows
)

$ErrorActionPreference = 'Continue'
$Prefixes = @('EDR-Budget-', 'EDR-EtwCost-', 'EDR-Prio-')

$report = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $report.Add($s) | Out-Null }
function Emit {
  Write-Output ("REPORT_B64:" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($report -join "`n"))))
}

Say ("etw-budget-remove host={0} utc={1} root={2} keep_rows={3}" -f `
     $env:COMPUTERNAME, (Get-Date).ToUniversalTime().ToString('o'), $Root, [bool]$KeepRows)
Say ("agent_etw_sessions_before={0}" -f `
     @((& logman.exe query -ets 2>&1) | Select-String -SimpleMatch 'EDR-Agent-').Count)

# ---- the last rows, so this call is not the one that loses them ----------
$tsv = Join-Path $Root 'phases.tsv'
if (Test-Path -LiteralPath $tsv) {
  Say ""
  Say "--- phases.tsv, last 8 lines VERBATIM (printed BEFORE anything is deleted) ---"
  foreach ($l in @(Get-Content -LiteralPath $tsv -Tail 8 -Encoding UTF8)) { Say $l }
  Say ""
}

# ---- processes first -----------------------------------------------------
$killed = 0
foreach ($p in @(Get-Process -Name 'etw-cost' -ErrorAction SilentlyContinue)) {
  try { Stop-Process -Id $p.Id -Force -ErrorAction Stop; $killed = $killed + 1 }
  catch { Say ("[!] could not stop pid {0}: {1}" -f $p.Id, $_.Exception.Message) }
}
Say ("harness_processes_stopped={0}" -f $killed)
Start-Sleep -Seconds 2

# ---- then the sessions ---------------------------------------------------
$swept = @()
foreach ($l in (& logman.exe query -ets 2>&1)) {
  $t = "$l".Trim()
  foreach ($pfx in $Prefixes) {
    if ($t -like ($pfx + '*')) { $swept += ($t -split '\s+')[0] }
  }
}
foreach ($n in $swept) {
  $o1 = & logman.exe stop $n -ets 2>&1
  $rc1 = $LASTEXITCODE
  $o2 = & logman.exe delete $n -ets 2>&1
  $rc2 = $LASTEXITCODE
  Say ("swept {0} stop_rc={1} delete_rc={2}" -f $n, $rc1, $rc2)
  if ($rc2 -ne 0) { Say ("  stop: " + (($o1 -join ' ') -replace '\s+', ' ').Trim()) }
  if ($rc2 -ne 0) { Say ("  delete: " + (($o2 -join ' ') -replace '\s+', ' ').Trim()) }
}
Say ("sessions_swept={0}" -f $swept.Count)

# ---- then the files ------------------------------------------------------
if (Test-Path -LiteralPath $Root) {
  $sum = (Get-ChildItem -LiteralPath $Root -Recurse -Force -File -ErrorAction SilentlyContinue |
          Measure-Object -Property Length -Sum)
  Say ("root_before: files={0} mb={1:N1}" -f $sum.Count, ($sum.Sum / 1MB))
  if ($KeepRows) {
    foreach ($d in @('churn', 'etl', 'gopath', 'gocache', 'src')) {
      $p = Join-Path $Root $d
      if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue }
    }
    Say "removed: churn, etl, gopath, gocache, src (rows and win-*.json kept)"
  } else {
    Remove-Item -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue
  }
} else {
  Say "root_before: absent"
}

# ---- and say what is actually left --------------------------------------
Say ""
$q = & logman.exe query -ets 2>&1
$left = 0
foreach ($pfx in $Prefixes) { $left = $left + @($q | Select-String -SimpleMatch $pfx).Count }
Say ("leftover_harness_sessions={0} (expect 0)" -f $left)
if ($left -gt 0) {
  foreach ($l in $q) {
    $t = "$l".Trim()
    foreach ($pfx in $Prefixes) { if ($t -like ($pfx + '*')) { Say ("  STILL REGISTERED: " + $t) } }
  }
}
Say ("agent_etw_sessions_after={0} (expect 9)" -f @($q | Select-String -SimpleMatch 'EDR-Agent-').Count)
Say ("root_present={0} (expect False unless -KeepRows)" -f (Test-Path -LiteralPath $Root))
Say ("harness_processes_left={0} (expect 0)" -f @(Get-Process -Name 'etw-cost' -ErrorAction SilentlyContinue).Count)
Say ("manual_change_present={0} (expect False -- the agent body was never touched)" -f `
     (Test-Path -LiteralPath 'C:\Program Files\EDR Agent\.manual-change'))
Say ("free_C_gb={0}" -f [math]::Round((Get-PSDrive -Name C).Free / 1GB, 1))

Emit
exit 0
