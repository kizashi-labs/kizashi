# etw-cost-compare-keys.ps1
#
# Does the key event 11 carries match the key the agent looks up and fails to
# find? That one equality is what order 7's value rests on, and section 15 did not
# establish it.
#
# What section 15 did establish: event 11 reaches the op shelf with an NT device path
# (15-7, op_out_root = 0 under in-root churn). What it did NOT: that the path is
# the SAME string the agent's ReadDirectoryChangesW side looks up when the move
# source disappears. 12-3's "one hit, one miss per cycle" is a statement about
# two keys matching; if they differ, adding the keyword fills the shelf with
# entries nobody draws, and the attribution rate does not move.
#
# The agent already prints the key it failed to find: noteFileOpMiss logs
# `lookup_key` (DOS->NT converted, lowercased). So this compares, for the SAME
# SSM-Agent surveyor cycle:
#
#   agent log   "lookup_key"           <- what the agent asked the shelf for
#   etw-cost    -dump 'surveyor' key=   <- what event 11 would have put there
#
# Byte-for-byte equality is the answer. Nothing is swapped: the agent body stays
# released, no .manual-change is written, and this only reads.
#
# Needs C:\edr-etwcost\etw-cost.exe (scripts/etw-cost-pack.sh).
# Send with deploy/scripts/ssm-run-ps.sh <instance-id> <this file> 600.
# ASCII only (AWS CLI decodes the paramfile as cp932). Report comes back base64.
$ErrorActionPreference = 'Continue'

$Root   = 'C:\edr-etwcost'
$Exe    = Join-Path $Root 'etw-cost.exe'
$Prefix = 'EDR-EtwCost-'
# The SSM-Agent surveyor cycle is once a minute (12-2), so a 150 s window sees
# about two whole cycles. Two is the minimum worth having: one cycle cannot tell
# a stable path shape from a coincidence.
$WinSec = 150
$Match  = 'surveyor'

$report = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $report.Add($s) | Out-Null }
function Emit {
  $text = ($report -join "`n")
  Write-Output ("REPORT_B64:" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text)))
}

Say ("etw-cost-compare-keys host={0} utc={1}" -f $env:COMPUTERNAME, (Get-Date).ToUniversalTime().ToString('o'))
if (-not (Test-Path -LiteralPath $Exe)) {
  Say ("[!] {0} is missing; run scripts/etw-cost-pack.sh first" -f $Exe)
  Emit
  exit 1
}
$ap = Get-Process -Name 'edr-agent' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($null -eq $ap) { Say '[!] edr-agent is not running; the agent side cannot be read' }
else {
  Say ("agent pid={0} start={1} sha256={2}" -f $ap.Id,
       $ap.StartTime.ToUniversalTime().ToString('o'),
       (Get-FileHash -LiteralPath $ap.Path -Algorithm SHA256).Hash.ToLower())
}
foreach ($m in @('C:\Program Files\EDR Agent\.manual-change')) {
  Say ("{0} present={1} (must be False: nothing was swapped)" -f $m, (Test-Path -LiteralPath $m))
}

# ---- the agent side: the keys it asked for and did not find ---------------
# Selected by the ASCII JSON key, never by the Japanese message text.
# ---- where is the log? ask the service, do not guess ----------------------
# The two Windows verify endpoints have DIFFERENT layouts (ENDPOINT-01 keeps the log
# under "C:\Program Files\EDR Agent\logs", ENDPOINT-02 under
# "C:\ProgramData\EDRAgent\logs"), so a hard-coded path makes this script report
# nothing on one of them -- a zero that means "did not look", not "nothing
# there". Measured 2026-11-18: this script read ENDPOINT-02 as empty for that reason.
# Same resolver as scripts/file-actor-ops-report.ps1.
function Resolve-AgentLog {
    try {
        $qc = & sc.exe qc EDRWatchdog 2>$null
        $line = $qc | Where-Object { $_ -match 'BINARY_PATH_NAME' } | Select-Object -First 1
        if ($line) {
            $v = ($line -split ':', 2)[1].Trim()
            # The value may be quoted and may carry arguments.
            if ($v -match '^"([^"]+)"') { $exe = $Matches[1] }
            else { $exe = ($v -split ' ')[0] }
            $dir = Split-Path -Parent $exe
            if ($dir) {
                # The exe directory is NOT always the log's parent: install.ps1
                # puts the exe in <root>\bin and the log in <root>\logs.
                $parent = Split-Path -Parent $dir
                $tries = @((Join-Path $dir 'logs\agent.log'))
                if ($parent) { $tries += (Join-Path $parent 'logs\agent.log') }
                foreach ($candidate in $tries) {
                    if (Test-Path -LiteralPath $candidate) { return $candidate }
                }
            }
        }
    } catch { }
    # Last resort: the layouts we ship. Return the one that exists so the caller
    # reports a real absence rather than the wrong endpoint's path.
    foreach ($candidate in @('C:\Program Files\EDR Agent\logs\agent.log',
                             'C:\ProgramData\EDRAgent\logs\agent.log')) {
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    return 'C:\Program Files\EDR Agent\logs\agent.log'
}
$log = Resolve-AgentLog
Say ("log = {0}" -f $log)
$agentKeys = @{}
if (-not (Test-Path -LiteralPath $log)) {
  Say ("[!] no log at {0}" -f $log)
} else {
  $lines = Get-Content -LiteralPath $log -Tail 6000 -Encoding UTF8 |
           Where-Object { $_ -match '"lookup_key"' -and $_ -match '"op"' }
  Say ""
  Say ("--- agent: op miss samples in the tail ({0} lines) ---" -f @($lines).Count)
  foreach ($l in @($lines | Select-Object -Last 6)) {
    $o = $null
    try { $o = $l | ConvertFrom-Json } catch { continue }
    $k = "" + $o.lookup_key
    Say ("  utc={0} op={1} gate={2} held={3}" -f $o.time, $o.op, $o.gate, $o.held)
    Say ("    lookup_key = {0}" -f $k)
    Say ("    dos_path   = {0}" -f $o.dos_path)
    Say ("    nt_converted={0}" -f $o.nt_converted)
    if ($k -ne '') { $agentKeys[$k.ToLower()] = $o.op }
  }
}

# ---- the ETW side: what event 11 (and 26 / 27) actually carry -------------
Say ""
Say ("--- etw-cost -dump '{0}' mask=0x1c90 for {1}s ---" -f $Match, $WinSec)
$stdout = Join-Path $Root 'cmp-keys.json'
$stderr = Join-Path $Root 'cmp-keys.dump'
$p = Start-Process -FilePath $Exe -PassThru -WindowStyle Hidden `
       -RedirectStandardOutput $stdout -RedirectStandardError $stderr `
       -ArgumentList @('-mask', '0x1c90', '-sec', "$WinSec", '-tag', 'cmp-keys',
                       '-route11', '-dump', $Match)
$p.WaitForExit(($WinSec + 120) * 1000) | Out-Null
if (-not $p.HasExited) {
  Say '[!] harness did not exit; killing it (its session is swept below)'
  Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
}

$etwKeys = @{}
if (Test-Path -LiteralPath $stderr) {
  $dump = Get-Content -LiteralPath $stderr -Encoding UTF8 | Where-Object { $_ -like 'DUMP*' }
  Say ("dump lines = {0}" -f @($dump).Count)
  foreach ($l in @($dump | Select-Object -First 40)) { Say ("  " + $l) }
  foreach ($l in $dump) {
    $f = @{}
    foreach ($kv in ("$l" -split "`t")) {
      $i = $kv.IndexOf('=')
      if ($i -gt 0) { $f[$kv.Substring(0, $i)] = $kv.Substring($i + 1) }
    }
    if ($f.ContainsKey('key') -and $f.ContainsKey('id')) {
      $etwKeys[$f['key']] = $f['id'] + '/pid' + $f['pid']
    }
  }
} else { Say ("[!] no dump output at " + $stderr) }

if (Test-Path -LiteralPath $stdout) {
  Say ""
  Say "--- harness window (stdout) ---"
  foreach ($l in (Get-Content -LiteralPath $stdout -Encoding UTF8)) {
    $t = "$l".TrimEnd()
    if ($t -match '"(tag|delivered|events_per_sec|by_event_id|op_candidates|op_in_root|op_out_root|dump_seen|dropped_event10|events_lost|rt_buffers_lost|left_registered|note)"') {
      Say ("  " + $t)
    }
  }
}

# ---- the comparison ------------------------------------------------------
# The agent's keys were sampled over the log tail, the ETW keys over this
# window, so the surveyor NUMBER will differ between the two. Compare the shape
# with the digits collapsed, and report an exact hit separately when one exists.
function Shape([string]$k) { return ($k -replace '\d+', '#') }
Say ""
Say "--- comparison ---"
Say ("agent keys (distinct) = {0}" -f $agentKeys.Count)
Say ("etw keys   (distinct) = {0}" -f $etwKeys.Count)
$agentShapes = @{}
foreach ($k in $agentKeys.Keys) { $agentShapes[(Shape $k)] = $k }
$etwShapes = @{}
foreach ($k in $etwKeys.Keys) { $etwShapes[(Shape $k)] = $k }
foreach ($sh in $agentShapes.Keys) {
  $hit = $etwShapes.ContainsKey($sh)
  Say ("  shape {0}" -f $sh)
  Say ("    agent example = {0}" -f $agentShapes[$sh])
  if ($hit) {
    Say ("    etw   example = {0}  (event {1})" -f $etwShapes[$sh], $etwKeys[$etwShapes[$sh]])
    Say "    => SHAPE MATCH: the key the agent asks for is a key ETW delivers"
  } else {
    Say "    => NO ETW KEY OF THIS SHAPE in this window"
  }
}
foreach ($sh in $etwShapes.Keys) {
  if (-not $agentShapes.ContainsKey($sh)) {
    Say ("  etw-only shape {0}" -f $sh)
    Say ("    etw example = {0}  (event {1})" -f $etwShapes[$sh], $etwKeys[$etwShapes[$sh]])
  }
}
$exact = @()
foreach ($k in $agentKeys.Keys) { if ($etwKeys.ContainsKey($k)) { $exact += $k } }
Say ("exact (same surveyor number in both) = {0}" -f $exact.Count)
foreach ($k in $exact) { Say ("  " + $k) }

# ---- cleanup, said out loud ---------------------------------------------
Remove-Item -LiteralPath $stdout, $stderr -Force -ErrorAction SilentlyContinue
$left = @()
foreach ($l in (& logman.exe query -ets 2>&1)) {
  $t = "$l".Trim()
  if ($t -like "$Prefix*") { $left += ($t -split '\s+')[0] }
}
Say ""
if ($left.Count -gt 0) {
  Say ("[!!] EtwCost sessions still registered: " + ($left -join ','))
  foreach ($n in $left) {
    & logman.exe stop $n -ets 2>&1 | Out-Null
    & logman.exe delete $n -ets 2>&1 | Out-Null
  }
} else { Say "cleanup: no EDR-EtwCost-* session registered" }
Say ("agent_etw_sessions={0} (expected 9)" -f `
     (& logman.exe query -ets 2>&1 | Select-String -SimpleMatch 'EDR-Agent-').Count)

Emit
exit 0
