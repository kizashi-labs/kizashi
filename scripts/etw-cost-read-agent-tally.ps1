# etw-cost-read-agent-tally.ps1
#
# The other half of 14-7 item 3, read off the AGENT rather than off the harness:
# does an out-of-watched-root path get dropped before it can reach the op shelf?
#
# The harness can only answer that about its own replica of recordFileOp. The
# agent's own answer is in its 10-minute tally line, as an interval DIFF:
#
#   out-of-root churn  ->  `skipped` climbs by the load, `op_recorded` does not
#   in-root churn      ->  `op_recorded` climbs
#
# Both halves are needed. "op_recorded did not move" on its own is also what a
# subscription that is delivering nothing at all looks like.
#
# Every counter in the tally line is cumulative for the life of the process, so
# the last line alone cannot show this: a quiet nine minutes dilutes a one-minute
# burst away. Hence diffs, the same reading 13-1 used.
#
# Also prints the saved harness windows (C:\edr-etwcost\win-*.json), because SSM
# truncates the FRONT of stdout at 24,000 characters and an earlier run lost its
# first window that way.
#
# Lines are selected by their ASCII JSON keys, never by their Japanese message
# text. ASCII only. Report comes back base64.
$ErrorActionPreference = 'Continue'

$Root = 'C:\edr-etwcost'
$report = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $report.Add($s) | Out-Null }
function Emit {
  $text = ($report -join "`n")
  Write-Output ("REPORT_B64:" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text)))
}

Say ("etw-cost-read-agent-tally host={0} utc={1}" -f $env:COMPUTERNAME, (Get-Date).ToUniversalTime().ToString('o'))

# ---- the agent's 10-minute tally, as interval diffs ------------------------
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
if (-not (Test-Path -LiteralPath $log)) {
  Say ("[!] no log at {0}" -f $log)
} else {
  $keys = @('recorded', 'skipped', 'evicted', 'op_recorded', 'op_matched',
            'op_matched_late', 'op_missed', 'op_expired', 'op_evicted')
  # Read the tail only: the file is ~40 MB and only the last few intervals matter.
  $lines = Get-Content -LiteralPath $log -Tail 4000 -Encoding UTF8 |
           Where-Object { $_ -match '"op_recorded"' }
  Say ("tally_lines_in_tail={0}" -f @($lines).Count)
  $prev = $null
  $rows = New-Object System.Collections.Generic.List[string]
  $rows.Add((@('utc') + $keys) -join "`t") | Out-Null
  foreach ($l in @($lines | Select-Object -Last 14)) {
    $o = $null
    try { $o = $l | ConvertFrom-Json } catch { continue }
    $cur = @{}
    foreach ($k in $keys) {
      if ($o.PSObject.Properties.Name -contains $k) { $cur[$k] = [int64]$o.$k } else { $cur[$k] = -1 }
    }
    if ($null -ne $prev) {
      $vals = @($o.time)
      foreach ($k in $keys) { $vals += ("+" + ($cur[$k] - $prev[$k])) }
      $rows.Add($vals -join "`t") | Out-Null
    }
    $prev = $cur
  }
  Say ""
  Say "--- agent tally, INTERVAL DIFFS (cumulative counters differenced) ---"
  foreach ($r in $rows) { Say $r }
}

# ---- the harness windows kept on the box ---------------------------------
Say ""
Say "--- saved harness windows ---"
$want = @('tag', 'mask', 'route11', 'wall_sec', 'delivered', 'events_per_sec',
          'op_candidates', 'op_in_root', 'op_out_root', 'op_evicted', 'op_shelf_end',
          'actor_candidates', 'actor_in_root', 'actor_out_root', 'actor_evicted',
          'dropped_event10', 'cpu_total_ms', 'cpu_pct_of_one_core', 'us_per_event',
          'events_lost', 'rt_buffers_lost')
$rows2 = New-Object System.Collections.Generic.List[string]
$rows2.Add($want -join "`t") | Out-Null
foreach ($f in (Get-ChildItem -LiteralPath $Root -Filter 'win-*.json' -ErrorAction SilentlyContinue | Sort-Object Name)) {
  $j = $null
  try { $j = (Get-Content -LiteralPath $f.FullName -Raw -Encoding UTF8) | ConvertFrom-Json } catch { }
  if ($null -eq $j) { $rows2.Add(("{0}`tPARSE_FAILED" -f $f.Name)) | Out-Null; continue }
  $vals = @()
  foreach ($k in $want) {
    if ($j.PSObject.Properties.Name -contains $k) { $vals += ("" + $j.$k) } else { $vals += '-' }
  }
  $rows2.Add($vals -join "`t") | Out-Null
}
foreach ($r in $rows2) { Say $r }

# ---- the ETW event-id breakdown of those windows -------------------------
Say ""
Say "--- by_event_id of the saved windows ---"
foreach ($f in (Get-ChildItem -LiteralPath $Root -Filter 'win-*.json' -ErrorAction SilentlyContinue | Sort-Object Name)) {
  $j = $null
  try { $j = (Get-Content -LiteralPath $f.FullName -Raw -Encoding UTF8) | ConvertFrom-Json } catch { continue }
  if ($null -eq $j -or $null -eq $j.by_event_id) { continue }
  $parts = @()
  foreach ($p in $j.by_event_id.PSObject.Properties) { $parts += ("{0}:{1}" -f $p.Name, $p.Value) }
  Say ("{0}`t{1}" -f $j.tag, ($parts -join ' '))
}

Say ""
Say ("agent_etw_sessions={0} (expected 9)" -f `
     (& logman.exe query -ets 2>&1 | Select-String -SimpleMatch 'EDR-Agent-').Count)
$left = (& logman.exe query -ets 2>&1 | Select-String -SimpleMatch 'EDR-EtwCost-').Count
Say ("etwcost_sessions_left={0} (expected 0)" -f $left)

Emit
exit 0
