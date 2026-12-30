# etw-budget-collect.ps1
#
# Reads back what etw-budget-measure.ps1 left on the endpoint. Changes nothing.
# Safe to call while a run is still going -- it prints the rows that exist.
#
# Rows are printed VERBATIM as well as summarised: a summary alone cannot be
# checked, and an unusable phase (pids changed, a missing tally edge, events
# lost) must stay visible instead of being folded into an average.
#
# ASCII in, UTF-8 out -- and the same encoding on the way back IN: reading a
# UTF-8 result file as ASCII turns two different paths into one row.
param([string] $Root = 'C:\edr-budget')

$ErrorActionPreference = 'Continue'
$ResultEnc = 'UTF8'

$report = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $report.Add($s) | Out-Null }
function Emit {
  Write-Output ("REPORT_B64:" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($report -join "`n"))))
}

Say ("etw-budget-collect host={0} utc={1} root={2}" -f `
     $env:COMPUTERNAME, (Get-Date).ToUniversalTime().ToString('o'), $Root)

$tsv = Join-Path $Root 'phases.tsv'
if (-not (Test-Path -LiteralPath $tsv)) {
  Say ("[!] no rows at {0}" -f $tsv)
} else {
  $lines = @(Get-Content -LiteralPath $tsv -Encoding $ResultEnc)
  Say ("rows={0} (incl header)" -f $lines.Count)
  Say ""
  Say "--- phases.tsv VERBATIM ---"
  foreach ($l in $lines) { Say $l }

  # ---- usable vs not ------------------------------------------------------
  if ($lines.Count -gt 1) {
    $hdr = $lines[0] -split "`t"
    $idx = @{}
    for ($i = 0; $i -lt $hdr.Count; $i++) { $idx[$hdr[$i]] = $i }
    $usable = New-Object System.Collections.Generic.List[object]
    $bad = New-Object System.Collections.Generic.List[string]
    foreach ($l in @($lines | Select-Object -Skip 1)) {
      $f = $l -split "`t"
      $why = @()
      if ($f[$idx['pids_stable']] -ne 'True')      { $why += 'agent restarted' }
      if ($f[$idx['interval_s']] -eq '')           { $why += 'no interval' }
      if ($f[$idx['note']] -ne '')                 { $why += ('note:' + $f[$idx['note']]) }
      if ($f[$idx['h_lost']] -ne '' -and [int]$f[$idx['h_lost']] -gt 0) { $why += 'events lost' }
      # Two counters, two ways to lose events. `EventsLost` is the provider
      # dropping them; `RealTimeBuffersLost` is the consumer not keeping up.
      # Either one means the window's rate is a floor, so neither belongs in an
      # average that is then compared against the agent's own counters.
      if ($f[$idx['h_rt_lost']] -ne '' -and [int]$f[$idx['h_rt_lost']] -gt 0) { $why += 'rt buffers lost' }
      if ($why.Count -eq 0) {
        $usable.Add([pscustomobject]@{
          Level = [int]$f[$idx['level']]
          Iv    = [double]$f[$idx['interval_s']]
          AgMs  = [double]$f[$idx['agent_cpu_ms_per_s']]
          AgPct = [double]$f[$idx['agent_pct_one_core']]
          Box   = $f[$idx['box_cpu_pct']]
          Cand  = $f[$idx['agent_cand_per_s']]
          HAll  = $f[$idx['h_per_sec']]
          HActor= $f[$idx['h_actor_cand_per_s']]
          HFn   = $f[$idx['h_fn_per_s']]
          HUs   = $f[$idx['h_us_per_event']]
          HCbUs = $f[$idx['h_cb_us_per_event']]
        }) | Out-Null
      } else {
        $bad.Add(("level={0} t0={1} : {2}" -f $f[$idx['level']], $f[$idx['t0']], ($why -join '; '))) | Out-Null
      }
    }
    Say ""
    Say ("usable_phases={0} unusable_phases={1}" -f $usable.Count, $bad.Count)
    foreach ($b in $bad) { Say ("  UNUSABLE " + $b) }

    # ---- the agent's own slope, per level -----------------------------------
    Say ""
    Say "--- the agent's own CPU by load level (usable phases only) ---"
    Say "level`tphases`tagent_ms_per_s`tagent_pct_one_core`tagent_cand_per_s`th_all_per_s`th_actor_per_s`th_fn_per_s`th_us_per_event`th_cb_us`tbox_cpu_pct"
    foreach ($g in @($usable | Group-Object Level | Sort-Object { [int]$_.Name })) {
      $ms  = ($g.Group | Measure-Object -Property AgMs -Average).Average
      $pct = ($g.Group | Measure-Object -Property AgPct -Average).Average
      function Avg([object[]]$vals) {
        $n = @($vals | Where-Object { "$_" -match '^\-?[\d\.]+$' } | ForEach-Object { [double]$_ })
        if ($n.Count -eq 0) { return '-' }
        return [math]::Round((($n | Measure-Object -Average).Average), 2)
      }
      Say ("{0}`t{1}`t{2}`t{3}`t{4}`t{5}`t{6}`t{7}`t{8}`t{9}`t{10}" -f `
           $g.Name, $g.Count, [math]::Round($ms, 2), [math]::Round($pct, 2),
           (Avg ($g.Group | ForEach-Object { $_.Cand })),
           (Avg ($g.Group | ForEach-Object { $_.HAll })),
           (Avg ($g.Group | ForEach-Object { $_.HActor })),
           (Avg ($g.Group | ForEach-Object { $_.HFn })),
           (Avg ($g.Group | ForEach-Object { $_.HUs })),
           (Avg ($g.Group | ForEach-Object { $_.HCbUs })),
           (Avg ($g.Group | ForEach-Object { $_.Box })))
    }
  }
}

# ---- the harness windows kept on the box ---------------------------------
Say ""
Say "--- harness windows (win-*.json) ---"
# `-` means the field is absent. For `query_err` that is the GOOD case: the
# harness omits it when ControlTraceW(QUERY) succeeded, so `events_lost` and
# `rt_buffers_lost` beside it are real readings rather than untried zeros.
Say "(a '-' cell means the field is absent; for query_err that means the loss counters were readable)"
$want = @('tag','mask','wall_sec','delivered','events_per_sec','actor_candidates',
          'actor_in_root','actor_out_root','op_candidates','op_in_root','op_out_root',
          'dropped_event10','cpu_total_ms','cpu_pct_of_one_core','us_per_event',
          'cb_us_per_event','events_lost','rt_buffers_lost','query_err','swept_before',
          'left_registered','agent_sessions_before','agent_sessions_after','note')
Say ($want -join "`t")
foreach ($f in @(Get-ChildItem -LiteralPath $Root -Filter 'win-*.json' -ErrorAction SilentlyContinue | Sort-Object Name)) {
  $j = $null
  try { $j = (Get-Content -LiteralPath $f.FullName -Raw -Encoding $ResultEnc) | ConvertFrom-Json } catch { }
  if ($null -eq $j) { Say ("{0}`tPARSE_FAILED" -f $f.Name); continue }
  $vals = @()
  foreach ($k in $want) {
    if ($j.PSObject.Properties.Name -contains $k) { $vals += ('' + $j.$k) } else { $vals += '-' }
  }
  Say ($vals -join "`t")
}
Say ""
Say "--- by_event_id ---"
foreach ($f in @(Get-ChildItem -LiteralPath $Root -Filter 'win-*.json' -ErrorAction SilentlyContinue | Sort-Object Name)) {
  $j = $null
  try { $j = (Get-Content -LiteralPath $f.FullName -Raw -Encoding $ResultEnc) | ConvertFrom-Json } catch { continue }
  if ($null -eq $j -or $null -eq $j.by_event_id) { continue }
  $parts = @()
  foreach ($p in $j.by_event_id.PSObject.Properties) { $parts += ("{0}:{1}" -f $p.Name, $p.Value) }
  Say ("{0}`t{1}" -f $j.tag, ($parts -join ' '))
}

# ---- state ---------------------------------------------------------------
Say ""
$q = & logman.exe query -ets 2>&1
Say ("agent_etw_sessions={0} (expect 9)" -f @($q | Select-String -SimpleMatch 'EDR-Agent-').Count)
Say ("leftover_EDR-Budget={0} leftover_EDR-EtwCost={1} (expect 0 0)" -f `
     @($q | Select-String -SimpleMatch 'EDR-Budget-').Count,
     @($q | Select-String -SimpleMatch 'EDR-EtwCost-').Count)
foreach ($p in @(Get-Process -Name 'etw-cost' -ErrorAction SilentlyContinue)) {
  Say ("[!] harness still running pid={0}" -f $p.Id)
}
foreach ($m in @('C:\Program Files\EDR Agent\.manual-change')) {
  Say ("{0} {1}" -f (@{ $true = 'PRESENT'; $false = 'absent' }[(Test-Path -LiteralPath $m)]), $m)
}
$log = Join-Path $Root 'run.log'
if (Test-Path -LiteralPath $log) {
  Say ""
  Say "--- run.log, last 25 lines VERBATIM ---"
  foreach ($l in @(Get-Content -LiteralPath $log -Tail 25 -Encoding $ResultEnc)) { Say $l }
}

Emit
exit 0
