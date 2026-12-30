# probe-filename-cost-install.ps1
#
# How much traffic would Microsoft-Windows-Kernel-File FILENAME(0x10) add to the
# agent's existing subscription?
#
# Section 10-7 of docs/results/live-20261008-windows-file-actor-shelf-overflow.md
# could not answer this: FILENAME was measured at 0.7% of the agent's firehose in
# one window and ~113% of it in another, and the two were never measured in the
# SAME window, so neither number can stand for the keyword's cost. This installs a
# sampler that takes repeated short windows over 24 h, with BOTH masks running
# concurrently every time, and attributes the volume to path families.
#
# Send with: deploy/scripts/ssm-run-ps.sh <instance-id> scripts/probe-filename-cost-install.ps1 1200
# Collect:   deploy/scripts/ssm-run-ps.sh <instance-id> scripts/probe-filename-cost-collect.ps1
# Remove:    deploy/scripts/ssm-run-ps.sh <instance-id> scripts/probe-filename-cost-remove.ps1
#
# ASCII only (AWS CLI decodes the paramfile as cp932). Report comes back base64.
#
# ---- why two sessions and not one wide one ---------------------------------
# The two masks are DISJOINT, verified with a bitwise AND and not by eye (the
# same section recorded three days lost to reading 0x810 as if it contained
# DELETE_PATH, which it does not):
#
#   A = 0x10                                        FILENAME            (events 10, 11)
#   B = 0x80|0x400|0x800|0x1000 = 0x1c80            what the agent takes today
#   A -band B = 0                                   so A + B never double-counts
#
# B is exactly pipe_etw.go's MatchAnyKeyword, so B's count IS the denominator
# "what the agent already carries" -- not a stand-in for it. A's count is the
# whole of what adding the keyword would cost.
#
# Counts come from `tracerpt -summary` ONLY. Decoding either window to XML would
# cost minutes and gigabytes on a busy window, which is precisely the window
# whose number matters. A third, SHORT session (C, same 0x10) is decoded for path
# families, so a loud window can be attributed instead of just noted -- the exact
# gap that left 10-7 undecided.
#
# ---- SAFETY: ETW sessions must not outlive the sampler ----------------------
# An ETW session that outlives its process stays registered with the OS and
# silently breaks the next start (this product has hit that). Every window:
#   - uses names unique to this probe (EDR-FNCost-*),
#   - sweeps orphaned EDR-FNCost-* sessions BEFORE starting (so a killed run
#     leaves nothing behind for the next one),
#   - stops and deletes in a finally block,
#   - re-queries `logman query -ets` afterwards and records what it saw.
# The agent's own nine sessions (EDR-Agent-*) are never touched. The scheduled
# task also deletes itself and its directory after the deadline, so an abandoned
# sampler expires on its own.

$ErrorActionPreference = 'Continue'

$Root        = 'C:\ProgramData\edr-fncost'
$TaskName    = 'EDR-FilenameCost-Sampler'
$EveryMin    = 10
$HoursToRun  = 25

$report = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $report.Add($s) | Out-Null }

Say "probe-filename-cost-install"
Say ("host={0} utc={1}" -f $env:COMPUTERNAME, (Get-Date).ToUniversalTime().ToString('o'))
Say ("root={0} task={1} every={2}min hours={3}" -f $Root, $TaskName, $EveryMin, $HoursToRun)
Say ""

# ---- the sampler, as it will live on the endpoint ---------------------------
# Written to disk rather than inlined in the task action: schtasks /tr is length
# limited and quoting a whole script through it is how typos become silent
# no-ops. Kept out of C:\Windows\Temp on purpose -- running an interpreter from
# a temp folder is itself one of the rules this box fires (seen on ENDPOINT-02,
# 2026-11-03), and the point here is to measure the host, not to light it up.
$sampler = @'
$ErrorActionPreference = 'Continue'

$Root     = 'C:\ProgramData\edr-fncost'
$TaskName = 'EDR-FilenameCost-Sampler'
$provider = '{edd08927-9cc4-4e65-b970-c2560fb5c289}'

# A and B are disjoint (A -band B -eq 0); see the install script's header.
$MaskA      = '0x10'     # FILENAME                     -> events 10, 11
$MaskB      = '0x1c80'   # the agent's own MatchAnyKeyword
$WindowSec  = 60
# The families sub-window used to be a 12s slice at the START of the window. That
# reproduced 10-7's blind spot: in the 02:08Z window the slice saw 96 events while
# the full window saw 178,569, so the families named the quiet part and said nothing
# about the burst. It now spans the WHOLE window with a small CIRCULAR ETL, so a
# burst cannot fall outside it -- if 16 MB overflows, what is kept is the newest
# slice of the loud part rather than a quiet prelude.
$FamilySec  = 0          # 0 = run C for the whole window
$FamilyEtlMB = 16
# -max cap. Raised from 64 on 2026-11-05T13:5xZ: the 02:08Z window filled a 64 MB
# ETL, so logging stopped partway and its 178,569/60s is a FLOOR, not a rate --
# exactly the window whose number the whole measurement exists to pin down. A
# window that still hits the cap is reported (capHit), never guessed.
$MaxEtlMB   = 256
$MinFreeGB  = 12
$Prefix     = 'EDR-FNCost-'

$win   = Join-Path $Root 'windows.tsv'
$fams  = Join-Path $Root 'families.tsv'
$logf  = Join-Path $Root 'log.txt'
$lockf = Join-Path $Root 'lock.txt'
$dead  = Join-Path $Root 'deadline.txt'

# ---- why the RESULT files are UTF-8 while this SCRIPT stays ASCII ----------
# Two different requirements that are easy to conflate. The script source must be
# ASCII because the AWS CLI decodes the request paramfile as cp932. The files the
# sampler WRITES have no such constraint, and writing them as ASCII is actively
# destructive: a path with a non-ASCII character comes back as '?', and two
# different directories or leaf names can collapse onto the same '?'-laden string
# -- silently merging rows in the pooled attribution this probe exists to measure.
# So: ASCII in, UTF-8 out, and every reader names the same encoding.
$ResultEnc = 'UTF8'

function Log([string]$s) {
  $line = ('{0} {1}' -f (Get-Date).ToUniversalTime().ToString('o'), $s)
  Add-Content -LiteralPath $logf -Value $line -Encoding $ResultEnc -ErrorAction SilentlyContinue
}

# Stop and delete every session this probe may have left registered. Runs BEFORE
# the window, so a run that was killed mid-window cannot poison the next one.
# The count goes into a script variable rather than the pipeline: a stray line of
# output from logman would otherwise turn the return value into an array and the
# recorded count into nonsense.
$script:SweptCount = 0
function Sweep([string]$why) {
  $names = @()
  foreach ($l in (& logman.exe query -ets 2>&1)) {
    $t = "$l".Trim()
    if ($t -like "$Prefix*") { $names += ($t -split '\s+')[0] }
  }
  foreach ($n in $names) {
    & logman.exe stop $n -ets 2>&1 | Out-Null
    & logman.exe delete $n -ets 2>&1 | Out-Null
    Log ("sweep({0}): stopped+deleted {1}" -f $why, $n)
  }
  $script:SweptCount = $names.Count
}

# ---- expiry: an abandoned sampler removes itself ---------------------------
if (Test-Path -LiteralPath $dead) {
  # Parse in a try/catch rather than [datetime]::TryParse with [ref]: under
  # Windows PowerShell 5.1 the [ref] form fails overload resolution against an
  # untyped variable ("Cannot find an overload for TryParse and the argument
  # count: 2"), and when it fails the expiry below never runs -- i.e. the one
  # guard that stops an abandoned sampler from living forever dies silently.
  # Measured on ENDPOINT-01, 2026-11-05.
  $d = $null
  try {
    $d = [datetime]::Parse((Get-Content -LiteralPath $dead -Raw).Trim(),
                           [Globalization.CultureInfo]::InvariantCulture,
                           [Globalization.DateTimeStyles]::RoundtripKind)
  } catch {
    Log ("deadline unreadable: " + $_.Exception.Message)
  }
  if ($null -ne $d -and (Get-Date).ToUniversalTime() -gt $d.ToUniversalTime()) {
    Log 'deadline passed: removing task and directory'
    Sweep 'expiry'
    & schtasks.exe /delete /tn $TaskName /f 2>&1 | Out-Null
    # Results are left in place on purpose; only the moving parts go away.
    Remove-Item -LiteralPath $lockf -Force -ErrorAction SilentlyContinue
    exit 0
  }
}

# ---- one window at a time --------------------------------------------------
if (Test-Path -LiteralPath $lockf) {
  $age = ((Get-Date).ToUniversalTime() - (Get-Item -LiteralPath $lockf).LastWriteTimeUtc).TotalMinutes
  if ($age -lt 8) { Log ("lock held ({0:N1} min old); skipping" -f $age); exit 0 }
  Log ("stale lock ({0:N1} min old); taking over" -f $age)
}
Set-Content -LiteralPath $lockf -Value ("pid=$PID") -Encoding ASCII

$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$dir   = Join-Path $Root ("w-" + $stamp)
$sA = $Prefix + "A-$PID"
$sB = $Prefix + "B-$PID"
$sC = $Prefix + "C-$PID"

$row = [ordered]@{
  utc = $stamp; secA = 0; nA = -1; lostA = -1; bytesA = 0
  secB = 0; nB = -1; lostB = -1; bytesB = 0
  secC = 0; nC = -1; id10 = 0; id11 = 0; selfC = 0; famRows = 0
  swept = 0; capHit = 'no'; left = 'unchecked'; note = ''
}

try {
  Sweep 'pre'
  $row['swept'] = $script:SweptCount

  $free = 0
  try {
    $free = [math]::Round((Get-PSDrive -Name C).Free / 1GB, 1)
  } catch { }
  if ($free -gt 0 -and $free -lt $MinFreeGB) {
    $row['note'] = "skipped: free=${free}GB"
    Log $row['note']
  } else {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $etlA = Join-Path $dir 'a.etl'; $etlB = Join-Path $dir 'b.etl'; $etlC = Join-Path $dir 'c.etl'

    $onA = $false; $onB = $false; $onC = $false
    try {
      & logman.exe create trace $sA -p $provider $MaskA 0xff -o $etlA -ets -bs 64 -nb 32 128 -max $MaxEtlMB 2>&1 | Out-Null
      if ($LASTEXITCODE -ne 0) { throw "create A failed ($LASTEXITCODE)" }
      $onA = $true
      & logman.exe create trace $sB -p $provider $MaskB 0xff -o $etlB -ets -bs 64 -nb 32 128 -max $MaxEtlMB 2>&1 | Out-Null
      if ($LASTEXITCODE -ne 0) { throw "create B failed ($LASTEXITCODE)" }
      $onB = $true
      # Circular (-f bincirc): C must not stop logging partway, because the part it
      # would drop is the burst. Overflow costs the OLDEST events instead, which for
      # a proportion is the right thing to lose.
      & logman.exe create trace $sC -p $provider $MaskA 0xff -o $etlC -ets -f bincirc -bs 64 -nb 16 64 -max $FamilyEtlMB 2>&1 | Out-Null
      if ($LASTEXITCODE -ne 0) { throw "create C failed ($LASTEXITCODE)" }
      $onC = $true

      $t0 = Get-Date
      if ($FamilySec -gt 0) {
        Start-Sleep -Seconds $FamilySec
        $row['secC'] = [math]::Round(((Get-Date) - $t0).TotalSeconds, 1)
        & logman.exe stop $sC -ets 2>&1 | Out-Null
        & logman.exe delete $sC -ets 2>&1 | Out-Null
        $onC = $false
      }

      $rest = $WindowSec - ((Get-Date) - $t0).TotalSeconds
      if ($rest -gt 0) { Start-Sleep -Seconds ([int][Math]::Ceiling($rest)) }
      $el = [math]::Round(((Get-Date) - $t0).TotalSeconds, 1)
      $row['secA'] = $el; $row['secB'] = $el
      if ($onC) {
        # secC = secA marks the rows taken the new way; a reader can tell which
        # convention a row used without being told.
        $row['secC'] = $el
        & logman.exe stop $sC -ets 2>&1 | Out-Null
        & logman.exe delete $sC -ets 2>&1 | Out-Null
        $onC = $false
      }
    } catch {
      $row['note'] = ("trace error: " + $_.Exception.Message)
      Log $row['note']
    } finally {
      foreach ($pair in @(@($onC, $sC), @($onB, $sB), @($onA, $sA))) {
        if ($pair[0]) {
          & logman.exe stop $pair[1] -ets 2>&1 | Out-Null
          & logman.exe delete $pair[1] -ets 2>&1 | Out-Null
        }
      }
    }

    # ---- counts: summary only, never a full XML dump of A or B -------------
    foreach ($t in @(@('A', $etlA), @('B', $etlB))) {
      if (-not (Test-Path -LiteralPath $t[1])) { continue }
      $bytes = (Get-Item -LiteralPath $t[1]).Length
      $sum = Join-Path $dir ("sum" + $t[0] + ".txt")
      Push-Location $dir
      & tracerpt.exe $t[1] -summary $sum -y 2>&1 | Out-Null
      Pop-Location
      $n = -1; $lost = -1
      if (Test-Path -LiteralPath $sum) {
        foreach ($l in (Get-Content -LiteralPath $sum)) {
          if ($l -match 'Total\s+Events\s+Processed\s+(\d+)') { $n = [int]$Matches[1] }
          if ($l -match 'Total\s+Events\s+Lost\s+(\d+)')      { $lost = [int]$Matches[1] }
        }
      }
      # The two EventTrace header records are not file activity.
      if ($n -ge 2) { $n = $n - 2 }
      if ($t[0] -eq 'A') { $row['nA'] = $n; $row['lostA'] = $lost; $row['bytesA'] = $bytes }
      else               { $row['nB'] = $n; $row['lostB'] = $lost; $row['bytesB'] = $bytes }
      if ($bytes -ge ($MaxEtlMB * 1MB * 0.98)) { $row['capHit'] = 'yes' }
    }

    # ---- families: only the short C window gets decoded --------------------
    if (Test-Path -LiteralPath $etlC) {
      if ((Get-Item -LiteralPath $etlC).Length -ge ($FamilyEtlMB * 1MB * 0.98)) {
        # Said out loud: the proportions below then describe the newest slice of
        # the window, not all of it. Silence here would read as "all of it".
        $row['note'] = ($row['note'] + ' famEtlWrapped').Trim()
      }
      $xml = Join-Path $dir 'c.xml'
      Push-Location $dir
      & tracerpt.exe $etlC -o $xml -of XML -y 2>&1 | Out-Null
      Pop-Location
      if (Test-Path -LiteralPath $xml) {
        $fam = @{}; $leaf = @{}; $tot = 0
        $sr = New-Object System.IO.StreamReader($xml, $true)
        try {
          $buf = New-Object System.Text.StringBuilder
          $inE = $false
          while ($null -ne ($line = $sr.ReadLine())) {
            if (-not $inE) {
              $i = $line.IndexOf('<Event')
              if ($i -lt 0) { continue }
              $inE = $true; [void]$buf.Clear(); [void]$buf.Append($line.Substring($i))
            } else { [void]$buf.Append(' '); [void]$buf.Append($line.Trim()) }
            if ($buf.ToString().IndexOf('</Event>') -lt 0) { continue }
            $inE = $false
            $x = $buf.ToString(); $tot++
            $id = '?'
            $m = [regex]::Match($x, '<EventID[^>]*>(\d+)</EventID>')
            if ($m.Success) { $id = $m.Groups[1].Value }
            else {
              $m = [regex]::Match($x, '<EventID[^>]*\sValue="(\d+)"')
              if ($m.Success) { $id = $m.Groups[1].Value }
            }
            if ($id -eq '10') { $row['id10'] = $row['id10'] + 1 }
            if ($id -eq '11') { $row['id11'] = $row['id11'] + 1 }
            # The probe pays for itself: launching the sampler with -File makes
            # PowerShell drop __PSScriptPolicyTest_* files in SystemTemp, and
            # those names show up in the very keyword being priced. The launch
            # happens at the start of the window, i.e. inside C, so what C sees
            # is essentially the whole of it -- a few events, not a rate. On a
            # quiet window (about 20 events) that is not negligible, so it is
            # recorded instead of left in the number.
            if ($x -match '(?i)__PSScriptPolicyTest_') { $row['selfC'] = $row['selfC'] + 1 }
            $mf = [regex]::Match($x, '(?i)Name="File(?:Name|Path)">([^<]+)<')
            if (-not $mf.Success) { continue }
            $p = $mf.Groups[1].Value
            $parts = $p.Split('\') | Where-Object { $_ -ne '' }
            $k = $p
            if ($parts.Count -gt 5) { $k = ($parts[0..4] -join '\') + '\...' }
            if (-not $fam.ContainsKey($k)) { $fam[$k] = 0 }
            $fam[$k]++
            # Digits collapsed, so one churning name (surveyor-6152, -6153, ...)
            # shows up as one row instead of thousands.
            if ($parts.Count -gt 0) {
              $b = ($parts[$parts.Count - 1] -replace '\d+', '#')
              if (-not $leaf.ContainsKey($b)) { $leaf[$b] = 0 }
              $leaf[$b]++
            }
          }
        } finally { $sr.Dispose() }
        $row['nC'] = $tot
        $out = New-Object System.Collections.Generic.List[string]
        foreach ($k in ($fam.Keys | Sort-Object { -$fam[$_] } | Select-Object -First 8)) {
          $out.Add(("{0}`tdir`t{1}`t{2}" -f $stamp, $fam[$k], $k)) | Out-Null
        }
        foreach ($k in ($leaf.Keys | Sort-Object { -$leaf[$_] } | Select-Object -First 8)) {
          $out.Add(("{0}`tleaf`t{1}`t{2}" -f $stamp, $leaf[$k], $k)) | Out-Null
        }
        $row['famRows'] = $out.Count
        if ($out.Count -gt 0) { Add-Content -LiteralPath $fams -Value $out -Encoding $ResultEnc }
      }
    }
  }
} catch {
  $row['note'] = ("window error: " + $_.Exception.Message)
  Log $row['note']
} finally {
  Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
  $still = @()
  foreach ($l in (& logman.exe query -ets 2>&1)) {
    $t = "$l".Trim()
    if ($t -like "$Prefix*") { $still += ($t -split '\s+')[0] }
  }
  if ($still.Count -gt 0) {
    $row['left'] = ('LEFT:' + ($still -join ','))
    Log ("[!!] sessions still registered: " + ($still -join ','))
    foreach ($n in $still) {
      & logman.exe stop $n -ets 2>&1 | Out-Null
      & logman.exe delete $n -ets 2>&1 | Out-Null
    }
  } else { $row['left'] = 'clean' }
  $agent = 0
  foreach ($l in (& logman.exe query -ets 2>&1)) { if ("$l" -like '*EDR-Agent-*') { $agent++ } }
  # Rotate on a header change instead of appending rows the header no longer
  # describes: Import-Csv would silently shift every value by one column and the
  # report would be wrong rather than missing.
  $hdr = ($row.Keys -join "`t") + "`tagentSessions"
  if (Test-Path -LiteralPath $win) {
    $first = (Get-Content -LiteralPath $win -TotalCount 1 -Encoding $ResultEnc)
    if ("$first" -ne $hdr) {
      $old = Join-Path $Root ("windows-superseded-" + $stamp + ".tsv")
      Move-Item -LiteralPath $win -Destination $old -Force -ErrorAction SilentlyContinue
      Log ("header changed; previous rows moved to " + $old)
    }
  }
  if (-not (Test-Path -LiteralPath $win)) {
    Set-Content -LiteralPath $win -Encoding $ResultEnc -Value $hdr
  }
  $vals = @()
  foreach ($k in $row.Keys) { $vals += ("" + $row[$k]) }
  $vals += ("" + $agent)
  Add-Content -LiteralPath $win -Value ($vals -join "`t") -Encoding $ResultEnc
  Remove-Item -LiteralPath $lockf -Force -ErrorAction SilentlyContinue
}
exit 0
'@

# ---- install ----------------------------------------------------------------
try {
  New-Item -ItemType Directory -Path $Root -Force | Out-Null
  $sp = Join-Path $Root 'sample.ps1'
  Set-Content -LiteralPath $sp -Value $sampler -Encoding ASCII
  Say ("wrote {0} ({1} bytes)" -f $sp, (Get-Item -LiteralPath $sp).Length)

  # Anyone who finds the task or the ETW load should be able to tell what it is
  # without reading a PR. The agent itself is untouched, so this deliberately is
  # NOT /etc/edr-agent/.manual-change's Windows counterpart -- that marker means
  # "the agent body was swapped", and claiming it here would make the next reader
  # discard measurements for no reason.
  $readme = @(
    'EDR-FilenameCost-Sampler -- what this is',
    '',
    'Measuring what Microsoft-Windows-Kernel-File FILENAME(0x10) would cost if the',
    'agent subscribed to it, against the mask the agent already takes (0x1c80), in',
    'the same window. Background: section 10-7 of',
    '  docs/results/live-20261008-windows-file-actor-shelf-overflow.md',
    'Every 10 minutes it takes a 60s trace under the names EDR-FNCost-*, counts, and',
    'appends one line to windows.tsv. It touches nothing else.',
    '',
    'THE AGENT BODY IS NOT MODIFIED. No release was swapped, nothing was pinned.',
    'The task deletes itself and this directory after the deadline below.',
    'To take it down now: scripts/probe-filename-cost-remove.ps1'
  )
  Set-Content -LiteralPath (Join-Path $Root 'README.txt') -Value $readme -Encoding ASCII

  # Keep an existing deadline. A reinstall mid-run is how the sampler gets fixed
  # without losing the rows already taken, and pushing the expiry out by another
  # full period would quietly move the 24 h mark the measurement is aimed at.
  $dlPath = Join-Path $Root 'deadline.txt'
  if (Test-Path -LiteralPath $dlPath) {
    Say ("deadline kept as {0} (not reset by this reinstall)" -f (Get-Content -LiteralPath $dlPath -Raw).Trim())
  } else {
    $deadline = (Get-Date).ToUniversalTime().AddHours($HoursToRun).ToString('o')
    Set-Content -LiteralPath $dlPath -Value $deadline -Encoding ASCII
    Say ("deadline={0} (the task deletes itself past this)" -f $deadline)
  }
  try {
    Say ("free_space_C={0}GB (windows are skipped below {1}GB)" -f `
         [math]::Round((Get-PSDrive -Name C).Free / 1GB, 1), 12)
  } catch { }

  # No -ExecutionPolicy Bypass: the file is written locally so it carries no zone
  # marker, and RemoteSigned already allows it. Loosening the policy is itself a
  # rule this box fires, and it would show up in the very telemetry being measured.
  $action = 'powershell.exe -NonInteractive -NoProfile -File "{0}"' -f $sp
  $mk = & schtasks.exe /create /tn $TaskName /tr $action /sc minute /mo $EveryMin `
            /ru SYSTEM /rl HIGHEST /f 2>&1
  Say ("schtasks create: {0}" -f (($mk | Where-Object { "$_" -match '\S' }) -join ' / '))
  if ($LASTEXITCODE -ne 0) { throw "schtasks /create failed ($LASTEXITCODE)" }

  # First window now, synchronously, so a broken sampler is visible in THIS reply
  # instead of being discovered as an empty file a day later.
  Say ""
  Say "--- first window (run now, synchronously) ---"
  $t0 = Get-Date
  # Keep whatever it prints. If the execution policy refuses the file, the refusal
  # is the only thing that explains an empty windows.tsv -- swallowing it would
  # leave "the sampler produced nothing" indistinguishable from "the host is quiet".
  $firstOut = & powershell.exe -NonInteractive -NoProfile -File $sp 2>&1
  Say ("first window took {0:N0}s, exit={1}" -f ((Get-Date) - $t0).TotalSeconds, $LASTEXITCODE)
  foreach ($l in @($firstOut | Where-Object { "$_" -match '\S' } | Select-Object -First 10)) {
    Say ("  stdout/stderr: " + "$l".Trim())
  }

  $win = Join-Path $Root 'windows.tsv'
  if (Test-Path -LiteralPath $win) {
    foreach ($l in (Get-Content -LiteralPath $win -Encoding UTF8)) { Say ("  " + $l) }
  } else { Say "  [!] windows.tsv was not created" }
  $fams = Join-Path $Root 'families.tsv'
  if (Test-Path -LiteralPath $fams) {
    Say "--- families from the first window ---"
    foreach ($l in (Get-Content -LiteralPath $fams -Encoding UTF8)) { Say ("  " + $l) }
  }
  $logf = Join-Path $Root 'log.txt'
  if (Test-Path -LiteralPath $logf) {
    Say "--- log ---"
    foreach ($l in (Get-Content -LiteralPath $logf -Tail 20 -Encoding UTF8)) { Say ("  " + $l) }
  }
} catch {
  Say ("[!] install failed: {0}" -f $_.Exception.Message)
}

Say ""
$q = & schtasks.exe /query /tn $TaskName /fo LIST 2>&1
foreach ($l in $q) { if ("$l" -match '^(TaskName|Status|Next Run Time|Run As User)') { Say ("  " + "$l".Trim()) } }
$left = & logman.exe query -ets 2>&1 | Select-String -SimpleMatch 'EDR-FNCost-'
if ($left) {
  Say "[!!] FNCost SESSIONS STILL REGISTERED:"
  foreach ($l in $left) { Say ("     " + $l.ToString().Trim()) }
} else { Say "cleanup: no EDR-FNCost-* session in logman query -ets" }
$agent = (& logman.exe query -ets 2>&1 | Select-String -SimpleMatch 'EDR-Agent-').Count
Say ("agent_etw_sessions_still_running={0}" -f $agent)

$text = ($report -join "`n")
Write-Output ("REPORT_B64:" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text)))
exit 0
