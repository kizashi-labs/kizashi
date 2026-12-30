# agent-swap-in.ps1
#
# Put the hand build at C:\edr-etwcost\built\edr-agent.exe in place of the
# released body on this endpoint, with the marker and the version pin the
# project's procedure requires, and report every step.
#
# Pair: scripts/agent-swap-out.ps1 puts the released body back and removes the
# marker. RUN THAT WHEN THE MEASUREMENT ENDS -- a session that walks away from a
# swapped endpoint has happened twice (CLAUDE.md records 2026-10-05 and 10-06).
#
# Send with deploy/scripts/ssm-run-ps.sh <instance-id> <this file> 600.
# ASCII only (AWS CLI decodes the paramfile as cp932). Report comes back base64.
#
# ---- what stops and what brings it back -----------------------------------
# The registered service is EDRWatchdog, and edr-agent.exe is its CHILD (pid
# 1268 under 5576, measured 2026-11-08). So stopping the service is what frees
# the lock on the exe; killing the agent alone would just get it restarted. The
# service also has FAILURE_ACTIONS RESTART, which is why this stops it through
# the SCM rather than terminating the process.
#
# ---- the version pin is what actually stops the updater -------------------
# .manual-change does NOT stop the updater (13-1 measured that). The pin does:
# the manifest version is LOWER than the pinned one, so the updater refuses it
# as a downgrade. Released is 1.4.38, the build is 1.4.39-rc.filenamekw, and
# 1.4.39-rc.x sorts above 1.4.38 and below 1.4.39 -- so only a brand-new 1.4.39
# release during the window could replace it, and the running sha256 is recorded
# at both ends so that would be visible rather than silent.
#
# ---- edr-agent.bak.exe is NOT a spare ------------------------------------
# It is the UPDATER's rollback copy (it currently holds 1.4.37). Overwriting it
# would take away the rollback the agent needs if an update goes wrong, so the
# released body is saved under this harness's own directory instead.
$ErrorActionPreference = 'Continue'

$Dir     = 'C:\Program Files\EDR Agent'
$Root    = 'C:\edr-etwcost'
$Built   = Join-Path $Root 'built\edr-agent.exe'
$SaveDir = Join-Path $Root 'released'
$Marker  = Join-Path $Dir '.manual-change'
$Svc     = 'EDRWatchdog'
$Who     = 'ovf-ratio-verify'
# * $Why is the ONE thing that cannot be derived, so it is the one thing to edit
# per measurement. Do NOT put a version in it: the version comes from
# build-info.txt, and a version written here goes stale silently (measured
# 2026-11-09 -- the marker claimed 1.4.39-rc.filenamekw while
# 1.4.40-rc.retrywindow was installed). The guard below refuses that.
$Why     = 'doc 13-5 #3: read how many of the ops the deferred queue overflowed would have been attributed had they waited (op_overflow / _sampled / _recorded). The release carries no such counters.'
$Until   = (Get-Date).ToUniversalTime().AddHours(3).ToString('o')

$report = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $report.Add($s) | Out-Null }
function Emit {
  $t = ($report -join "`n")
  Write-Output ("REPORT_B64:" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($t)))
}
function Die([string]$s) { Say ("[!] " + $s); Emit; exit 1 }

Say ("agent-swap-in host={0} utc={1}" -f $env:COMPUTERNAME, (Get-Date).ToUniversalTime().ToString('o'))

# ---- refuse rather than trample ------------------------------------------
if (Test-Path -LiteralPath $Marker) {
  Say "a .manual-change is already there; its contents follow"
  foreach ($l in (Get-Content -LiteralPath $Marker -ErrorAction SilentlyContinue)) {
    Say ("  " + (("$l") -replace '[^\x20-\x7E]', '.'))
  }
  Die "another session may be mid-change on this endpoint. Not touching it."
}
foreach ($f in @('.update-pending', '.update-attempts', 'edr-agent.new')) {
  if (Test-Path -LiteralPath (Join-Path $Dir $f)) {
    Die "$f is present: an update is staged. Clear it before swapping (leaving it makes the updater retry three times an hour and give up)."
  }
}
if (-not (Test-Path -LiteralPath $Built)) { Die "no build at $Built (run scripts/agent-build-remote.sh first)" }

$builtSha = (Get-FileHash -LiteralPath $Built -Algorithm SHA256).Hash.ToLower()
Say ("build  = {0} ({1} bytes) sha256={2}" -f $Built, (Get-Item -LiteralPath $Built).Length, $builtSha)

# * Tie the artifact to the run that produced it. Without this an exe left over
# from an earlier, different build gets installed as "the build" -- the shape of
# the unknown-binary incident (#1249). agent-build-remote.sh writes this file
# next to the exe and removes both if the build fails.
$infoPath = Join-Path (Split-Path -Parent $Built) 'build-info.txt'
if (-not (Test-Path -LiteralPath $infoPath)) {
  Die "no build-info.txt beside $Built; cannot tell which run produced this exe. Rebuild with scripts/agent-build-remote.sh."
}
$info = @{}
foreach ($l in (Get-Content -LiteralPath $infoPath)) {
  $i = ("$l").IndexOf('=')
  if ($i -gt 0) { $info[("$l").Substring(0, $i)] = ("$l").Substring($i + 1).Trim() }
}
Say ("build-info: version={0} source_rev={1} built_utc={2}" -f $info['version'], $info['source_rev'], $info['built_utc'])
if ($info['sha256'] -ne $builtSha) {
  Die ("build-info.txt says sha256={0} but the exe hashes to {1}: this is not the artifact that run produced" -f $info['sha256'], $builtSha)
}
$go = Get-Command go.exe -ErrorAction SilentlyContinue
if ($go) {
  foreach ($l in (& go.exe version -m $Built 2>&1)) {
    $t = "$l".Trim()
    if ($t -match 'main\.version|^go1\.') { Say ("  buildinfo: " + $t) }
  }
}

$live = Join-Path $Dir 'edr-agent.exe'
$liveSha = (Get-FileHash -LiteralPath $live -Algorithm SHA256).Hash.ToLower()
Say ("live   = {0} sha256={1}" -f $live, $liveSha)
if ($liveSha -eq $builtSha) { Die "the live body already IS this build; nothing to do" }

# ---- keep the released body where the updater will not touch it ----------
New-Item -ItemType Directory -Path $SaveDir -Force | Out-Null
$saved = Join-Path $SaveDir ("edr-agent-" + $liveSha.Substring(0, 16) + ".exe")
Copy-Item -LiteralPath $live -Destination $saved -Force
$savedSha = (Get-FileHash -LiteralPath $saved -Algorithm SHA256).Hash.ToLower()
Say ("saved released body -> {0} sha256={1} match={2}" -f $saved, $savedSha, ($savedSha -eq $liveSha))
if ($savedSha -ne $liveSha) { Die "the saved copy does not match; refusing to swap without a way back" }
Set-Content -LiteralPath (Join-Path $SaveDir 'restore-to.txt') -Value $liveSha -Encoding ASCII
# * The owner goes in a FILE, not a constant in both scripts.
# agent-swap-out.ps1 refuses a marker that does not name it, so a $Who edited
# here and not there strands the endpoint: the body cannot be put back and the
# marker cannot be removed. That mismatch was live for a moment on 2026-11-10
# (in 'order25-verify', out 'etw-callback-cost') and was caught only by reading
# both files before swapping. Writing it once removes the hand-synced pair.
Set-Content -LiteralPath (Join-Path $SaveDir 'owner.txt') -Value $Who -Encoding ASCII
$shaFile = Join-Path $Dir 'agent.sha256'
if (Test-Path -LiteralPath $shaFile) {
  Copy-Item -LiteralPath $shaFile -Destination (Join-Path $SaveDir 'agent.sha256.released') -Force
}

# ---- the marker: what / why / until / who, one line ----------------------
# Written before the swap, so a reader who finds a strange version mid-swap has
# the note already. Removed by agent-swap-out.ps1.
#
# * Everything except $Why is DERIVED. The version used to be a literal here and
# went stale the first time this script was reused (2026-11-09).
if ($Why -match '[0-9]+\.[0-9]+\.[0-9]+') {
  Die ("`$Why contains a version string ('" + $Why + "'). Take it out: the version is read from build-info.txt, and one written by hand goes stale without anything noticing.")
}
$line = ("swapped edr-agent.exe to hand build {0} (sha256 {1}, built {2}, source {3}) -- {4} -- until {5} -- {6} -- restore: scripts/agent-swap-out.ps1, released body kept at {7}" -f `
         $info['version'], $builtSha, $info['built_utc'], $info['source_rev'], $Why, $Until, $Who, $saved)
Set-Content -LiteralPath $Marker -Value $line -Encoding ASCII
Say ("wrote {0}" -f $Marker)
Say ("  " + $line)

# ---- stop, swap, start ---------------------------------------------------
Say ""
Say ("stopping service {0}" -f $Svc)
& sc.exe stop $Svc 2>&1 | Out-Null
$gone = $false
for ($i = 0; $i -lt 60; $i++) {
  Start-Sleep -Seconds 1
  $a = Get-Process -Name 'edr-agent' -ErrorAction SilentlyContinue
  $w = Get-Process -Name 'edr-watchdog' -ErrorAction SilentlyContinue
  if ($null -eq $a -and $null -eq $w) { $gone = $true; break }
}
Say ("both processes gone = {0} (after {1}s)" -f $gone, ($i + 1))
if (-not $gone) {
  # Do not force-kill: the exe stays locked, the copy below fails halfway, and
  # the endpoint is left with a body nobody can name.
  Say "[!] still running; restoring the marker state and leaving the body alone"
  Remove-Item -LiteralPath $Marker -Force -ErrorAction SilentlyContinue
  & sc.exe start $Svc 2>&1 | Out-Null
  Die "service did not stop within 60s; nothing was swapped"
}

# * $ErrorActionPreference is 'Continue', so a failed copy does NOT stop this
# script. Checking the hash and ONLY THEN writing agent.sha256 is what keeps a
# half-written or unchanged body from being announced as a successful swap --
# which would either report false tampering or leave the agent unable to start.
$copyErr = $null
Copy-Item -LiteralPath $Built -Destination $live -Force -ErrorVariable copyErr -ErrorAction SilentlyContinue
$nowSha = ''
if (Test-Path -LiteralPath $live) { $nowSha = (Get-FileHash -LiteralPath $live -Algorithm SHA256).Hash.ToLower() }
Say ("copied build over the live body; sha256={0} match={1}" -f $nowSha, ($nowSha -eq $builtSha))
if ($nowSha -ne $builtSha) {
  Say ("[!] the copy did not take" + $(if ($copyErr) { ": " + ("" + $copyErr[0]) } else { "" }))
  # Put the released body and its hash back before restarting, and take the
  # marker down: the endpoint must not be left advertising a swap that failed.
  Copy-Item -LiteralPath $saved -Destination $live -Force -ErrorAction SilentlyContinue
  $backSha = ''
  if (Test-Path -LiteralPath $live) { $backSha = (Get-FileHash -LiteralPath $live -Algorithm SHA256).Hash.ToLower() }
  Say ("restored the released body; sha256={0} match={1}" -f $backSha, ($backSha -eq $liveSha))
  if (Test-Path -LiteralPath (Join-Path $SaveDir 'agent.sha256.released')) {
    Copy-Item -LiteralPath (Join-Path $SaveDir 'agent.sha256.released') -Destination $shaFile -Force -ErrorAction SilentlyContinue
  } else {
    Set-Content -LiteralPath $shaFile -Value $liveSha -Encoding ASCII
  }
  Remove-Item -LiteralPath $Marker -Force -ErrorAction SilentlyContinue
  & sc.exe start $Svc 2>&1 | Out-Null
  if ($backSha -ne $liveSha) {
    Die ("THE BODY IS NEITHER THE BUILD NOR THE RELEASED ONE. The released body is at " + $saved + " -- restore it by hand.")
  }
  Die "nothing was swapped; the released body and its hash are back and the marker is removed"
}
# agent.sha256 must follow the body, or the start-up integrity check reports the
# swap as tampering (binary_modified). Written only after the hash matched.
Set-Content -LiteralPath $shaFile -Value $builtSha -Encoding ASCII
Say ("agent.sha256 = {0}" -f (Get-Content -LiteralPath $shaFile -Raw).Trim())

Say ("starting service {0}" -f $Svc)
& sc.exe start $Svc 2>&1 | Out-Null
$up = $null
for ($i = 0; $i -lt 60; $i++) {
  Start-Sleep -Seconds 1
  $up = Get-Process -Name 'edr-agent' -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($null -ne $up) { break }
}
if ($null -eq $up) { Die "the agent did not come back within 60s. The released body is at $saved" }
Say ("agent pid={0} start={1}" -f $up.Id, $up.StartTime.ToUniversalTime().ToString('o'))
Say ("running sha256={0} is_the_build={1}" -f `
     (Get-FileHash -LiteralPath $up.Path -Algorithm SHA256).Hash.ToLower(), `
     ((Get-FileHash -LiteralPath $up.Path -Algorithm SHA256).Hash.ToLower() -eq $builtSha))

# ---- did it actually start, and did the pin take? ------------------------
Start-Sleep -Seconds 20
$al = Join-Path $Dir 'logs\agent.log'
if (Test-Path -LiteralPath $al) {
  Say ""
  Say "--- agent log tail (ASCII-filtered; version / updater / integrity) ---"
  $hits = Get-Content -LiteralPath $al -Tail 400 -Encoding UTF8 |
          Where-Object { $_ -match '"version"|updater|binary_modified|integrity|ERROR' } |
          Select-Object -Last 10
  foreach ($l in $hits) { Say ("  " + (("$l") -replace '[^\x20-\x7E]', '.')) }
}
Say ""
Say ("agent_etw_sessions={0} (expected 9 once it has settled)" -f `
     (& logman.exe query -ets 2>&1 | Select-String -SimpleMatch 'EDR-Agent-').Count)
Say "REMEMBER: scripts/agent-swap-out.ps1 restores the released body and removes the marker"

Emit
exit 0
