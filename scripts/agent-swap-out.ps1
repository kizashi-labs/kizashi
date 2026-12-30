# agent-swap-out.ps1
#
# Put the released body back and remove the marker that scripts/agent-swap-in.ps1
# left. Run this when the measurement ends.
#
# **A session that walks away from a swapped endpoint has happened twice** (the
# verify-EC2 markers of 2026-10-05 and 10-06). The next reader cannot tell "being
# worked on" from "abandoned", so they wait. This script is the other half.
#
# Send with deploy/scripts/ssm-run-ps.sh <instance-id> <this file> 600.
# ASCII only. Report comes back base64.
#
# It restores by SHA, not by name: the file to go back is the one whose hash
# matches restore-to.txt, written by swap-in before anything changed. A restore
# that trusted a filename would happily put back whatever is sitting there.
$ErrorActionPreference = 'Continue'

$Dir     = 'C:\Program Files\EDR Agent'
$Root    = 'C:\edr-etwcost'
$SaveDir = Join-Path $Root 'released'
$Marker  = Join-Path $Dir '.manual-change'
$Svc     = 'EDRWatchdog'
# * The owner is READ from what swap-in wrote, never duplicated here.
# A constant in both files has to be edited twice, and editing only swap-in
# strands the endpoint: this script refuses a marker that does not name $Who,
# so the body cannot be put back and the marker cannot be removed. That is
# exactly what a 2026-11-10 edit produced ('order25-verify' here, the old name
# there); it was caught by reading both files before swapping, not by a check.
$Who     = ''

$report = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $report.Add($s) | Out-Null }
function Emit {
  $t = ($report -join "`n")
  Write-Output ("REPORT_B64:" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($t)))
}
function Die([string]$s) { Say ("[!] " + $s); Emit; exit 1 }

Say ("agent-swap-out host={0} utc={1}" -f $env:COMPUTERNAME, (Get-Date).ToUniversalTime().ToString('o'))

# ---- who swapped: read it, do not assume ---------------------------------
$ownerFile = Join-Path $SaveDir 'owner.txt'
if (Test-Path -LiteralPath $ownerFile) {
  $Who = (Get-Content -LiteralPath $ownerFile -Raw -ErrorAction SilentlyContinue).Trim()
}
if ($Who -eq '') {
  Say ("[!] no owner in {0}" -f $ownerFile)
  Die "cannot say who swapped this endpoint, so cannot tell our marker from another session's. Read the marker by hand and decide."
}
Say ("owner (from {0}) = {1}" -f $ownerFile, $Who)

# ---- only remove a marker that is ours -----------------------------------
if (Test-Path -LiteralPath $Marker) {
  $m = (Get-Content -LiteralPath $Marker -Raw -ErrorAction SilentlyContinue)
  Say ("marker: " + (("$m") -replace '[^\x20-\x7E]', '.').Trim())
  if ("$m" -notmatch [regex]::Escape($Who)) {
    Die "the marker is not ours ($Who is not in it). Not removing it, and not swapping."
  }
} else {
  Say "[!] no marker. Continuing, because the body still has to go back, but say so: either it was removed by hand or swap-in never completed."
}

$want = ''
$restoreTo = Join-Path $SaveDir 'restore-to.txt'
if (Test-Path -LiteralPath $restoreTo) { $want = (Get-Content -LiteralPath $restoreTo -Raw).Trim().ToLower() }
if ($want -eq '') { Die "no restore-to.txt in $SaveDir; cannot say which body to put back" }
Say ("want to restore sha256={0}" -f $want)

$src = $null
foreach ($f in (Get-ChildItem -LiteralPath $SaveDir -Filter '*.exe' -ErrorAction SilentlyContinue)) {
  if ((Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLower() -eq $want) { $src = $f.FullName; break }
}
if ($null -eq $src) { Die "no saved body in $SaveDir hashes to $want" }
Say ("restoring from {0}" -f $src)

$live = Join-Path $Dir 'edr-agent.exe'
$liveSha = (Get-FileHash -LiteralPath $live -Algorithm SHA256).Hash.ToLower()
Say ("live before = {0}" -f $liveSha)
if ($liveSha -eq $want) {
  Say "the live body is already the released one; only the marker and the sha file need attention"
} else {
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
    & sc.exe start $Svc 2>&1 | Out-Null
    Die "service did not stop within 60s; the hand build is STILL IN PLACE and the marker is still there"
  }
  Copy-Item -LiteralPath $src -Destination $live -Force
  $nowSha = (Get-FileHash -LiteralPath $live -Algorithm SHA256).Hash.ToLower()
  Say ("restored; live sha256={0} match={1}" -f $nowSha, ($nowSha -eq $want))
  if ($nowSha -ne $want) { Die "the restore did not take. The released body is still at $src" }
}

# agent.sha256 must follow the body back, or the integrity check reports the
# restored (correct) body as tampering.
$shaFile = Join-Path $Dir 'agent.sha256'
$savedShaFile = Join-Path $SaveDir 'agent.sha256.released'
if (Test-Path -LiteralPath $savedShaFile) {
  Copy-Item -LiteralPath $savedShaFile -Destination $shaFile -Force
} else {
  Set-Content -LiteralPath $shaFile -Value $want -Encoding ASCII
}
Say ("agent.sha256 = {0}" -f (Get-Content -LiteralPath $shaFile -Raw).Trim())

$running = Get-Process -Name 'edr-agent' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($null -eq $running) {
  Say ("starting service {0}" -f $Svc)
  & sc.exe start $Svc 2>&1 | Out-Null
  for ($i = 0; $i -lt 60; $i++) {
    Start-Sleep -Seconds 1
    $running = Get-Process -Name 'edr-agent' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $running) { break }
  }
}
if ($null -eq $running) { Die "the agent did not come back. The released body is in place at $live" }
$runSha = (Get-FileHash -LiteralPath $running.Path -Algorithm SHA256).Hash.ToLower()
Say ("agent pid={0} start={1}" -f $running.Id, $running.StartTime.ToUniversalTime().ToString('o'))
Say ("running sha256={0} is_released={1}" -f $runSha, ($runSha -eq $want))

# ---- the marker goes last ------------------------------------------------
# Only after the body is actually back: a marker removed first would advertise
# a restored endpoint that is still running the hand build.
if ($runSha -ne $want) { Die "running body is not the released one; leaving the marker in place" }
Remove-Item -LiteralPath $Marker -Force -ErrorAction SilentlyContinue
Say ("marker present after removal = {0} (must be False)" -f (Test-Path -LiteralPath $Marker))

# ---- discard the build we just took out ----------------------------------
# agent-build-remote.sh leaves the exe in built\ on purpose, and this script
# used to leave it there too -- so every measurement left a 16MB body that
# NOBODY OWNS on the endpoint, and the next agent-swap-in.ps1 installs whatever
# is there (the shape of #1249). Measured 2026-11-23: after a clean swap-out the
# endpoint still held 1.4.52-rc.ovf and it had to be removed by hand.
#
# * The subject is a HASH, not a path: $liveSha is what was installed when this
# script started, i.e. the build being swapped out. A discard by filename would
# delete whatever is sitting there, including another session's build.
#
# * Only on the path that actually restored. When the live body was already the
# released one ($liveSha -eq $want), this script did not swap anything out, so
# it cannot say that the exe in built\ is the one it removed.
#
# * released\ is NOT touched: that is the rollback material, and clearing
# C:\edr-etwcost as a whole is the owner's decision (doc 24-10).
#
# * DELETED, not moved to a spent\ directory. Moving reaches the same goal for
# one run and then rebuilds the problem: spent\ accumulates bodies nobody owns,
# and "whose is this, and may I remove it?" comes back with more copies to ask
# about. A second measurement window does not need the file kept either -- this
# runs at the END of a measurement, and two windows on one build simply do not
# swap out in between. If the same build IS wanted again, agent-build-remote.sh
# with the same rev produces it, and build-info.txt named that rev.
#
# * The released body is covered without a check of its own: the subject is
# $liveSha (the hand build), and the released body hashes to $want, so a
# released body sitting in built\ fails the "is it the build we swapped out"
# comparison and is left alone.
#
# * It is a FUNCTION IN THIS FILE, not a sibling script. deploy/scripts/
# ssm-run-ps.sh sends ONE .ps1 and runs it as a scriptblock, so a helper file
# would simply not be on the endpoint -- the call would take the "not here"
# branch every time and the leftover would survive, quietly.
#
# The markers below are read by scripts/tests/agent-swap-out-discard.ps1, which
# extracts exactly this region and exercises it against scratch directories.
# Keep them on their own lines.
# >>> remove-hand-build
function Remove-HandBuild {
  # Returns the lines to report. Removes built\edr-agent.exe + build-info.txt
  # only when the exe IS $Sha and the live body is NOT.
  param([string]$Sha, [string]$BuiltDir, [string]$LiveBody)
  $out = New-Object System.Collections.Generic.List[string]
  $Sha = ("$Sha").Trim().ToLower()
  if ($Sha -notmatch '^[0-9a-f]{64}$') {
    $out.Add("[!] not a sha256: '" + $Sha + "'; not discarding") | Out-Null
    return $out
  }
  $exe = Join-Path $BuiltDir 'edr-agent.exe'
  if (-not (Test-Path -LiteralPath $exe)) {
    $out.Add("nothing to discard: " + $exe + " is not there") | Out-Null
    return $out
  }
  $have = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLower()
  $out.Add(("built = {0} sha256={1}" -f $exe, $have)) | Out-Null
  if ($have -ne $Sha) {
    $out.Add("[!] not the build that was swapped out (wanted " + $Sha +
             "); leaving it alone, it belongs to someone else") | Out-Null
    return $out
  }
  # The live body must NOT be this build: discarding the source of a body that
  # is still installed takes away the only copy of what is running.
  $lv = ''
  if (Test-Path -LiteralPath $LiveBody) {
    $lv = (Get-FileHash -LiteralPath $LiveBody -Algorithm SHA256).Hash.ToLower()
  }
  if ($lv -eq $Sha) {
    $out.Add("[!] the live body IS this build; the endpoint is still swapped, not discarding") | Out-Null
    return $out
  }
  Remove-Item -LiteralPath $exe -Force -ErrorAction SilentlyContinue
  # build-info.txt is the exe's receipt, and agent-swap-in.ps1 reads it to decide
  # what "the build" is. Leaving it would describe a body that is gone.
  $info = Join-Path $BuiltDir 'build-info.txt'
  if (Test-Path -LiteralPath $info) { Remove-Item -LiteralPath $info -Force -ErrorAction SilentlyContinue }
  $a = Test-Path -LiteralPath $exe
  $b = Test-Path -LiteralPath $info
  $out.Add(("discarded; exe present={0} build-info present={1} (both must be False)" -f $a, $b)) | Out-Null
  if ($a -or $b) { $out.Add("[!] something is still there; remove it by hand") | Out-Null }
  return $out
}
# <<< remove-hand-build

if ($liveSha -ne $want) {
  Say ""
  Say ("discarding the build that was swapped out (sha256 {0})" -f $liveSha)
  foreach ($l in (Remove-HandBuild -Sha $liveSha -BuiltDir (Join-Path $Root 'built') -LiveBody $live)) {
    Say ("  " + (("$l") -replace '[^\x20-\x7E]', '.'))
  }
} else {
  Say "not discarding any build: nothing was swapped out on this run"
}

Start-Sleep -Seconds 15
$al = Join-Path $Dir 'logs\agent.log'
if (Test-Path -LiteralPath $al) {
  Say ""
  Say "--- agent log tail (ASCII-filtered) ---"
  foreach ($l in (Get-Content -LiteralPath $al -Tail 300 -Encoding UTF8 |
                  Where-Object { $_ -match '"version"|updater|binary_modified|integrity|ERROR' } |
                  Select-Object -Last 8)) {
    Say ("  " + (("$l") -replace '[^\x20-\x7E]', '.'))
  }
}
Say ""
Say ("agent_etw_sessions={0} (expected 9 once settled)" -f `
     (& logman.exe query -ets 2>&1 | Select-String -SimpleMatch 'EDR-Agent-').Count)

Emit
exit 0
