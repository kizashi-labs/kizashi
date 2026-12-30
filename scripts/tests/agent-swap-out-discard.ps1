# Measure the "discard the build that was swapped out" part of
# scripts/agent-swap-out.ps1.
#
# !! THIS TEST DOES NOT RUN IN CI. It is PowerShell, and the runners are ubuntu
# (unlike scripts/tests/*.sh, which Go wrappers in server/internal/envcheck call).
# Run it on a Windows box:
#
#   powershell -ExecutionPolicy Bypass -File scripts\tests\agent-swap-out-discard.ps1
#
# !! ASCII ONLY, like every other .ps1 here. Windows PowerShell 5.1 reads a
# BOM-less .ps1 as the system ANSI codepage, so UTF-8 Japanese in a comment
# turns into parse errors ("Unexpected token '}'") rather than mojibake. Hit for
# real while writing this file.
#
# !! It EXTRACTS THE SHIPPED REGION and runs that. A copy of the logic would
# mean only the copy is correct -- the shape that stranded an endpoint when $Who
# lived in both swap-in and swap-out. So this reads between the
# "# >>> remove-hand-build" and "# <<< remove-hand-build" markers and defines it
# with Invoke-Expression: what is measured IS what ships.
#
# It touches neither a real endpoint nor C:\edr-etwcost -- only throwaway temp
# directories.
$ErrorActionPreference = 'Continue'

$root = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
$src = Join-Path $root 'scripts\agent-swap-out.ps1'
if (-not (Test-Path -LiteralPath $src)) { Write-Output ("NG   no " + $src); exit 2 }

$text = Get-Content -LiteralPath $src -Raw
$b = $text.IndexOf('# >>> remove-hand-build')
$e = $text.IndexOf('# <<< remove-hand-build')
if ($b -lt 0 -or $e -lt 0 -or $e -le $b) {
  Write-Output "NG   the remove-hand-build markers are gone from agent-swap-out.ps1"
  Write-Output "     (this test extracts the shipped region; without the markers there is nothing to measure)"
  exit 1
}
Invoke-Expression $text.Substring($b, $e - $b)
if (-not (Get-Command Remove-HandBuild -ErrorAction SilentlyContinue)) {
  Write-Output "NG   Remove-HandBuild is not defined by that region"
  exit 1
}

$pass = 0
$fail = 0
function Ok([string]$m) { $script:pass++; Write-Output ("  ok   " + $m) }
function Ng([string]$m) { $script:fail++; Write-Output ("  NG   " + $m) }

# A throwaway built\ and live body. The sha256 follows the CONTENT, so a
# different string is a different build.
#
# !! Pass '' for "no build in built\", NOT $null: a [string] parameter binds
# $null to the empty string, so a $null test here let the empty-built\ case
# create a ZERO-BYTE exe instead -- and the case then measured "refuses a build
# it does not recognise" while claiming to measure "built\ is empty". Caught by
# running it.
function New-Box([string]$builtBody, [string]$liveBody) {
  $d = Join-Path ([IO.Path]::GetTempPath()) ("swapout-" + [Guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path (Join-Path $d 'built') -Force | Out-Null
  New-Item -ItemType Directory -Path (Join-Path $d 'live') -Force | Out-Null
  if ($builtBody -ne '') {
    Set-Content -LiteralPath (Join-Path $d 'built\edr-agent.exe') -Value $builtBody -Encoding ASCII -NoNewline
    Set-Content -LiteralPath (Join-Path $d 'built\build-info.txt') -Value 'version=1.4.99-rc.test' -Encoding ASCII
  }
  Set-Content -LiteralPath (Join-Path $d 'live\edr-agent.exe') -Value $liveBody -Encoding ASCII -NoNewline
  return $d
}
function Get-Sha([string]$p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLower() }
function Test-Gone([string]$d) {
  $a = Test-Path -LiteralPath (Join-Path $d 'built\edr-agent.exe')
  $b2 = Test-Path -LiteralPath (Join-Path $d 'built\build-info.txt')
  return ((-not $a) -and (-not $b2))
}
function Invoke-Discard([string]$d, [string]$sha) {
  return (Remove-HandBuild -Sha $sha -BuiltDir (Join-Path $d 'built') -LiveBody (Join-Path $d 'live\edr-agent.exe'))
}

# 1. The build that was swapped out, live is something else -> both files go.
$d = New-Box 'HAND-BUILD' 'RELEASED'
$r = Invoke-Discard $d (Get-Sha (Join-Path $d 'built\edr-agent.exe'))
if (Test-Gone $d) { Ok "discards the build that was swapped out (exe and build-info.txt)" }
else { Ng ("the build is still there: " + ($r -join ' | ')) }
Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue

# 2. !! built\ holds a DIFFERENT build -> leave it (never delete someone else's).
#
# !! The sha passed here must match NEITHER built\ NOR the live body. Passing
# the live body's sha let this case pass with the hash comparison deleted: the
# live check refused it instead, so one guard masked the absence of the other.
# Caught by removing the hash comparison on purpose and watching this stay green.
$r = $null
$d = New-Box 'SOMEONE-ELSES-BUILD' 'RELEASED'
$r = Invoke-Discard $d ('a' * 64)
if (Test-Path -LiteralPath (Join-Path $d 'built\edr-agent.exe')) { Ok "leaves a build that is not the one swapped out" }
else { Ng ("**deleted someone else's build.** The subject is supposed to be the hash: " + ($r -join ' | ')) }
Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue

# 3. !! The live body IS that build (endpoint still swapped) -> leave it.
#    Otherwise this throws away the only copy of what is running.
$d = New-Box 'HAND-BUILD' 'HAND-BUILD'
$r = Invoke-Discard $d (Get-Sha (Join-Path $d 'built\edr-agent.exe'))
if (Test-Path -LiteralPath (Join-Path $d 'built\edr-agent.exe')) { Ok "leaves the build while the endpoint is still swapped" }
else { Ng ("**deleted the copy of the running body.** There would be no way back: " + ($r -join ' | ')) }
Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue

# 4. built\ empty -> say so, do not fail.
$d = New-Box '' 'RELEASED'
$r = Invoke-Discard $d ('0' * 64)
if (($r -join ' ') -match 'nothing to discard') { Ok "an empty built\ is a no-op, not a failure" }
else { Ng ("unexpected report for an empty built\: " + ($r -join ' | ')) }
Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue

# 5. Anything that is not a sha256 is refused, before any file is touched.
$d = New-Box 'HAND-BUILD' 'RELEASED'
$r = Invoke-Discard $d 'not-a-hash'
if ((Test-Path -LiteralPath (Join-Path $d 'built\edr-agent.exe')) -and (($r -join ' ') -match 'not a sha256')) {
  Ok "refuses a value that is not a sha256"
} else { Ng ("deleting on an empty or malformed value: " + ($r -join ' | ')) }
Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue

# 6. The caller's own guard: a run that restored NOTHING must not discard.
#    That lives in the call site, not the function, so it is measured in the text.
if (($text -match [regex]::Escape('if ($liveSha -ne $want) {')) -and
    ($text -match 'not discarding any build: nothing was swapped out')) {
  Ok "the call site skips the discard when nothing was swapped out"
} else {
  Ng "**the `$liveSha -ne `$want guard is missing.** A run that restored nothing would go and clear built\"
}

Write-Output ("pass=" + $pass + " fail=" + $fail)
if ($fail -gt 0) { exit 1 }
exit 0
