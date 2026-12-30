# probe-kernelfile-delete-etw.ps1
#
# Which Microsoft-Windows-Kernel-File event carries a file deletion?
#
# The agent subscribes to DELETE_PATH(0x400) / RENAME_SETLINK_PATH(0x800) only and
# consumes event IDs 26 / 27 (agent/internal/platform/windows/pipe_etw.go). The
# steady-state miss in the Windows file-actor join is the SSM Agent temp file
#   C:\ProgramData\Amazon\SSM\InstanceData\<iid>\channels\health\tmp\surveyor-<N>
# whose deletion never shows up as event 26. This script takes a WIDER keyword mask
# on the same provider and counts which event IDs actually carry that path, plus a
# controlled reproduction of three delete APIs.
#
# Send with: deploy/scripts/ssm-run-ps.sh <instance-id> scripts/probe-kernelfile-delete-etw.ps1 <timeout>
# ASCII only (AWS CLI decodes the paramfile as cp932). Report comes back base64.
#
# SAFETY: the ETW session gets a unique name and is torn down in a finally block;
# an ETW session that outlives its process stays registered in the OS and silently
# breaks the next start (see waitPlatformShutdown). The agent's own sessions
# (EDR-Agent-*) are never touched.

$ErrorActionPreference = 'Continue'

# ---- knobs ------------------------------------------------------------------
# 0x1c90 = CREATE(0x80) | FILENAME(0x10) | DELETE_PATH(0x400)
#          | RENAME_SETLINK_PATH(0x800) | CREATE_NEW_FILE(0x1000)
#        = the agent's own mask (0x1c80) plus FILENAME.
#
# WORK OUT THE MASK WITH A BITWISE AND, DO NOT READ IT BY EYE. This probe first ran
# four windows (476 s) on 0x810 believing that was FILENAME|DELETE_PATH|RENAME -- but
# 0x810 & 0x400 == 0, so those windows never subscribed to event 26 and the probe
# reported "DeletePath never fires", which is wrong. The three keywords are 0xc10.
# Measured 2026-11-03: 0x400 ALONE does emit event 26 (7 of the 9 delete APIs below);
# there is no CREATE dependency. See section 12-6 of
# docs/results/live-20261008-windows-file-actor-shelf-overflow.md.
#
# Same lesson for the controls: change ONE bit at a time. The MoveFileW positive
# control only proves 0x800 took effect -- it says nothing about 0x400.
$Keywords    = '0x1c90'
$DurationSec = 150
$MaxSamples  = 14
$RoundsAt    = @(15, 75)   # seconds into the window where the API repro runs
$VolumeRuns  = 0           # extra FILENAME-only windows, to price the keyword
$VolumeSec   = 60

$provider = '{edd08927-9cc4-4e65-b970-c2560fb5c289}'
$stamp    = (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmmss')
$session  = "EDR-Probe-KernelFile-$stamp"
$dir      = Join-Path $env:windir "Temp\edrprobe-$stamp"
$etl      = Join-Path $dir 'kf.etl'
$dump     = Join-Path $dir 'kf.xml'
$summary  = Join-Path $dir 'kf-summary.txt'

$report = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $report.Add($s) | Out-Null }

Say "probe-kernelfile-delete-etw"
Say ("host={0} utc={1}" -f $env:COMPUTERNAME, (Get-Date).ToUniversalTime().ToString('o'))
Say ("provider=Microsoft-Windows-Kernel-File keywords={0} duration={1}s" -f $Keywords, $DurationSec)
Say ("session={0} probe_pid={1}" -f $session, $PID)
Say ""

# ---- delete-API reproduction ------------------------------------------------
$src = @'
using System;
using System.Runtime.InteropServices;
public static class EdrProbeApi {
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "DeleteFileW")]
  public static extern bool DeleteFileW(string path);
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "CreateFileW")]
  public static extern IntPtr CreateFileW(string path, uint access, uint share, IntPtr sa,
                                          uint disposition, uint flags, IntPtr template);
  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern bool CloseHandle(IntPtr h);
  [StructLayout(LayoutKind.Sequential)]
  public struct DispositionInfo { public byte DeleteFile; }
  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern bool SetFileInformationByHandle(IntPtr h, int cls,
                                                       ref DispositionInfo info, uint size);
  [StructLayout(LayoutKind.Sequential)]
  public struct DispositionInfoEx { public uint Flags; }
  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern bool SetFileInformationByHandle(IntPtr h, int cls,
                                                       ref DispositionInfoEx info, uint size);
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "MoveFileW")]
  public static extern bool MoveFileW(string from, string to);
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "RemoveDirectoryW")]
  public static extern bool RemoveDirectoryW(string path);

  const uint DELETE_ACCESS = 0x00010000;
  const uint GENERIC_WRITE = 0x40000000;
  const uint SHARE_ALL     = 0x00000007;
  const uint OPEN_EXISTING = 3;
  const uint CREATE_ALWAYS = 2;
  const uint DELETE_ON_CLOSE = 0x04000000;
  const int  FileDispositionInfo = 4;

  // B: CreateFile with FILE_FLAG_DELETE_ON_CLOSE on an existing file, then close.
  public static int DeleteOnClose(string path) {
    IntPtr h = CreateFileW(path, DELETE_ACCESS, SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, DELETE_ON_CLOSE, IntPtr.Zero);
    if (h == new IntPtr(-1)) return Marshal.GetLastWin32Error();
    CloseHandle(h);
    return 0;
  }
  // C: open for DELETE, set FileDispositionInformation, then close (what DeleteFileW
  //    does internally, but with the handle lifetime under our control).
  public static int DispositionOnClose(string path) {
    IntPtr h = CreateFileW(path, DELETE_ACCESS, SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
    if (h == new IntPtr(-1)) return Marshal.GetLastWin32Error();
    DispositionInfo info = new DispositionInfo();
    info.DeleteFile = 1;
    bool ok = SetFileInformationByHandle(h, FileDispositionInfo, ref info, (uint)Marshal.SizeOf(info));
    int err = ok ? 0 : Marshal.GetLastWin32Error();
    CloseHandle(h);
    return err;
  }
  // F: same as C but FileDispositionInfoEx (class 21) with POSIX semantics, which is
  //    what modern callers (and DeleteFileW on recent builds) may take.
  public static int DispositionExPosix(string path) {
    IntPtr h = CreateFileW(path, DELETE_ACCESS, SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
    if (h == new IntPtr(-1)) return Marshal.GetLastWin32Error();
    DispositionInfoEx info = new DispositionInfoEx();
    info.Flags = 0x00000001 | 0x00000002; // DELETE | POSIX_SEMANTICS
    bool ok = SetFileInformationByHandle(h, 21, ref info, (uint)Marshal.SizeOf(info));
    int err = ok ? 0 : Marshal.GetLastWin32Error();
    CloseHandle(h);
    return err;
  }
  // G: delete while a second handle keeps the file open -> unlink happens at last close.
  public static int DeleteWithSecondHandle(string path) {
    IntPtr keep = CreateFileW(path, GENERIC_WRITE, SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
    if (keep == new IntPtr(-1)) return Marshal.GetLastWin32Error();
    bool ok = DeleteFileW(path);
    int err = ok ? 0 : Marshal.GetLastWin32Error();
    CloseHandle(keep);
    return err;
  }
}
'@

try {
  Add-Type -TypeDefinition $src -Language CSharp -ErrorAction Stop
  $apiOk = $true
} catch {
  Say ("[!] Add-Type failed: {0}" -f $_.Exception.Message)
  $apiOk = $false
}

function Invoke-Repro([int]$round) {
  if (-not $apiOk) { return }
  $names = [ordered]@{
    'A-delfilew'      = { param($p) [void][EdrProbeApi]::DeleteFileW($p) }
    'B-delonclose'    = { param($p) [void][EdrProbeApi]::DeleteOnClose($p) }
    'C-disposition'   = { param($p) [void][EdrProbeApi]::DispositionOnClose($p) }
    'D-netfiledelete' = { param($p) [IO.File]::Delete($p) }
    'E-cmddel'        = { param($p) & cmd.exe /c del /f /q $p 2>&1 | Out-Null }
    'F-dispositionex' = { param($p) [void][EdrProbeApi]::DispositionExPosix($p) }
    'G-secondhandle'  = { param($p) [void][EdrProbeApi]::DeleteWithSecondHandle($p) }
    # H is the POSITIVE CONTROL for the 0x800 half of the mask: a plain rename must
    # show up as 27/28. Without it, "no 26" could just mean the mask never took.
    'H-renamefile'    = { param($p) [void][EdrProbeApi]::MoveFileW($p, ($p + '.moved')) }
  }
  foreach ($k in $names.Keys) {
    $p = Join-Path $dir ("edrprobe-{0}-r{1}.tmp" -f $k, $round)
    try {
      [IO.File]::WriteAllText($p, 'x')
      Start-Sleep -Milliseconds 120
      & $names[$k] $p
      Start-Sleep -Milliseconds 120
      $left = Test-Path -LiteralPath $p
      Say ("repro round={0} method={1} gone={2}" -f $round, $k, (-not $left))
      if ($left) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue }
      Remove-Item -LiteralPath ($p + '.moved') -Force -ErrorAction SilentlyContinue
    } catch {
      Say ("repro round={0} method={1} ERROR {2}" -f $round, $k, $_.Exception.Message)
    }
  }
  # I: directory removal (RemoveDirectoryW), a different unlink path than files.
  try {
    $d = Join-Path $dir ("edrprobe-I-rmdir-r{0}" -f $round)
    New-Item -ItemType Directory -Path $d -Force | Out-Null
    Start-Sleep -Milliseconds 120
    [void][EdrProbeApi]::RemoveDirectoryW($d)
    Start-Sleep -Milliseconds 120
    Say ("repro round={0} method=I-rmdir gone={1}" -f $round, (-not (Test-Path -LiteralPath $d)))
  } catch {
    Say ("repro round={0} method=I-rmdir ERROR {1}" -f $round, $_.Exception.Message)
  }
}

# ---- trace ------------------------------------------------------------------
$started = $false
try {
  New-Item -ItemType Directory -Path $dir -Force | Out-Null

  $create = & logman.exe create trace $session -p $provider $Keywords 0xff `
              -o $etl -ets -bs 64 -nb 32 128 -max 2048 2>&1
  Say ("logman create: {0}" -f (($create | Where-Object { $_ -match '\S' }) -join ' / '))
  if ($LASTEXITCODE -ne 0) { throw "logman create failed (exit $LASTEXITCODE)" }
  $started = $true

  $t0 = Get-Date
  foreach ($at in $RoundsAt) {
    $wait = $at - ((Get-Date) - $t0).TotalSeconds
    if ($wait -gt 0) { Start-Sleep -Seconds ([int][Math]::Ceiling($wait)) }
    Invoke-Repro -round ($RoundsAt.IndexOf($at) + 1)
  }
  $rest = $DurationSec - ((Get-Date) - $t0).TotalSeconds
  if ($rest -gt 0) { Start-Sleep -Seconds ([int][Math]::Ceiling($rest)) }
  $elapsed = ((Get-Date) - $t0).TotalSeconds
  Say ("window_sec={0:N1}" -f $elapsed)
} catch {
  Say ("[!] trace setup failed: {0}" -f $_.Exception.Message)
} finally {
  if ($started) {
    $stop = & logman.exe stop $session -ets 2>&1
    Say ("logman stop: {0}" -f (($stop | Where-Object { $_ -match '\S' }) -join ' / '))
    # -ets sessions are removed by stop; delete anyway and ignore the expected error.
    & logman.exe delete $session -ets 2>&1 | Out-Null
  }
  $left = & logman.exe query -ets 2>&1 | Select-String -SimpleMatch 'EDR-Probe-KernelFile'
  if ($left) {
    Say "[!!] PROBE SESSION STILL REGISTERED:"
    foreach ($l in $left) { Say ("     {0}" -f $l.ToString().Trim()) }
  } else {
    Say "cleanup: no EDR-Probe-KernelFile session left in logman query -ets"
  }
}

# ---- decode -----------------------------------------------------------------
if (Test-Path -LiteralPath $etl) {
  Say ("etl_bytes={0}" -f (Get-Item -LiteralPath $etl).Length)
  $tp = & tracerpt.exe $etl -o $dump -of XML -summary $summary -y 2>&1
  Say ("tracerpt: {0}" -f (($tp | Where-Object { $_ -match '\S' }) -join ' / '))
}

$byId     = @{}
$survById = @{}
$probeHit = @{}
$rawXml   = New-Object System.Collections.Generic.List[string]
$family   = @{}
$total    = 0

if (Test-Path -LiteralPath $dump) {
  $sr = New-Object System.IO.StreamReader($dump, $true)
  try {
    $buf = New-Object System.Text.StringBuilder
    $inEvent = $false
    while ($null -ne ($line = $sr.ReadLine())) {
      if (-not $inEvent) {
        $i = $line.IndexOf('<Event')
        if ($i -lt 0) { continue }
        $inEvent = $true
        [void]$buf.Clear()
        [void]$buf.Append($line.Substring($i))
      } else {
        [void]$buf.Append(' ')
        [void]$buf.Append($line.Trim())
      }
      if ($buf.ToString().IndexOf('</Event>') -lt 0) { continue }
      $inEvent = $false
      $x = $buf.ToString()
      $total++
      $id = '?'
      $m = [regex]::Match($x, '<EventID[^>]*>(\d+)</EventID>')
      if ($m.Success) { $id = $m.Groups[1].Value }
      else {
        $m = [regex]::Match($x, '<EventID[^>]*\sValue="(\d+)"')
        if ($m.Success) { $id = $m.Groups[1].Value }
      }
      if (-not $byId.ContainsKey($id)) { $byId[$id] = 0 }
      $byId[$id]++

      # Path families: what is actually generating the FILENAME-keyword volume.
      $mf = [regex]::Match($x, '(?i)Name="File(?:Name|Path)">([^<]+)<')
      if ($mf.Success) {
        $fam = $mf.Groups[1].Value
        $parts = $fam.Split('\\') | Where-Object { $_ -ne '' }
        if ($parts.Count -gt 4) { $fam = ($parts[0..3] -join '\') + '\...' }
        if (-not $family.ContainsKey($fam)) { $family[$fam] = 0 }
        $family[$fam]++
      }

      if ($x -match '(?i)surveyor') {
        if (-not $survById.ContainsKey($id)) { $survById[$id] = 0 }
        $survById[$id]++
        if ($rawXml.Count -lt $MaxSamples -and $id -ne '12') {
          # Full EventData, RenderingInfo stripped (it only repeats the level/channel).
          $r = ($x -replace '\s+', ' ')
          $cut = $r.IndexOf('<RenderingInfo')
          if ($cut -gt 0) { $r = $r.Substring(0, $cut) }
          $r = $r -replace '<Event xmlns="[^"]*">', '' -replace '<Provider [^>]*/>', ''
          $r = $r -replace '<Correlation [^>]*/>', '' -replace '<Channel>[^<]*</Channel>', ''
          $r = $r -replace '<Computer />', '' -replace '\s+', ' '
          $rawXml.Add($r) | Out-Null
        }
      }
      if ($x -match '(?i)edrprobe-([A-Z])-') {
        $k = $Matches[1].ToUpper()
        # NOTE: the PID matters: event 11 (NameDelete) fires when the NAME leaves the
        # kernel name cache, which is not always the deleting thread (System/pid 4
        # shows up). An event whose ProcessID is 4 cannot attribute an actor.
        $ep = '?'
        $mp = [regex]::Match($x, '(?i)<Execution[^>]*ProcessID="(\d+)"')
        if ($mp.Success) { $ep = $mp.Groups[1].Value }
        $key = "$k/id=$id/pid=$ep"
        if (-not $probeHit.ContainsKey($key)) { $probeHit[$key] = 0 }
        $probeHit[$key]++
      }
    }
  } finally { $sr.Dispose() }
}

Say ""
Say ("events_decoded={0}" -f $total)
Say "--- all event IDs (count) ---"
foreach ($k in ($byId.Keys | Sort-Object { [int]($_ -replace '\D', '0') })) {
  Say ("  id={0,-4} n={1}" -f $k, $byId[$k])
}
Say "--- events whose XML mentions 'surveyor' ---"
if ($survById.Count -eq 0) { Say "  (none)" }
foreach ($k in ($survById.Keys | Sort-Object { [int]($_ -replace '\D', '0') })) {
  Say ("  id={0,-4} n={1}" -f $k, $survById[$k])
}
Say "--- raw surveyor events (EventData in full, in trace order) ---"
foreach ($r in $rawXml) { Say ("  {0}" -f $r) }
Say "--- top path families (FileName/FilePath, first 4 components) ---"
foreach ($k in ($family.Keys | Sort-Object { -$family[$_] } | Select-Object -First 12)) {
  Say ("  n={0,-8} {1}" -f $family[$k], $k)
}
Say "--- controlled repro: method/eventID -> count ---"
if ($probeHit.Count -eq 0) { Say "  (none)" }
foreach ($k in ($probeHit.Keys | Sort-Object)) { Say ("  {0} n={1}" -f $k, $probeHit[$k]) }

# ---- FILENAME keyword cost: repeated short windows -------------------------
# The first 150 s window of this probe measured 427 events/s and the second 0.77/s,
# so the rate is bursty and a single window cannot stand for it. Take several short
# windows with FILENAME alone and report every one of them (summary only, no XML).
Say ""
Say "--- FILENAME(0x10) only: event rate per window ---"
for ($i = 1; $i -le $VolumeRuns; $i++) {
  $vs = "$session-vol$i"
  $vetl = Join-Path $dir "vol$i.etl"
  $vsum = Join-Path $dir "vol$i.txt"
  $vstarted = $false
  try {
    & logman.exe create trace $vs -p $provider 0x10 0xff -o $vetl -ets -bs 64 -nb 32 128 -max 2048 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "logman create failed ($LASTEXITCODE)" }
    $vstarted = $true
    $vt0 = Get-Date
    Start-Sleep -Seconds $VolumeSec
    $vsec = ((Get-Date) - $vt0).TotalSeconds
  } catch {
    Say ("  window {0}: ERROR {1}" -f $i, $_.Exception.Message)
    $vsec = 0
  } finally {
    if ($vstarted) {
      & logman.exe stop $vs -ets 2>&1 | Out-Null
      & logman.exe delete $vs -ets 2>&1 | Out-Null
    }
  }
  if (Test-Path -LiteralPath $vetl) {
    & tracerpt.exe $vetl -summary $vsum -o (Join-Path $dir "vol$i.xml") -of XML -y 2>&1 | Out-Null
    $n = 0
    $lost = ''
    if (Test-Path -LiteralPath $vsum) {
      foreach ($l in (Get-Content -LiteralPath $vsum)) {
        if ($l -match 'Total Events\s+Processed\s+(\d+)') { $n = [int]$Matches[1] }
        if ($l -match 'Total Events\s+Lost\s+(\d+)')      { $lost = $Matches[1] }
      }
    }
    $rate = 0
    if ($vsec -gt 0) { $rate = ($n - 2) / $vsec }   # minus the 2 EventTrace header events
    Say ("  window {0}: sec={1:N1} events={2} lost={3} rate={4:N1}/s -> {5:N0}/60s" -f `
         $i, $vsec, $n, $lost, $rate, ($rate * 60))
    Remove-Item -LiteralPath $vetl -Force -ErrorAction SilentlyContinue
  }
}

if (Test-Path -LiteralPath $summary) {
  Say "--- tracerpt summary (head) ---"
  Get-Content -LiteralPath $summary -TotalCount 12 | ForEach-Object { Say ("  {0}" -f $_.TrimEnd()) }
}

Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
Say ("workdir_removed={0}" -f (-not (Test-Path -LiteralPath $dir)))

# NOTE: final check: nothing of ours may stay registered with the OS.
$leftAll = & logman.exe query -ets 2>&1 | Select-String -SimpleMatch 'EDR-Probe-KernelFile'
if ($leftAll) {
  Say "[!!] PROBE SESSIONS STILL REGISTERED AFTER ALL WINDOWS:"
  foreach ($l in $leftAll) { Say ("     {0}" -f $l.ToString().Trim()) }
} else {
  Say "final cleanup: no EDR-Probe-KernelFile* session in logman query -ets"
}
$agentSessions = (& logman.exe query -ets 2>&1 | Select-String -SimpleMatch 'EDR-Agent-').Count
Say ("agent_etw_sessions_still_running={0}" -f $agentSessions)

$text = ($report -join "`n")
$b64  = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text))
Write-Output ("REPORT_B64:" + $b64)
exit 0
