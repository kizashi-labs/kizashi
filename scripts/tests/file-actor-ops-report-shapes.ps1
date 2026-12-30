# Does file-actor-ops-report.ps1 tell the shapes of "the newest tally line has
# no op_overflow key" apart from each other?
#
# WHY THIS EXISTS
# ---------------
# On 2026-11-23T13:32Z the report was run against ENDPOINT-01 while a hand build
# carrying the 13-5 #3 counters was already installed and running. It printed
#
#     op_overflow* ABSENT (build predates the 13-5 #3 instrument -- 'n/a', not 0)
#
# which was false: the exe on disk carried op_overflow_sampled, and the process
# had started 10 minutes earlier, so no 10-minute tally line from it existed
# yet. The verdict was read off the LAST tally line alone -- all 902 of which
# came from the PREVIOUS process. Ten minutes later the same script printed
# "present" with nothing changed but time.
#
# That is the three-shapes-of-zero trap: "absent" can mean the counter does not
# exist in this build, or that it exists and has not been written yet. Those
# want opposite actions (deploy a newer agent / wait ten minutes), so the
# report must not collapse them.
#
# Run it on Windows, by hand -- CI has no PowerShell runner, so NOTHING checks
# this automatically:
#
#     powershell -NoProfile -File scripts\tests\file-actor-ops-report-shapes.ps1
#
# Exits 0 when every shape is named correctly, else the number of failures.
# It builds throwaway trees under the system temp dir and touches no endpoint.
[CmdletBinding()]
param(
    [string]$Report = (Join-Path (Split-Path -Parent (Split-Path -Parent $PSCommandPath)) 'file-actor-ops-report.ps1')
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $Report)) { Write-Host "report script not found: $Report"; exit 1 }

$root = Join-Path ([IO.Path]::GetTempPath()) ('fa-ops-report-shapes-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))

# The exe is only ever read with findstr for the slog key literals, and with
# --version inside its own try, so a text file standing in for it exercises
# both paths without needing a cross-compiled agent.
$MARKERS = @('op_matched_late', 'op_overflow_sampled')

function New-Case([string]$name, [int[]]$ovfOnLines, [bool]$exeHasMarkers) {
    $d = Join-Path $root $name
    New-Item -ItemType Directory -Force -Path (Join-Path $d 'logs') | Out-Null
    $log = Join-Path $d 'logs\agent.log'
    $l = New-Object System.Collections.ArrayList
    for ($i = 0; $i -lt 3; $i++) {
        $t = (Get-Date).ToUniversalTime().AddMinutes(-30 + 10 * $i).ToString('yyyy-MM-ddTHH:mm:ss.0000000Z')
        # Monotonic counters: a value going backwards is read as a restart and
        # the interval is dropped, which would mask what we are testing.
        $s = '{"time":"' + $t + '","level":"INFO","msg":"tally","recorded":' + (1000 + $i * 10) +
             ',"skipped":0,"evicted":0,"matched":' + (10 + $i) + ',"missed":0,"expired":0,"matched_late":' + (9 + $i) +
             ',"deferred_overflow":0,"op_recorded":' + (100 + $i * 10) + ',"op_skipped":0,"op_matched":' + (20 + $i) +
             ',"op_matched_late":' + (19 + $i) + ',"op_missed":0,"op_expired":0,"op_evicted":0'
        if ($ovfOnLines -contains $i) {
            $s += ',"op_overflow":' + (5 + $i) + ',"op_overflow_sampled":' + (4 + $i) +
                  ',"op_overflow_recorded":' + (1 + $i)
        }
        [void]$l.Add($s + '}')
    }
    [IO.File]::WriteAllLines($log, $l.ToArray(), (New-Object Text.UTF8Encoding($false)))

    $exe = Join-Path $d 'edr-agent.exe'
    if ($exeHasMarkers) { Set-Content -LiteralPath $exe -Value $MARKERS -Encoding ascii }
    else { Set-Content -LiteralPath $exe -Value 'no counters in this build' -Encoding ascii }
    return $log
}

$cases = @(
    @{ n = 'A_present_in_newest_line';   ovf = @(0, 1, 2); exe = $true;
       want = 'present' },
    @{ n = 'B_exe_can_emit_no_line_yet'; ovf = @();        exe = $true;
       want = 'UNKNOWN -- the exe ON DISK can emit it but no stats line carries it yet' },
    @{ n = 'C_build_predates_counter';   ovf = @();        exe = $false;
       want = "ABSENT (build predates the 13-5 #3 instrument -- 'n/a', not 0)" },
    @{ n = 'D_downgraded_build';         ovf = @(0);       exe = $true;
       want = 'ABSENT from the newest line but present in an older one' }
)

$fail = 0
try {
    foreach ($c in $cases) {
        $log = New-Case $c.n $c.ovf $c.exe
        $raw = & $Report -LogPath $log -Intervals 5 2>&1
        $b64 = @($raw | Where-Object { $_ -like 'REPORT_B64:*' })
        if ($b64.Count -eq 0) {
            Write-Host ('FAIL ' + $c.n + ': no REPORT_B64 line. output: ' + (($raw | Select-Object -First 5) -join ' / '))
            $fail++
            continue
        }
        $txt = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64[0].Substring(11)))
        $hdr = @($txt -split "`n" | Where-Object { $_ -like 'interval_diffs:*' })
        if ($hdr.Count -eq 0) { Write-Host ('FAIL ' + $c.n + ': no interval_diffs line'); $fail++; continue }
        $line = $hdr[0]
        # Only the op_overflow* half of the header is under test; op_matched_late
        # is always present in the fixture lines above.
        $tail = $line.Substring($line.IndexOf('op_overflow*'))
        $ok = $tail.Contains($c.want)
        if (-not $ok) { $fail++ }
        Write-Host ($(if ($ok) { 'ok   ' } else { 'FAIL ' }) + $c.n)
        Write-Host ('       got:  ' + $tail.Trim())
        if (-not $ok) { Write-Host ('       want: ' + $c.want) }
    }
} finally {
    if (Test-Path -LiteralPath $root) { Remove-Item -Recurse -Force -LiteralPath $root }
}

Write-Host ('failures=' + $fail)
exit $fail
