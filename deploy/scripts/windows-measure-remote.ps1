# Body of the live-measure-windows job in attack-live-measure.yml.
# Runs on the Windows measurement endpoint (WIN-ENDPOINT-02) via ssm-run-ps.sh.
#
# The caller prepends two lines before this file:
#   $UrlRunner = '<presigned GET URL of deploy/validation/atomic-runner-compact.ps1>'
#   $PutRunlog = '<presigned PUT URL for the runlog>'
#
# ASCII only: ssm-run-ps.sh refuses anything else (AWS CLI decodes the paramfile as cp932).
# The runner itself has Japanese comments, so it is fetched from S3 instead of being inlined.
#
# Scoring does not happen here. The runlog goes back through S3 and the server box scores it
# (ci-live-measure.sh with RUNLOG_IN), so this endpoint only runs the TTPs.
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# Refuse to measure while someone has hand-swapped the agent (CLAUDE.md, .manual-change).
# Numbers taken during a manual change are not detection rates.
foreach ($d in @('C:\ProgramData\EDRAgent', 'C:\Program Files\EDR Agent')) {
  $m = Join-Path $d '.manual-change'
  if (Test-Path $m) { Write-Output "ABORT: $m exists (manual change in progress); not measuring"; exit 7 }
}

$work = Join-Path $env:TEMP ("edr-live-measure-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
  $runner = Join-Path $work 'atomic-runner-compact.ps1'
  Invoke-WebRequest -UseBasicParsing -Uri $UrlRunner -OutFile $runner
  $before = Get-Date
  Write-Output ("host={0} start_utc={1}" -f $env:COMPUTERNAME, $before.ToUniversalTime().ToString('s'))
  # Run the runner inside this PowerShell instead of a child
  # `powershell -ExecutionPolicy Bypass -File %TEMP%\...ps1`: that launch was itself flagged
  # on every measurement, before the first TTP ran (2026-11-03). ssm-run-ps.sh runs this
  # script the same way. A script block gets its own scope, so the runner's
  # $ErrorActionPreference does not leak back here. The runner is UTF-8 with a BOM.
  & ([ScriptBlock]::Create((Get-Content -Raw -Encoding UTF8 -LiteralPath $runner)))
  # The runner writes %TEMP%\runlog-<host>-<ts>.csv; take the one it wrote just now.
  $rl = Get-ChildItem $env:TEMP -Filter "runlog-$env:COMPUTERNAME-*.csv" |
        Where-Object { $_.LastWriteTime -ge $before } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
  if (-not $rl) { Write-Output 'ERROR: runner produced no runlog'; exit 3 }
  $lines = (Get-Content $rl.FullName | Measure-Object).Count
  Write-Output ("runlog={0} rows={1}" -f $rl.Name, ($lines - 1))
  # A header-only runlog means the runner recorded nothing. Fail here instead of letting the
  # server produce an empty scorecard that looks like zero detections.
  if ($lines -lt 2) { Write-Output 'ERROR: runlog has no technique rows'; exit 3 }
  Invoke-WebRequest -UseBasicParsing -Method Put -Uri $PutRunlog -InFile $rl.FullName | Out-Null
  Write-Output 'uploaded runlog'
  Remove-Item $rl.FullName -Force
} finally {
  Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
}
