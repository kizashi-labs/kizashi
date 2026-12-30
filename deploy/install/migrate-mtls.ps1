#Requires -Version 5.1
<#
.SYNOPSIS
    Kizashi - switch an existing Windows endpoint to mTLS (debt P1-13).

.DESCRIPTION
    Runbook: the agent mTLS migration runbook under docs/ops (debt P1-13).

    1. Finds the agent config (C:\ProgramData\EDRAgent\agent.toml from
       install.ps1, or C:\Program Files\EDR Agent\config.toml from the
       server-generated installer).
    2. Refuses to switch unless agent.crt / agent.key exist next to it, the
       certificate CN equals the configured agent id and agent.key is the key
       of agent.crt (RSA modulus/exponent compared; the agent writes RSA keys,
       PKCS#1 at enrollment and PKCS#8 at renewal - any other key type is
       reported as not ready). An endpoint switched to mTLS without its
       certificate cannot connect at all.
    3. Checks the CA (from -CaCertPath, an existing ca.crt, or fetched from an
       https:// -ServerUrl - never over plain http) and that agent.crt chains
       to it with no error other than the CA not being in the machine store.
       A CA not given with -CaCertPath (the ca.crt already on the endpoint,
       which enrollment received over plaintext, or one fetched from
       -ServerUrl) is only used when its SHA-256 matches -CaFingerprint, the
       fingerprint the operator took from the server (runbook section 3-3).
       Only then is ca.crt written.
    4. Backs up the config to <config>.pre-mtls, removes any existing
       ca_cert / client_cert / client_key lines (duplicates make the TOML
       unreadable and the agent would not start) and writes them under [server].
    5. Restarts the service (the config only takes effect on restart).

    Exit codes: 0 = done (with -Check: ready) / 2 = not ready / 1 = other failure.

    This file is ASCII-only on purpose: Windows PowerShell 5.1 reads a .ps1
    without a BOM in the ANSI codepage, and non-ASCII text would break parsing.

.EXAMPLE
    .\migrate-mtls.ps1 -Check -ServerUrl https://edr.example.com -CaFingerprint AB:CD:...
.EXAMPLE
    .\migrate-mtls.ps1 -ServerUrl https://edr.example.com -CaFingerprint AB:CD:...
.EXAMPLE
    .\migrate-mtls.ps1 -CaCertPath \\fileserver\edr\ca.crt
.EXAMPLE
    .\migrate-mtls.ps1 -Revert
#>
[CmdletBinding()]
param(
    [string]$ServerUrl  = $env:SERVER_URL,
    [string]$CaCertPath = $env:EDR_CA_CERT_PATH,
    [string]$CaFingerprint = $env:EDR_CA_FINGERPRINT,
    [string]$ConfigFile = $env:EDR_CONFIG_FILE,
    [switch]$Check,
    [switch]$Revert,
    [switch]$SkipVerify,
    [switch]$NoRestart
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = `
    [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13

function Say([string]$m) { Write-Host "[mtls] $m" }
function Stop-NotReady([string]$m) {
    Say "NOT READY: $m"
    exit 2
}
function Stop-Failed([string]$m) {
    Write-Host "[mtls] ERROR: $m" -ForegroundColor Red
    exit 1
}

# A SHA-256 fingerprint as 64 upper-case hex digits (openssl's AB:CD:... form,
# no colons, or lower case are all accepted).
function ConvertTo-Fingerprint([string]$fp) {
    return (($fp -replace '[:\s]', '').ToUpperInvariant())
}
if (-not [string]::IsNullOrWhiteSpace($CaFingerprint)) {
    $CaFingerprint = ConvertTo-Fingerprint $CaFingerprint
    if ($CaFingerprint -notmatch '^[0-9A-F]{64}$') {
        Stop-Failed '-CaFingerprint must be a SHA-256 fingerprint (64 hex digits, colons allowed)'
    }
}

# Windows PowerShell 5.1 reads a file without a BOM in the ANSI codepage
# (Get-Content) and Set-Content -Encoding UTF8 always adds a BOM. The config
# is UTF-8 (install.ps1 and the agent write it so), so read and write it as
# bytes + UTF-8 ourselves, keeping the BOM and line endings as found.
function Read-Utf8File([string]$path) {
    $bytes = [System.IO.File]::ReadAllBytes($path)
    $bom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
    $skip = 0
    if ($bom) { $skip = 3 }
    $text = (New-Object System.Text.UTF8Encoding($false)).GetString($bytes, $skip, $bytes.Length - $skip)
    $eol = "`n"
    if ($text.Contains("`r`n")) { $eol = "`r`n" }
    $trailing = $text.EndsWith("`n")
    $ls = @($text -split '\r?\n')
    if ($trailing -and $ls.Count -gt 0) {
        if ($ls.Count -eq 1) { $ls = @() } else { $ls = @($ls[0..($ls.Count - 2)]) }
    }
    return New-Object PSObject -Property @{ Lines = $ls; Bom = $bom; Eol = $eol; Trailing = $trailing }
}
function Write-Utf8File([string]$path, $lines, $like) {
    $text = [string]::Join($like.Eol, [string[]]@($lines))
    if ($like.Trailing) { $text += $like.Eol }
    # WriteAllText truncates the existing file in place, so its ACL
    # (SYSTEM/Administrators) stays.
    [System.IO.File]::WriteAllText($path, $text, (New-Object System.Text.UTF8Encoding($like.Bom)))
}

# Parse one DER TLV at $pos: tag, content start, content length, next position.
function Read-Der([byte[]]$b, [int]$pos) {
    if ($pos + 2 -gt $b.Length) { throw 'truncated DER' }
    $tag = $b[$pos]
    $l = [int]$b[$pos + 1]
    $hdr = 2
    if ($l -ge 0x80) {
        $n = $l -band 0x7F
        if ($n -lt 1 -or $n -gt 4) { throw 'bad DER length' }
        $l = 0
        for ($i = 0; $i -lt $n; $i++) { $l = $l * 256 + [int]$b[$pos + 2 + $i] }
        $hdr = 2 + $n
    }
    if ($pos + $hdr + $l -gt $b.Length) { throw 'truncated DER' }
    return New-Object PSObject -Property @{ Tag = $tag; Start = $pos + $hdr; Len = $l; Next = $pos + $hdr + $l }
}
function Get-DerBytes([byte[]]$b, $tlv) {
    $out = New-Object byte[] $tlv.Len
    [System.Array]::Copy($b, $tlv.Start, $out, 0, $tlv.Len)
    return ,$out
}
# RSA public numbers (modulus, exponent) as a comparable string, from a DER
# SEQUENCE whose first INTEGERs are them, after skipping $skipInts integers
# (0 for RSAPublicKey, 1 - the version - for PKCS#1 RSAPrivateKey).
function Get-RsaPublicId([byte[]]$d, [int]$skipInts) {
    $seq = Read-Der $d 0
    if ($seq.Tag -ne 0x30) { throw 'not a DER SEQUENCE' }
    $p = $seq.Start
    for ($i = 0; $i -lt $skipInts; $i++) { $p = (Read-Der $d $p).Next }
    $mod = Read-Der $d $p
    $exp = Read-Der $d $mod.Next
    if ($mod.Tag -ne 0x02 -or $exp.Tag -ne 0x02) { throw 'not RSA numbers' }
    $m = [System.BitConverter]::ToString((Get-DerBytes $d $mod)) -replace '^(00-)+', ''
    $e = [System.BitConverter]::ToString((Get-DerBytes $d $exp)) -replace '^(00-)+', ''
    return "$m/$e"
}
# The RSA public numbers of a PEM private key: PKCS#1 ("RSA PRIVATE KEY",
# what enrollment writes) or unencrypted PKCS#8 ("PRIVATE KEY", what renewal
# writes). .NET Framework has no PEM/PKCS#8 import, hence the DER walk.
function Get-KeyFilePublicId([string]$path) {
    $pem = [System.IO.File]::ReadAllText($path)
    $m = [regex]::Match($pem, '-----BEGIN (RSA )?PRIVATE KEY-----([A-Za-z0-9+/=\s]+)-----END')
    if (-not $m.Success) { throw 'not an unencrypted RSA PEM private key' }
    $der = [Convert]::FromBase64String(($m.Groups[2].Value -replace '\s', ''))
    if ($m.Groups[1].Success) { return Get-RsaPublicId $der 1 }
    # PKCS#8: SEQUENCE { INTEGER version, SEQUENCE algorithm, OCTET STRING key }
    $seq = Read-Der $der 0
    $ver = Read-Der $der $seq.Start
    $alg = Read-Der $der $ver.Next
    $oid = Read-Der $der $alg.Start
    # 1.2.840.113549.1.1.1 rsaEncryption
    if ([System.BitConverter]::ToString((Get-DerBytes $der $oid)) -ne '2A-86-48-86-F7-0D-01-01-01') {
        throw 'not an RSA key'
    }
    $oct = Read-Der $der $alg.Next
    if ($oct.Tag -ne 0x04) { throw 'bad PKCS#8 key' }
    return Get-RsaPublicId (Get-DerBytes $der $oct) 1
}

# --- 1. config ---------------------------------------------------------------
if ([string]::IsNullOrWhiteSpace($ConfigFile)) {
    foreach ($c in @('C:\ProgramData\EDRAgent\agent.toml', 'C:\Program Files\EDR Agent\config.toml')) {
        if (Test-Path $c) { $ConfigFile = $c; break }
    }
}
if ([string]::IsNullOrWhiteSpace($ConfigFile) -or -not (Test-Path $ConfigFile)) {
    Stop-Failed 'agent config not found (use -ConfigFile)'
}
$dir      = Split-Path -Parent $ConfigFile
$backup   = "$ConfigFile.pre-mtls"
$caFile   = Join-Path $dir 'ca.crt'
$certFile = Join-Path $dir 'agent.crt'
$keyFile  = Join-Path $dir 'agent.key'

function Restart-Agent {
    if ($NoRestart) { Say 'restart skipped (-NoRestart)'; return }
    foreach ($name in @('EDRWatchdog', 'EDRAgent')) {
        if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
            Say "restarting $name"
            Restart-Service -Name $name -Force
            return
        }
    }
    Stop-Failed 'no known agent service found; restart the agent by hand'
}

if ($Revert) {
    if (-not (Test-Path $backup)) { Stop-Failed "no backup at $backup; nothing to revert" }
    # Copy the bytes into the existing file (not the file itself), so the ACL
    # on the config stays as it is and the encoding is exactly the backup's.
    [System.IO.File]::WriteAllBytes($ConfigFile, [System.IO.File]::ReadAllBytes($backup))
    Say "restored $ConfigFile from $backup"
    Restart-Agent
    exit 0
}

# --- 2. enrolled? ------------------------------------------------------------
$cfgText = Read-Utf8File $ConfigFile
$lines = $cfgText.Lines
$agentId = $null
foreach ($l in $lines) {
    if ($l -match '^\s*id\s*=\s*"([^"]+)"') { $agentId = $Matches[1]; break }
}
if (-not $agentId) { Stop-Failed "no agent id in $ConfigFile" }

if (-not (Test-Path $certFile)) {
    Stop-NotReady "no $certFile (the agent has not enrolled). Put the enrollment token in $(Join-Path $dir 'enrollment.token') and restart the agent."
}
if (-not (Test-Path $keyFile)) { Stop-NotReady "no $keyFile" }
try {
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $certFile
}
catch { Stop-NotReady "$certFile is not a readable certificate" }
$cn = $cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
if ($cn -ne $agentId) {
    Stop-NotReady "$certFile is for '$cn', but the agent id is '$agentId'. Remove it and re-enroll."
}
# Is agent.key the key of agent.crt? If not, the TLS handshake fails the moment
# the endpoint is switched.
if ($cert.PublicKey.Oid.Value -ne '1.2.840.113549.1.1.1') {
    Stop-NotReady "$certFile does not hold an RSA key; cannot check it against $keyFile"
}
try {
    $certPub = Get-RsaPublicId $cert.PublicKey.EncodedKeyValue.RawData 0
    $keyPub = Get-KeyFilePublicId $keyFile
}
catch { Stop-NotReady "cannot read $keyFile as the key of $certFile ($_). Remove both and re-enroll." }
if ($certPub -ne $keyPub) {
    Stop-NotReady "$keyFile does not match $certFile. Remove both and re-enroll."
}
Say "enrolled: $agentId"

# --- 3. CA -------------------------------------------------------------------
$caSource = $null
$tmpCa = $null
if (-not [string]::IsNullOrWhiteSpace($CaCertPath)) {
    $caSource = $CaCertPath
}
elseif (Test-Path $caFile) {
    $caSource = $caFile
}
elseif (-not [string]::IsNullOrWhiteSpace($ServerUrl)) {
    # Never fetch the CA over plain http: anyone on the path could substitute
    # it, and the agent would then trust their server. (-notmatch ignores case.)
    if ($ServerUrl -notmatch '^https://') {
        Stop-Failed "refusing to fetch the CA over plain HTTP ($ServerUrl); use an https:// -ServerUrl, or copy the CA here and pass -CaCertPath C:\path\to\ca.crt"
    }
    if ($SkipVerify) {
        Say 'WARNING: fetching the CA without TLS verification'
        Add-Type -TypeDefinition @'
using System.Net;
using System.Security.Cryptography.X509Certificates;
public class MigrateTrustAll : ICertificatePolicy {
    public bool CheckValidationResult(ServicePoint s, X509Certificate c, WebRequest r, int p) { return true; }
}
'@
        [Net.ServicePointManager]::CertificatePolicy = New-Object MigrateTrustAll
    }
    $caUrl = "$($ServerUrl.TrimEnd('/'))/api/v1/agents/bootstrap/cert/ca"
    $tmpCa = [System.IO.Path]::GetTempFileName()
    try { Invoke-WebRequest -Uri $caUrl -OutFile $tmpCa -UseBasicParsing }
    catch { Stop-Failed "could not fetch the CA from $caUrl : $_" }
    $caSource = $tmpCa
}
else {
    Stop-NotReady "no $caFile; pass -ServerUrl or -CaCertPath"
}

try {
    $ca = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $caSource
}
catch { Stop-Failed "not a valid X.509 certificate: $caSource" }

# Check the fingerprint. A CA not handed over with -CaCertPath (the ca.crt on
# the endpoint, or one fetched from -ServerUrl) is not used without it.
$sha = [System.Security.Cryptography.SHA256]::Create()
try { $caFp = ([System.BitConverter]::ToString($sha.ComputeHash($ca.RawData)) -replace '-', '') }
finally { $sha.Dispose() }
if (-not [string]::IsNullOrWhiteSpace($CaFingerprint)) {
    if ($caFp -ne $CaFingerprint) {
        Stop-NotReady "the CA fingerprint is $caFp, not the expected $CaFingerprint"
    }
}
elseif ([string]::IsNullOrWhiteSpace($CaCertPath)) {
    Stop-NotReady "pass -CaFingerprint (the SHA-256 of the platform CA, runbook section 3-3) to trust $caSource, or -CaCertPath with the CA from your distribution; its fingerprint is $caFp"
}

# Was agent.crt issued by this CA, and is the chain otherwise sound? If not,
# switching cannot work. The platform CA is normally not in the machine store,
# so UntrustedRoot is the one status allowed (AllowUnknownCertificateAuthority
# only makes Build() return true; the statuses are still reported). Anything
# else - NotTimeValid, NotSignatureValid, Revoked, InvalidBasicConstraints,
# NotValidForUsage, PartialChain (the CA was not found) ... - is a failure.
$chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
$chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
$chain.ChainPolicy.VerificationFlags = [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::AllowUnknownCertificateAuthority
[void]$chain.ChainPolicy.ExtraStore.Add($ca)
[void]$chain.Build($cert)
$els = @($chain.ChainElements)
if ($els.Count -lt 2 -or $els[$els.Count - 1].Certificate.Thumbprint -ne $ca.Thumbprint) {
    Stop-NotReady "$certFile was not issued by this CA ($($ca.Subject))"
}
$allowed = @('NoError', 'UntrustedRoot')
$bad = @()
foreach ($st in @($chain.ChainStatus)) {
    if ($allowed -notcontains $st.Status.ToString()) { $bad += "$($st.Status)" }
}
foreach ($el in $els) {
    foreach ($st in @($el.ChainElementStatus)) {
        if ($allowed -notcontains $st.Status.ToString()) {
            $bad += "$($el.Certificate.Subject): $($st.Status) $($st.StatusInformation.Trim())"
        }
    }
}
if ($bad.Count -gt 0) {
    Stop-NotReady "$certFile does not verify against this CA: $([string]::Join('; ', [string[]]($bad | Select-Object -Unique)))"
}
Say "CA ok: $($ca.Subject) (thumbprint $($ca.Thumbprint))"

if ($Check) {
    if ($tmpCa) { Remove-Item $tmpCa -Force -ErrorAction SilentlyContinue }
    Say 'READY'
    exit 0
}

# --- 4. rewrite the config ---------------------------------------------------
if ($caSource -ne $caFile) { Copy-Item -Path $caSource -Destination $caFile -Force }
if ($tmpCa) { Remove-Item $tmpCa -Force -ErrorAction SilentlyContinue }
if (-not (Test-Path $backup)) { Copy-Item -Path $ConfigFile -Destination $backup }

$esc = { param($p) $p.Replace('\', '\\') }
$add = @(
    "ca_cert              = `"$(& $esc $caFile)`"",
    "client_cert          = `"$(& $esc $certFile)`"",
    "client_key           = `"$(& $esc $keyFile)`""
)
$out = New-Object System.Collections.ArrayList
$sawServer = $false
foreach ($l in $lines) {
    if ($l -match '^\s*(ca_cert|client_cert|client_key)\s*=') { continue }
    [void]$out.Add($l)
    if ($l -match '^\s*\[server\]\s*$') {
        $sawServer = $true
        foreach ($a in $add) { [void]$out.Add($a) }
    }
}
if (-not $sawServer) { Stop-Failed "no [server] table in $ConfigFile" }
Write-Utf8File $ConfigFile $out $cfgText
Say "updated $ConfigFile (backup: $backup)"

# --- 5. restart --------------------------------------------------------------
Restart-Agent
Say "done. check the agent log for 'connected to EDR server'"
