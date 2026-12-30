# --- release verification: begin ---
#
# Shared with deploy/install/install.ps1 (review B18). The key and the four
# functions down to the "end of the copy" line are copied from that file with
# comment lines removed; installer_verify_parity_test.go fails when they drift.
#
# What is checked is the same as deploy/install:
#   EDR_VENDOR_KEY_FINGERPRINT set (received out of band) -> the embedded key's
#   fingerprint must match it, release.json must carry a valid signature by that
#   key, and each binary must match the sha256 the manifest commits to.
#   Not set -> each binary must match the server's checksum API (.sha256 next
#   to the binary). That stops corruption in transit and a binary swapped in
#   the download directory, but not a compromised server. A warning says so.
# Either way a mismatch stops the install before anything is executed or placed.
#
# ASCII only: this is served to `iwr | iex` on Windows PowerShell 5.1.
$VendorKeyFingerprint = $env:EDR_VENDOR_KEY_FINGERPRINT

$script:VendorPublicKeyPem = @'
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEpZbcYaJEzqeApKFM9qlMvzqGSwhQ
DIyAWBUvjwIXLQnK3bUmCPDvPGxJ0vuHf8/DeXI1kCge7Xhh2uIE4PHK4g==
-----END PUBLIC KEY-----
'@

$script:ReleaseManifest = $null

function Get-VendorKeyDer {
    param([string]$Pem = $script:VendorPublicKeyPem)
    $b64 = ($Pem -split "`n" | Where-Object { $_ -notmatch 'KEY-----' }) -join ''
    return [Convert]::FromBase64String($b64.Trim())
}

function ConvertFrom-DerEcdsaSignature {
    param([byte[]]$Der)

    if ($Der.Length -lt 8 -or $Der[0] -ne 0x30) { throw 'signature is not an ASN.1 SEQUENCE' }
    $i = 2
    if ($Der[1] -band 0x80) { $i = 2 + ($Der[1] -band 0x7F) }

    if ($Der[$i] -ne 0x02) { throw 'signature has no INTEGER r' }
    $rLen = [int]$Der[$i + 1]
    $r = $Der[($i + 2)..($i + 1 + $rLen)]
    $i = $i + 2 + $rLen

    if ($Der[$i] -ne 0x02) { throw 'signature has no INTEGER s' }
    $sLen = [int]$Der[$i + 1]
    $s = $Der[($i + 2)..($i + 1 + $sLen)]

    $norm = {
        param([byte[]]$v)
        $start = 0
        while ($start -lt $v.Length -and $v[$start] -eq 0) { $start++ }
        $trimmed = if ($start -lt $v.Length) { $v[$start..($v.Length - 1)] } else { @() }
        if ($trimmed.Length -gt 32) { throw 'signature component is too large' }
        $out = New-Object byte[] 32
        [Array]::Copy($trimmed, 0, $out, 32 - $trimmed.Length, $trimmed.Length)
        return $out
    }
    return (& $norm $r) + (& $norm $s)
}

function Test-VendorSignature {
    param([byte[]]$Payload, [string]$SignatureBase64,
          [string]$PublicKeyPem = $script:VendorPublicKeyPem)

    $der = Get-VendorKeyDer -Pem $PublicKeyPem
    if ($der.Length -lt 65) { throw 'vendor key is too short' }
    $pt = $der[($der.Length - 65)..($der.Length - 1)]
    if ($pt[0] -ne 0x04) { throw 'vendor key is not an uncompressed P-256 point' }

    $params = New-Object System.Security.Cryptography.ECParameters
    $params.Curve = [System.Security.Cryptography.ECCurve]::CreateFromValue('1.2.840.10045.3.1.7') # P-256
    $q = New-Object System.Security.Cryptography.ECPoint
    $q.X = $pt[1..32]
    $q.Y = $pt[33..64]
    $params.Q = $q

    $ecdsa = [System.Security.Cryptography.ECDsa]::Create($params)
    try {
        $sig = ConvertFrom-DerEcdsaSignature ([Convert]::FromBase64String($SignatureBase64.Trim()))
        return $ecdsa.VerifyData($Payload, $sig, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    }
    finally {
        $ecdsa.Dispose()
    }
}

function Get-ManifestSha256 {
    param([string]$Filename)
    if ($null -eq $script:ReleaseManifest) { return $null }
    foreach ($a in $script:ReleaseManifest.artifacts) {
        if ($a.filename -eq $Filename) { return ([string]$a.sha256).ToLowerInvariant() }
    }
    return $null
}

# --- end of the copy from deploy/install/install.ps1 ---

function Confirm-ReleaseAuthenticity {
    param([string]$ServerUrl, [string]$TmpDir)

    if ([string]::IsNullOrWhiteSpace($VendorKeyFingerprint)) {
        Write-Host '[!] EDR_VENDOR_KEY_FINGERPRINT is not set: this install is NOT authenticated.' -ForegroundColor Yellow
        Write-Host '    The binaries are checked only against the checksum the same server returns.'
        Write-Host '    A compromised distribution server would not be detected. To authenticate, set'
        Write-Host '    $env:EDR_VENDOR_KEY_FINGERPRINT to the value received out of band and run again.'
        return
    }

    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $got = ([BitConverter]::ToString($sha.ComputeHash((Get-VendorKeyDer)))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
    $want = $VendorKeyFingerprint.Replace(':', '').Replace(' ', '').Trim().ToLowerInvariant()
    if ($want -ne $got) {
        Write-Host '[!] The vendor key fingerprint does not match the out-of-band value.' -ForegroundColor Red
        Write-Host "    expected: $want"
        Write-Host "    script:   $got"
        Write-Host '    This script may not be the one we distribute. Aborting.'
        exit 1
    }
    Write-Host '[*] Vendor key fingerprint matches the out-of-band value'

    # Save to files and read the raw bytes: .Content is a decoded string and
    # does not round-trip to the signed bytes (see deploy/install/install.ps1).
    $manifestUrl  = "$ServerUrl/api/v1/agents/release-manifest"
    $manifestPath = Join-Path $TmpDir 'release.json'
    $sigPath      = Join-Path $TmpDir 'release.json.sig'
    try {
        Invoke-WebRequest -Uri $manifestUrl -OutFile $manifestPath -UseBasicParsing
        Invoke-WebRequest -Uri "$manifestUrl.sig" -OutFile $sigPath -UseBasicParsing
    } catch {
        Write-Host "[!] Could not fetch the signed release manifest ($manifestUrl): $_" -ForegroundColor Red
        exit 1
    }
    $bytes = [IO.File]::ReadAllBytes($manifestPath)
    $sigText = ([IO.File]::ReadAllText($sigPath)).Trim()

    $okSig = $false
    try { $okSig = Test-VendorSignature -Payload $bytes -SignatureBase64 $sigText }
    catch {
        Write-Host "[!] Could not verify the release manifest signature: $_" -ForegroundColor Red
        Write-Host '    Not continuing as if it had been verified. Aborting.'
        exit 1
    }
    if (-not $okSig) {
        Write-Host '[!] The release manifest signature is invalid. The distribution may have been tampered with. Aborting.' -ForegroundColor Red
        exit 1
    }
    Write-Host '[*] Release manifest signature verified'
    $script:ReleaseManifest = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
}

# Confirm-DownloadHash checks a downloaded file before it is executed or put in
# place. On a mismatch the file is deleted and the install stops.
function Confirm-DownloadHash {
    param([string]$Path, [string]$ManifestFilename, [string]$ChecksumUrl)

    $expected = Get-ManifestSha256 -Filename $ManifestFilename
    if ($expected) {
        Write-Host "[*] Verifying $ManifestFilename against the signed release manifest"
    } else {
        if ($null -ne $script:ReleaseManifest) {
            Remove-Item $Path -Force -ErrorAction SilentlyContinue
            Write-Host "[!] The signed release manifest does not list $ManifestFilename. Aborting." -ForegroundColor Red
            exit 1
        }
        try { $content = (Invoke-WebRequest -Uri $ChecksumUrl -UseBasicParsing).Content }
        catch {
            Remove-Item $Path -Force -ErrorAction SilentlyContinue
            Write-Host "[!] Checksum download failed ($ChecksumUrl): $_" -ForegroundColor Red
            exit 1
        }
        if ($content -is [byte[]]) { $content = [Text.Encoding]::ASCII.GetString($content) }
        $expected = $null
        try { $expected = [string](($content | ConvertFrom-Json).checksum) } catch { }
        if ([string]::IsNullOrWhiteSpace($expected)) { $expected = ([string]$content -split '\s+')[0] }
        $expected = $expected.Trim().ToLowerInvariant()
        Write-Host "[*] Verifying $ManifestFilename against the server checksum (unauthenticated)"
    }
    if ($expected -notmatch '^[0-9a-f]{64}$') {
        Remove-Item $Path -Force -ErrorAction SilentlyContinue
        Write-Host "[!] No usable checksum for $ManifestFilename. Aborting." -ForegroundColor Red
        exit 1
    }
    $actual = (Get-FileHash -Path $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        Remove-Item $Path -Force -ErrorAction SilentlyContinue
        Write-Host "[!] Checksum mismatch for ${ManifestFilename}!" -ForegroundColor Red
        Write-Host "    expected: $expected"
        Write-Host "    got:      $actual"
        Write-Host '    The download may be corrupted or tampered with. Nothing was installed.'
        exit 1
    }
    Write-Host "[+] Checksum verified: $($actual.Substring(0,16))..." -ForegroundColor Green
}
# --- release verification: end ---
