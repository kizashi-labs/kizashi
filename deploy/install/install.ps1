#Requires -Version 5.1
<#
.SYNOPSIS
    Kizashi — Agent Installer for Windows

.DESCRIPTION
    Downloads, verifies, configures, and installs the EDR agent and watchdog
    as a Windows service. Must be run as Administrator.

.PARAMETER ServerUrl
    Base URL of the EDR server (e.g. https://edr.example.com).
    Can also be set via the SERVER_URL environment variable.

.PARAMETER EnrollmentToken
    Enrollment token from the EDR dashboard.
    Can also be set via the ENROLLMENT_TOKEN environment variable.

.PARAMETER InstallDir
    Installation directory. Default: C:\ProgramData\EDRAgent

.PARAMETER LogLevel
    Agent log verbosity. Default: info

.PARAMETER SkipVerify
    Skip TLS certificate verification. NOT recommended for production.

.PARAMETER IngestionTls
    The default (debt P1-13): the server's ingestion runs mTLS
    (TLS_ENABLED=true). The installer fetches the platform CA from ServerUrl
    (it must match -CaFingerprint) or copies -CaCertPath, writes it to
    <InstallDir>\ca.crt and sets ca_cert in agent.toml, so the agent enrolls
    over TLS and connects with its client certificate afterwards.
    Kept for existing command lines; passing it changes nothing.

.PARAMETER Plaintext
    Plaintext gRPC, ONLY for a server whose ingestion still runs plaintext
    (INGESTION_TLS_ENABLED=false, or unset in an existing deployment). Anyone
    who reaches port 9091 can then pose as this agent. Also selected by
    $env:EDR_INGESTION_TLS = '0'. There is no fallback either way: pick the
    one the server runs.

.PARAMETER CaCertPath
    Use this CA certificate file instead of downloading it (air-gapped
    installs, or to avoid trusting the download). Implies -IngestionTls.
    Also settable via $env:EDR_CA_CERT_PATH.

.PARAMETER GrpcAddress
    host:port of the ingestion gRPC endpoint, written as server.grpc_address.
    Leave unset when ingestion answers at ServerUrl's host on 9091 (the default).
    Can also be set via the EDR_GRPC_ADDRESS environment variable.

.PARAMETER CaFingerprint
    SHA-256 fingerprint of the platform CA (AB:CD:... or plain hex, any case),
    taken from the server out of band. Required with -IngestionTls when the CA
    is fetched from -ServerUrl (no -CaCertPath); checked against -CaCertPath
    when given. Also settable via $env:EDR_CA_FINGERPRINT.

.EXAMPLE
    # One-liner (run in an elevated PowerShell):
    [Net.ServicePointManager]::SecurityProtocol = 'Tls12,Tls13'
    $env:SERVER_URL = 'https://edr.example.com'
    $env:ENROLLMENT_TOKEN = 'your-token-here'
    iwr https://edr.example.com/install.ps1 -UseBasicParsing | iex

.EXAMPLE
    # Manual run:
    .\install.ps1 -ServerUrl https://edr.example.com -EnrollmentToken abc123
#>

[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$ServerUrl       = $env:SERVER_URL,
    [string]$EnrollmentToken = $env:ENROLLMENT_TOKEN,
    [string]$InstallDir      = 'C:\ProgramData\EDRAgent',
    # PowerShell 5.1 (Windows 標準) に null 合体演算子 ?? は無く、書くと
    # **スクリプト全体が構文エラーになります**（1 行も走りません）。
    # #Requires -Version 5.1 を宣言している以上、if で書きます。
    [string]$LogLevel        = $(if ($env:LOG_LEVEL) { $env:LOG_LEVEL } else { 'info' }),
    # ベンダ公開鍵の SHA-256 フィンガープリント。**配布サーバ以外の経路**で受け取った
    # 値を渡すと、署名済みリリースマニフェストを検証してから入れる（台帳 P1-9 残2）。
    # 未指定なら今までどおり入るが、その初回インストールは認証されていない。
    [string]$VendorKeyFingerprint = $env:EDR_VENDOR_KEY_FINGERPRINT,
    [string]$CaCertPath      = $env:EDR_CA_CERT_PATH,
    # プラットフォーム CA の SHA-256 フィンガープリント（コロン付き・無し、大文字・小文字
    # どれでもよい）。-CaCertPath を渡さず ServerUrl から CA を取るときは必須。
    [string]$CaFingerprint   = $env:EDR_CA_FINGERPRINT,
    # gRPC の送り先（ingestion）を "ホスト:ポート" で。server.grpc_address に書く。
    # 未指定なら書かず、従来どおり ServerUrl のホストの 9091 へ繋ぐ。REST の API と
    # 取り込み口が別の名前で届くときだけ使う。mTLS では取り込み口の証明書がこの
    # ホストを含むこと。ライブレスポンスの照合は ServerUrl のまま。
    [string]$GrpcAddress     = $env:EDR_GRPC_ADDRESS,
    [switch]$IngestionTls,
    [switch]$Plaintext,
    [switch]$SkipVerify
)

# **既定は mTLS（台帳 P1-13）。平文は -Plaintext / EDR_INGESTION_TLS=0 のときだけ。**
# 以前は未指定が平文で、新しい端末は黙って無認証の gRPC で繋いでいた。
# 平文の取り込み口のままの既存サーバに入れるときは明示する（どちらもフォールバックは
# 無いので、サーバに合わせる）。
$tlsEnv = if ($env:EDR_INGESTION_TLS) { $env:EDR_INGESTION_TLS.Trim() } else { '' }
if ($tlsEnv -eq '0') {
    $Plaintext = [switch]$true
}
elseif ($tlsEnv -ne '' -and $tlsEnv -ne '1') {
    Write-Host '[ERROR] EDR_INGESTION_TLS must be 1 (mTLS, the default) or 0 (plaintext).' -ForegroundColor Red
    exit 1
}
if ($PSBoundParameters.ContainsKey('IngestionTls') -and -not $IngestionTls) {
    $Plaintext = [switch]$true
}
if ($Plaintext -and (-not [string]::IsNullOrWhiteSpace($CaCertPath) -or $IngestionTls -or $tlsEnv -eq '1')) {
    Write-Host '[ERROR] -Plaintext / EDR_INGESTION_TLS=0 contradicts -IngestionTls / -CaCertPath / EDR_INGESTION_TLS=1. Drop one of them.' -ForegroundColor Red
    exit 1
}
$IngestionTls = [switch](-not $Plaintext)
if ($Plaintext) {
    Write-Host '[WARN] Plaintext gRPC to ingestion. Anyone who reaches port 9091 can pose as this agent. Use it only while the server''s ingestion still runs plaintext; move with docs/ops/エージェントのmTLS移行手順.md.' -ForegroundColor Yellow
}

# **平文の HTTP で CA を取りに行かない。** mTLS 構成で -CaCertPath が無ければ
# Install-PlatformCa が ServerUrl から CA を取るが、http:// だと経路上の誰でも
# CA を差し替えられ、以後エージェントは偽のサーバを正規として信頼する。
# 何も入れる前にここで止め、CA ファイルを明示的に渡させる
# （-notmatch は大文字小文字を区別しない）。
if ($IngestionTls -and [string]::IsNullOrWhiteSpace($CaCertPath) -and $ServerUrl -notmatch '^https://') {
    Write-Host "[ERROR] Refusing to fetch the platform CA over plain HTTP ($ServerUrl): anyone on the path could substitute it. Use an https:// -ServerUrl, or copy the CA to this host and pass -CaCertPath C:\path\to\ca.crt. (The installer enrolls over mTLS by default; only if the server's ingestion still runs plaintext, pass -Plaintext.)" -ForegroundColor Red
    exit 1
}

# **ServerUrl から取る CA は、指紋が一致しない限り使わない。** 取得は HTTPS でも、
# その信頼は OS の証明書ストア（-SkipVerify なら何も無し）に依るだけで、この CA が
# プラットフォームのものだとは確かめていない。運用者が別経路で確かめた SHA-256 と
# 突き合わせる（手順書 §3-3）。-CaCertPath で渡した CA は、指紋があれば照合する。
# 何も入れる前に、指紋の有無と書式をここで確かめる。
if (-not [string]::IsNullOrWhiteSpace($CaFingerprint)) {
    $CaFingerprint = ($CaFingerprint -replace '[:\s]', '').ToUpperInvariant()
    if ($CaFingerprint -notmatch '^[0-9A-F]{64}$') {
        Write-Host '[ERROR] -CaFingerprint must be a SHA-256 fingerprint (64 hex digits, colons allowed).' -ForegroundColor Red
        exit 1
    }
}
elseif ($IngestionTls -and [string]::IsNullOrWhiteSpace($CaCertPath)) {
    Write-Host "[ERROR] The installer enrolls over mTLS by default. Without -CaCertPath it fetches the platform CA from $ServerUrl, which needs -CaFingerprint (or EDR_CA_FINGERPRINT): the SHA-256 of the CA, checked out of band. Get it on the server with: openssl x509 -noout -fingerprint -sha256 -in <certs_data>/ca.crt  -- Only if the server's ingestion still runs plaintext, pass -Plaintext instead." -ForegroundColor Red
    exit 1
}

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ─── Enforce TLS 1.2+ ────────────────────────────────────────────────────────
[Net.ServicePointManager]::SecurityProtocol = `
    [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13

if ($SkipVerify) {
    Add-Type -TypeDefinition @'
using System.Net;
using System.Security.Cryptography.X509Certificates;
public class TrustAllCerts : ICertificatePolicy {
    public bool CheckValidationResult(
        ServicePoint svcPoint, X509Certificate cert,
        WebRequest req, int problemCode) { return true; }
}
'@
    [Net.ServicePointManager]::CertificatePolicy = New-Object TrustAllCerts
    Write-Warning 'TLS verification disabled (SkipVerify). Do not use in production.'
}

# ─── Service configuration ────────────────────────────────────────────────────
$ServiceName        = 'EDRWatchdog'
$ServiceDisplayName = 'Kizashi Watchdog'
$ServiceDescription = 'Kizashi Endpoint Detection and Response — watchdog supervisor for edr-agent'

# ─── Directory layout ─────────────────────────────────────────────────────────
$BinDir        = Join-Path $InstallDir 'bin'
$ConfigDir     = Join-Path $InstallDir 'config'
$LogDir        = Join-Path $InstallDir 'logs'
$DataDir       = Join-Path $InstallDir 'data'
$QuarantineDir = Join-Path $InstallDir 'quarantine'
$TmpDir        = Join-Path $env:TEMP "edr-install-$(Get-Random)"

$AgentExe    = Join-Path $BinDir 'edr-agent.exe'
$WatchdogExe = Join-Path $BinDir 'edr-watchdog.exe'
$ConfigFile  = Join-Path $InstallDir 'agent.toml'
$CaCertFile  = Join-Path $InstallDir 'ca.crt'
$PidFile     = Join-Path $InstallDir 'edr-watchdog.pid'

# ─── Console helpers ─────────────────────────────────────────────────────────
function Write-Section([string]$msg) {
    Write-Host "`n==> $msg" -ForegroundColor Cyan -BackgroundColor Black
}
function Write-Step([string]$msg) {
    Write-Host "    -> $msg" -ForegroundColor DarkCyan
}
function Write-Info([string]$msg) {
    Write-Host "[INFO]  $msg" -ForegroundColor Green
}
function Write-Warn([string]$msg) {
    Write-Host "[WARN]  $msg" -ForegroundColor Yellow
}
function Write-Fail([string]$msg) {
    Write-Host "[ERROR] $msg" -ForegroundColor Red
    throw $msg
}

# ─── Cleanup on failure ───────────────────────────────────────────────────────
$CleanupActions = [System.Collections.Generic.List[scriptblock]]::new()

function Register-Cleanup([scriptblock]$action) {
    $CleanupActions.Insert(0, $action)
}

function Invoke-Cleanup {
    foreach ($action in $CleanupActions) {
        try { & $action } catch { Write-Warn "Cleanup step failed: $_" }
    }
}

# ─── Prerequisite checks ─────────────────────────────────────────────────────
function Assert-Administrator {
    $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]$identity
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Fail 'This installer must be run as Administrator. Right-click PowerShell and select "Run as Administrator".'
    }
}

function Assert-Parameters {
    if ([string]::IsNullOrWhiteSpace($ServerUrl)) {
        Write-Fail 'ServerUrl is required. Set -ServerUrl or $env:SERVER_URL.'
    }
    if ([string]::IsNullOrWhiteSpace($EnrollmentToken)) {
        Write-Fail 'EnrollmentToken is required. Set -EnrollmentToken or $env:ENROLLMENT_TOKEN.'
    }
    # Normalize: strip trailing slash
    $script:ServerUrl = $ServerUrl.TrimEnd('/')
    # エージェントは scheme 付きの grpc_address で起動を断るので、ここで止める。
    if (-not [string]::IsNullOrWhiteSpace($GrpcAddress)) {
        $script:GrpcAddress = $GrpcAddress.Trim()
        if ($script:GrpcAddress -notmatch '^([A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\]):[0-9]{1,5}$') {
            Write-Fail "GrpcAddress must be host:port without a scheme (e.g. ingest.example.com:9091), got: $GrpcAddress"
        }
    }
}

# ─── Architecture detection ───────────────────────────────────────────────────
function Get-Architecture {
    $proc = (Get-CimInstance -ClassName Win32_Processor -Property Architecture |
             Select-Object -First 1).Architecture
    switch ($proc) {
        12   { return 'arm64' }   # ARM64
        9    { return 'amd64' }   # x64
        0    { return 'amd64' }   # x86 (treat as amd64; agent is 64-bit only)
        default { return 'amd64' }
    }
}

# ─── Download and SHA-256 verification ───────────────────────────────────────
# ─── 初回インストールの真正性（台帳 P1-9 残2）─────────────────────────────
#
# 自動更新（2回目以降）はベンダ鍵で署名された release.json を端末が検証するので、
# 配布サーバを取られても偽のバイナリは入らない。**初回インストールはそこが空いて
# いる** —— このスクリプト自身が同じサーバから降ってくるからである。
#
# サーバから来た値どうしを突き合わせても何も証明できない。**別経路で受け取った
# フィンガープリント 1 つだけ**が信頼の起点になる。そこから
# 公開鍵 → release.json の署名 → バイナリの SHA-256 と連鎖する。
#
# 本当の解は OS のコード署名（Authenticode）で、それは証明書の調達が要る。ここに
# あるのはその手前の、運用で閉じる手段。
#
# ★ **フィンガープリント未指定なら、この経路は一切動かない**（＝従来どおりの挙動）。
#   指定されたときに検証できなければ**必ず中止する**。「検証したつもり」で通る道を
#   作らないこと —— それは検証が無いより悪い。
$script:VendorPublicKeyPem = @'
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEpZbcYaJEzqeApKFM9qlMvzqGSwhQ
DIyAWBUvjwIXLQnK3bUmCPDvPGxJ0vuHf8/DeXI1kCge7Xhh2uIE4PHK4g==
-----END PUBLIC KEY-----
'@

$script:ReleaseManifest = $null   # 検証を通った release.json（$null なら未検証）

function Get-VendorKeyDer {
    param([string]$Pem = $script:VendorPublicKeyPem)
    $b64 = ($Pem -split "`n" | Where-Object { $_ -notmatch 'KEY-----' }) -join ''
    return [Convert]::FromBase64String($b64.Trim())
}

# ConvertFrom-DerEcdsaSignature turns ASN.1 DER (30 .. 02 r 02 s) into the
# fixed-width r||s .NET expects. 手順は server/internal/license の SignDetached が
# 出す形に対応し、Go で同じ手順をなぞって正しさを確かめてある。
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

# ★ 鍵を差し替える口を**検証側にだけ**置く。本番の呼び出し (Confirm-ReleaseAuthenticity)
# は既定の埋め込み鍵しか使わない。テストは**検証を無効化するのではなく、同じ検証コードを
# 別の鍵で通す** —— agent/internal/updater の manifestVerify、server の bundleVerify と
# 同じ方針。秘密鍵はオフラインにあるので、埋め込み鍵に対する署名はテストでは作れない。
function Test-VendorSignature {
    param([byte[]]$Payload, [string]$SignatureBase64,
          [string]$PublicKeyPem = $script:VendorPublicKeyPem)

    $der = Get-VendorKeyDer -Pem $PublicKeyPem
    # SPKI の末尾 65 バイトが 0x04||X||Y（P-256 の非圧縮点）。ImportSubjectPublicKeyInfo は
    # Windows PowerShell 5.1 に無いので、ここだけ自前で取り出す。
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

function Confirm-ReleaseAuthenticity {
    Write-Section 'Verifying release authenticity'

    if ([string]::IsNullOrWhiteSpace($VendorKeyFingerprint)) {
        Write-Warn 'EDR_VENDOR_KEY_FINGERPRINT が指定されていません。'
        Write-Warn 'この初回インストールは**認証されていません** — バイナリもチェックサムも'
        Write-Warn 'このスクリプト自身も、同じサーバから降ってきたものです。配布サーバが'
        Write-Warn '侵害されていた場合、それを検出する手段はありません。'
        Write-Warn '帯域外での検証手順: docs/ops/初回インストールの帯域外検証.md'
        return
    }

    # 1) 埋め込まれた鍵が、帯域外で受け取った値と同じものか。
    #    **ここだけがサーバの外から来た情報**で、信頼の起点になる。
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $got = ([BitConverter]::ToString($sha.ComputeHash((Get-VendorKeyDer)))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }

    $want = $VendorKeyFingerprint.Replace(':', '').Replace(' ', '').Trim().ToLowerInvariant()
    if ($want -ne $got) {
        Write-Fail @"
ベンダ公開鍵のフィンガープリントが一致しません。
  期待 (帯域外): $want
  このスクリプト: $got
**このスクリプトは我々が配ったものではない可能性があります。** 中止します。
"@
    }
    Write-Step 'Vendor key fingerprint matches the out-of-band value'

    # 2) その鍵で release.json の署名を検証する。
    #
    # ★ **必ずファイルへ落として生バイトを読む。**
    #   `(Invoke-WebRequest ...).Content` は**復号済みの文字列**を返す。それを
    #   UTF8.GetBytes で戻しても、元のバイト列には戻らない —— サーバは
    #   release.json を `application/json`（charset 無し）で返すので、
    #   Windows PowerShell 5.1 は ISO-8859-1 として復号する。notes に日本語が
    #   1 文字でもあれば（手順書の例がまさに `--notes "2026-08 定例"`）、
    #   バイト列が変わって**検証に失敗し、検証付きの Windows 導入が全て止まる。**
    #   署名対象は受け取ったバイト列そのものなので、文字列を経由させない。
    $manifestUrl  = "$ServerUrl/api/v1/agents/release-manifest"
    $manifestPath = Join-Path $TmpDir 'release.json'
    $sigPath      = Join-Path $TmpDir 'release.json.sig'

    try { Invoke-WebRequest -Uri $manifestUrl -OutFile $manifestPath -UseBasicParsing }
    catch { Write-Fail "リリースマニフェストを取得できません ($manifestUrl): $_" }
    try { Invoke-WebRequest -Uri "$manifestUrl.sig" -OutFile $sigPath -UseBasicParsing }
    catch { Write-Fail "リリースマニフェストの署名を取得できません: $_" }

    $bytes = [IO.File]::ReadAllBytes($manifestPath)
    # 署名は base64（ASCII）なので、こちらは文字列で読んで問題ない。
    $sigText = (Get-Content -Path $sigPath -Raw).Trim()

    $okSig = $false
    try { $okSig = Test-VendorSignature -Payload $bytes -SignatureBase64 $sigText }
    catch {
        # **検証できなかったことを「検証した」に倒さない。**
        Write-Fail @"
リリースマニフェストの署名を検証できませんでした: $_
フィンガープリントを指定した以上、検証できないまま続けると「検証したつもり」に
なるので中止します。PowerShell 7 で実行するか、指定を外して（認証されないことを
承知で）再実行してください。
"@
    }
    if (-not $okSig) {
        Write-Fail 'リリースマニフェストの署名が不正です。配布物が差し替えられている可能性があります。中止します。'
    }
    Write-Step 'Release manifest signature verified'

    # 検証を通った**そのバイト列**を解釈する。ここだけ別経路で読み直さない。
    $script:ReleaseManifest = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
}

# Get-ManifestSha256 returns the digest the signed manifest commits to, or $null.
function Get-ManifestSha256 {
    param([string]$Filename)
    if ($null -eq $script:ReleaseManifest) { return $null }
    foreach ($a in $script:ReleaseManifest.artifacts) {
        if ($a.filename -eq $Filename) { return ([string]$a.sha256).ToLowerInvariant() }
    }
    return $null
}

function Invoke-VerifiedDownload {
    param(
        [string]$Url,
        [string]$Destination,
        [string]$ChecksumUrl,
        # 署名済みマニフェスト上の配布物名（例 edr-agent-windows-amd64.exe）。
        [string]$ManifestFilename
    )

    Write-Step "Downloading: $Url"
    try {
        Invoke-WebRequest -Uri $Url -OutFile $Destination -UseBasicParsing
    }
    catch {
        Write-Fail "Download failed for ${Url}: $_"
    }

    # **期待値の出どころが 2 通りある。** 署名済みマニフェストが検証できていれば
    # そちらを使う — そこはベンダ鍵に繋がっているので、サーバを信じなくてよい。
    # 検証していない場合だけ、サーバのチェックサム API に落ちる（＝転送中に壊れて
    # いないことしか言えない、従来どおりの弱い検証）。
    $expectedHash = Get-ManifestSha256 -Filename $ManifestFilename
    if ($expectedHash) {
        Write-Step 'Verifying SHA-256 against the signed release manifest'
    }
    else {
        if ($null -ne $script:ReleaseManifest) {
            Write-Fail "署名済みマニフェストに $ManifestFilename がありません。この配布元は、この構成向けの配布物を署名していません。中止します。"
        }

        Write-Step "Downloading checksum: $ChecksumUrl"
        $checksumContent = try {
            (Invoke-WebRequest -Uri $ChecksumUrl -UseBasicParsing).Content
        }
        catch {
            Write-Fail "Checksum download failed for ${ChecksumUrl}: $_"
        }

        # Checksum endpoint returns JSON: {"platform":...,"arch":...,"binary":...,"checksum":"<hex>"}
        $expectedHash = try {
            ($checksumContent | ConvertFrom-Json).checksum.ToLowerInvariant()
        }
        catch {
            # Fall back to plain text format (first whitespace-delimited token)
            ($checksumContent -split '\s+')[0].Trim().ToLowerInvariant()
        }
        if ([string]::IsNullOrWhiteSpace($expectedHash)) {
            Write-Fail "Checksum response is empty or malformed: $ChecksumUrl"
        }
        Write-Step 'Verifying SHA-256 (unauthenticated: server-provided)'
    }

    $actualHash = (Get-FileHash -Path $Destination -Algorithm SHA256).Hash.ToLowerInvariant()

    if ($actualHash -ne $expectedHash) {
        Remove-Item $Destination -Force -ErrorAction SilentlyContinue
        Write-Fail "Checksum mismatch for $(Split-Path $Destination -Leaf)!`n  Expected: $expectedHash`n  Got:      $actualHash`nThe download may be corrupted or tampered with."
    }

    Write-Step "Checksum verified: $($actualHash.Substring(0,16))..."
}

# ─── Directory creation with ACLs ─────────────────────────────────────────────
function New-SecureDirectory([string]$Path) {
    if (-not (Test-Path $Path)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }
    # Restrict access: SYSTEM + Administrators full control only
    $acl = Get-Acl $Path
    $acl.SetAccessRuleProtection($true, $false)
    $acl.Access | ForEach-Object { $acl.RemoveAccessRule($_) | Out-Null }
    foreach ($account in @('SYSTEM', 'Administrators')) {
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $account,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        $acl.AddAccessRule($rule)
    }
    Set-Acl -Path $Path -AclObject $acl
}

function New-AllDirectories {
    $dirs = @($InstallDir, $BinDir, $ConfigDir, $LogDir, $DataDir, $QuarantineDir)
    foreach ($dir in $dirs) {
        New-SecureDirectory $dir
        Write-Step "Created: $dir"
    }
}

# ─── Configuration file ───────────────────────────────────────────────────────
# Get-ExistingAgentId returns the agent ID already recorded in $ConfigFile,
# or $null on a first install.
#
# **入れ直しで ID が変わると、サーバから見て別の端末になります。** 古い行は
# 「非アクティブ」として一覧に残り、プランの台数も食い続けます（行を消すと
# ON DELETE CASCADE でその端末のアラート履歴まで消えるので、消せません）。
# 実測: Windows Server 1 台が入れ直しで 2 行になり、Free の 5 台上限に達した。
# ─── Platform CA (mTLS ingestion only) ───────────────────────────────────────
# ingestion が TLS_ENABLED=true のとき、エージェントは ca.crt でサーバを検証して
# から Enroll し、得た証明書で接続する（台帳 P1-13）。ca.crt が無いと平文で
# 掛けに行き、TLS のリスナには 1 本も繋がらない。
#
# 取得元は ServerUrl（HTTPS）で、そこへの信頼は OS の証明書ストアに依る。
# -SkipVerify と併用すると、この CA ごとすり替えられ得る。
function Install-PlatformCa {
    if (-not $IngestionTls) { return $null }

    if (-not [string]::IsNullOrWhiteSpace($CaCertPath)) {
        Write-Step "Using CA certificate: $CaCertPath"
        Copy-Item -Path $CaCertPath -Destination $CaCertFile -Force
    }
    else {
        if ($SkipVerify) {
            Write-Warn 'Fetching the platform CA with TLS verification disabled: a man-in-the-middle could substitute it. Prefer -CaCertPath.'
        }
        $caUrl = "$ServerUrl/api/v1/agents/bootstrap/cert/ca"
        Write-Step "Fetching platform CA: $caUrl"
        try { Invoke-WebRequest -Uri $caUrl -OutFile $CaCertFile -UseBasicParsing }
        catch { Write-Fail "Could not fetch the platform CA from $caUrl : $_" }
    }

    # 読めない CA を置いたまま進むと、エージェントは起動のたびに接続に失敗
    # するだけになる。ここで止める。
    try {
        $ca = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $CaCertFile
    }
    catch {
        Remove-Item -Path $CaCertFile -Force -ErrorAction SilentlyContinue
        Write-Fail "The CA certificate is not a valid X.509 certificate: $CaCertFile"
    }

    # 指紋を照合する（取得した CA は必須、-CaCertPath の CA は渡されたときだけ）。
    # 合わなければ置いた ca.crt を消して止める —— 残すとエージェントがそれを信頼する。
    if (-not [string]::IsNullOrWhiteSpace($CaFingerprint)) {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $caFp = ([System.BitConverter]::ToString($sha.ComputeHash($ca.RawData)) -replace '-', '') }
        finally { $sha.Dispose() }
        if ($caFp -ne $CaFingerprint) {
            Remove-Item -Path $CaCertFile -Force -ErrorAction SilentlyContinue
            Write-Fail "The platform CA fingerprint is $caFp, not the expected $CaFingerprint. It was not installed."
        }
        Write-Step "Platform CA fingerprint matches ($caFp)"
    }
    Write-Step "Platform CA: $($ca.Subject) (thumbprint $($ca.Thumbprint))"
    return $CaCertFile
}

function Get-ExistingAgentId {
    if (-not (Test-Path $ConfigFile)) { return $null }
    foreach ($line in Get-Content -Path $ConfigFile -ErrorAction SilentlyContinue) {
        if ($line -match '^\s*id\s*=\s*"([^"]+)"') { return $Matches[1] }
    }
    return $null
}

function Write-AgentConfig([string]$CaPath) {
    # TLS のときは client_cert / client_key も最初から書く。ファイルは初回登録
    # （agent/internal/enrollment）がこの名前で置くので、登録が起動後に遅れて
    # 成功しても、エージェントは設定を読み直さずに次の再接続で使い始める。
    $caLine = '# ca_cert = ""  # plaintext: installed with -Plaintext'
    if (-not [string]::IsNullOrWhiteSpace($CaPath)) {
        $esc = { param($p) $p.Replace('\','\\') }
        $caLine = @(
            "ca_cert              = `"$(& $esc $CaPath)`"",
            "client_cert          = `"$(& $esc (Join-Path $InstallDir 'agent.crt'))`"",
            "client_key           = `"$(& $esc (Join-Path $InstallDir 'agent.key'))`""
        ) -join "`n"
    }
    # 指定したときだけ効く行を書く。未指定なら注記の 1 行だけで、効く設定は以前と変わらない。
    $grpcLine = '# grpc_address = "ingest.example.com:9091"  # optional: ingestion gRPC host:port when it differs from url'
    if (-not [string]::IsNullOrWhiteSpace($GrpcAddress)) {
        $grpcLine = "grpc_address         = `"$GrpcAddress`""
    }
    $agentId = Get-ExistingAgentId
    if ($agentId) {
        Write-Step "Reusing existing agent ID: $agentId"
    }
    else {
        $agentId = [System.Guid]::NewGuid().ToString()
    }
    $hostname = $env:COMPUTERNAME
    $now      = Get-Date -Format 'yyyy-MM-ddTHH:mm:ssZ'

    $config = @"
# Kizashi Agent Configuration
# Generated by install.ps1 on $now
# Do not edit manually -- changes may be overwritten by policy sync.

[agent]
id       = "$agentId"
hostname = "$hostname"

[server]
url                  = "$ServerUrl"
grpc_port            = 9090
ingestion_grpc_port  = 9091
$grpcLine
connect_timeout_sec  = 30
$caLine
# cert_pins = []  # Optional: SHA-256 SPKI pins for certificate pinning

[collection]
process_monitoring        = true
file_monitoring           = true
network_monitoring        = true
dns_monitoring            = true
registry_monitoring       = true
auth_monitoring           = true
yara_scan_on_exec         = true
event_batch_interval_ms   = 500
config_poll_interval_sec  = 300
local_buffer_size_mb      = 100
max_events_per_second     = 1000

monitored_paths    = ["C:\\Users", "C:\\Windows\\Temp", "C:\\ProgramData"]
excluded_paths     = ["C:\\Windows\\WinSxS", "C:\\Windows\\SoftwareDistribution"]

[logging]
level       = "$LogLevel"
file        = "$($LogDir.Replace('\','\\'))\\agent.log"
max_size_mb = 50
max_backups = 5

[quarantine]
dir = "$($QuarantineDir.Replace('\','\\'))"

[fim]
enabled      = true
interval_sec = 60
"@

    Write-Step "Writing config: $ConfigFile"
    $config | Set-Content -Path $ConfigFile -Encoding UTF8

    # Restrict config permissions
    $acl = Get-Acl $ConfigFile
    $acl.SetAccessRuleProtection($true, $false)
    $acl.Access | ForEach-Object { $acl.RemoveAccessRule($_) | Out-Null }
    foreach ($account in @('SYSTEM', 'Administrators')) {
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $account,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.InheritanceFlags]::None,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        $acl.AddAccessRule($rule)
    }
    Set-Acl -Path $ConfigFile -AclObject $acl

    # Store enrollment token separately for first-run enrollment.
    # edr-agent reads it on first start (agent/internal/enrollment), enrolls
    # under the agent ID written above, saves agent.key/agent.crt next to this
    # file and deletes the token. Keep it next to agent.toml: the agent looks
    # for it in the config file's directory, and enrollment_test.go checks it.
    $tokenFile = Join-Path $InstallDir 'enrollment.token'
    $EnrollmentToken | Set-Content -Path $tokenFile -Encoding ASCII -NoNewline
    $acl = Get-Acl $tokenFile
    $acl.SetAccessRuleProtection($true, $false)
    $acl.Access | ForEach-Object { $acl.RemoveAccessRule($_) | Out-Null }
    foreach ($account in @('SYSTEM', 'Administrators')) {
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $account,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.InheritanceFlags]::None,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        $acl.AddAccessRule($rule)
    }
    Set-Acl -Path $tokenFile -AclObject $acl

    Write-Step "Agent ID: $agentId"
    return $agentId
}

# ─── Windows Service ──────────────────────────────────────────────────────────
function Install-WatchdogService {
    # Remove existing service if present
    $existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($existing) {
        Write-Step "Stopping and removing existing service: $ServiceName"
        if ($existing.Status -ne 'Stopped') {
            Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 3
        }
        & sc.exe delete $ServiceName | Out-Null
        Start-Sleep -Seconds 2
    }

    # Build the service binary path — watchdog supervises the agent
    $binPath = "`"$WatchdogExe`" --agent `"$AgentExe`" --config `"$ConfigFile`" --pidfile `"$PidFile`""

    Write-Step "Creating Windows service: $ServiceName"
    New-Service `
        -Name $ServiceName `
        -DisplayName $ServiceDisplayName `
        -Description $ServiceDescription `
        -BinaryPathName $binPath `
        -StartupType Automatic `
        -ErrorAction Stop | Out-Null

    # Configure failure recovery: restart on crash (10s, 30s, 60s delays)
    & sc.exe failure $ServiceName reset= 86400 actions= restart/10000/restart/30000/restart/60000 | Out-Null

    # Also recover when the service reports an error exit *without* crashing.
    #
    # ウォッチドッグの自己更新はこれに乗る: 新しい実体を据えたあと、自分で
    # エラー終了を申告して SCM に起こし直してもらう。**このフラグが無いと
    # 復旧アクションは走らず、サービスは停止したままになる**（2026-09-09 に
    # Windows 11 で実測）。ウォッチドッグ自身も起動時に同じ設定を確かめて
    # 立て直すので、古い端末でも新しい実体が入れば有効になる。
    & sc.exe failureflag $ServiceName 1 | Out-Null

    # Set service to run as LocalSystem with a delayed start
    & sc.exe config $ServiceName start= delayed-auto | Out-Null

    Register-Cleanup {
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if ($svc) {
            Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
            & sc.exe delete $ServiceName | Out-Null
        }
    }

    Write-Step "Starting service: $ServiceName"
    Start-Service -Name $ServiceName

    # Add Windows Defender exclusion for agent directory
    try {
        Add-MpPreference -ExclusionPath $InstallDir -ErrorAction SilentlyContinue
        Write-Step "Added Windows Defender exclusion for: $InstallDir"
    }
    catch {
        Write-Warn "Could not add Windows Defender exclusion (non-fatal): $_"
    }
}

# ─── Service health check ─────────────────────────────────────────────────────
function Wait-ServiceRunning {
    $tries   = 0
    $maxTries = 15

    Write-Step "Waiting for service to start..."
    while ($tries -lt $maxTries) {
        Start-Sleep -Seconds 2
        $tries++
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -eq 'Running') {
            return $true
        }
    }
    return $false
}

# ─── Post-install summary ─────────────────────────────────────────────────────
function Write-Summary {
    Write-Host ''
    Write-Host '╔══════════════════════════════════════════════════════════╗' -ForegroundColor Green
    Write-Host '║     Kizashi Agent -- Installation Complete         ║' -ForegroundColor Green
    Write-Host '╚══════════════════════════════════════════════════════════╝' -ForegroundColor Green
    Write-Host ''
    Write-Host "  Server:    $ServerUrl"
    Write-Host "  Config:    $ConfigFile"
    Write-Host "  Logs:      $LogDir"
    Write-Host "  Service:   $ServiceName"
    Write-Host ''
    Write-Host '  Management commands:' -ForegroundColor Cyan
    Write-Host "    Status:  Get-Service $ServiceName"
    Write-Host "    Logs:    Get-Content '$LogDir\watchdog.log' -Wait -Tail 50"
    # watchdog.log が 0 バイトのときは、そのファイルが「今の」書き先とは限らない。
    # 配置の異なるインストーラの痕跡が端末に残り、入れ直してもログは消えないので、
    # 古い 0 バイトのファイルがそのまま在り続ける（2026-09-16 に実測）。
    # ウォッチドッグ自身に書き先を答えさせること。
    Write-Host "    Where:   & '$WatchdogExe' --config '$ConfigFile' --log-path"
    Write-Host "    Restart: Restart-Service $ServiceName"
    Write-Host "    Stop:    Stop-Service $ServiceName"
    Write-Host ''
    Write-Host "  Dashboard: $ServerUrl" -ForegroundColor Cyan
    Write-Host ''
}

# ─── Main ────────────────────────────────────────────────────────────────────
function Invoke-Install {
    Write-Host ''
    Write-Host 'Kizashi -- Agent Installer (Windows)' -ForegroundColor Cyan
    Write-Host "Timestamp: $(Get-Date -Format 'yyyy-MM-dd HH:mm UTC')"
    Write-Host ''

    Write-Section 'Checking prerequisites'
    Assert-Administrator
    Assert-Parameters

    $arch = Get-Architecture
    Write-Info "Platform: windows/$arch"

    Write-Section 'Creating temporary workspace'
    New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null
    Register-Cleanup { Remove-Item $TmpDir -Recurse -Force -ErrorAction SilentlyContinue }

    # バイナリを落とす前に真正性の起点を確定させる。順序に意味がある —
    # 落としてから検証すると、検証に失敗しても「もう落ちている」状態が残る。
    Confirm-ReleaseAuthenticity

    Write-Section 'Downloading binaries'
    $agentFilename    = "edr-agent-windows-${arch}.exe"
    $watchdogFilename = "edr-watchdog-windows-${arch}.exe"

    $agentUrl    = "$ServerUrl/api/v1/agents/download?platform=windows&arch=$arch"
    $watchdogUrl = "$ServerUrl/api/v1/agents/download?platform=windows&arch=$arch&binary=watchdog"

    $agentChecksumUrl    = "$ServerUrl/api/v1/agents/download/checksum?platform=windows&arch=$arch"
    $watchdogChecksumUrl = "$ServerUrl/api/v1/agents/download/checksum?platform=windows&arch=$arch&binary=watchdog"

    $tmpAgent    = Join-Path $TmpDir $agentFilename
    $tmpWatchdog = Join-Path $TmpDir $watchdogFilename

    Invoke-VerifiedDownload `
        -Url $agentUrl `
        -Destination $tmpAgent `
        -ChecksumUrl $agentChecksumUrl `
        -ManifestFilename $agentFilename

    Invoke-VerifiedDownload `
        -Url $watchdogUrl `
        -Destination $tmpWatchdog `
        -ChecksumUrl $watchdogChecksumUrl `
        -ManifestFilename $watchdogFilename

    Write-Section 'Creating directory structure'
    New-AllDirectories

    Write-Section 'Installing binaries'
    Copy-Item -Path $tmpAgent    -Destination $AgentExe    -Force
    Copy-Item -Path $tmpWatchdog -Destination $WatchdogExe -Force
    Write-Step "Installed: $AgentExe"
    Write-Step "Installed: $WatchdogExe"

    Write-Section 'Writing configuration'
    $caPath  = Install-PlatformCa
    $agentId = Write-AgentConfig -CaPath $caPath

    Write-Section 'Installing Windows service'
    Install-WatchdogService

    Write-Section 'Verifying service health'
    if (Wait-ServiceRunning) {
        Write-Info 'Service is running.'
    }
    else {
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        Write-Warn "Service did not reach Running state. Current status: $($svc.Status)"
        Write-Warn "Check logs at: $LogDir\watchdog.log"
    }

    # Cleanup temp files (success path — remove from undo list)
    Remove-Item $TmpDir -Recurse -Force -ErrorAction SilentlyContinue

    Write-Summary
}

# ─── Entry point ─────────────────────────────────────────────────────────────
try {
    Invoke-Install
}
catch {
    Write-Host "`n[ERROR] Installation failed: $_" -ForegroundColor Red
    Write-Host '        Rolling back partial installation...' -ForegroundColor Yellow
    Invoke-Cleanup
    exit 1
}
