#requires -Version 5.1
# -*- coding: utf-8 -*-
#
# ★ **このファイルは UTF-8 BOM 付きで保存すること。** Windows PowerShell 5.1 は
#   BOM が無い .ps1 をシステムの ANSI コードページで読む。日本語が cp1252 として
#   解釈されて文字列の終端が壊れ、**実行される前にパースエラーで落ちる**
#   （2026-09-16 に実測。pwsh 7 は通り、5.1 だけが落ちた）。install.ps1 も同じ理由で
#   BOM 付きで、Go 側の TestTheWindowsInstallerKeepsItsBom が外れないよう見張っている。
<#
.SYNOPSIS
  install.ps1 の真正性検証まわりを、実際の Windows / PowerShell で動かす。

.DESCRIPTION
  install.ps1 は Windows の初回インストーラで、署名済みリリースマニフェストを
  検証してからバイナリを入れる（台帳 P1-9 残2）。**この検証は Linux では動かせない** ——
  .NET の ECDsa と、Windows PowerShell 5.1 に無い API を避けた書き方が、実際に
  動くかどうかは実機でしか分からない。

  ここで確かめるのは 3 つ:

    1. DER (30 .. 02 r 02 s) → r||s の変換が正しいこと
    2. **Go 側 (server/internal/license の SignDetached) が作った本物の署名**が、
       この PowerShell で検証できること。自前で作った署名を自前で検証しても、
       両方が同じように間違っていれば通ってしまう
    3. 1 バイト変えれば落ちること（「常に通る検証」でないこと）

  テストは検証を**無効化しない**。同じ検証コードを、テスト鍵で通す
  （agent/internal/updater の manifestVerify と同じ方針）。埋め込み鍵の秘密鍵は
  オフラインにあるので、それに対する署名はここでは作れない。
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$here      = Split-Path -Parent $MyInvocation.MyCommand.Path
$installer = Join-Path (Split-Path -Parent $here) 'install.ps1'
$testdata  = Join-Path $here 'testdata'

$failures = New-Object System.Collections.ArrayList
function Assert([bool]$cond, [string]$what) {
    if ($cond) { Write-Host "  PASS  $what" -ForegroundColor Green }
    else { Write-Host "  FAIL  $what" -ForegroundColor Red; [void]$failures.Add($what) }
}

# install.ps1 を丸ごと実行せずに、検証まわりの定義だけ取り出す。
# **インストーラは単一ファイルで配る**（curl 一発で落とす形）ので、関数を別ファイルへ
# 切り出すことはできない。ここで切り出す側が合わせる。
$src = Get-Content -Path $installer -Raw
$wanted = @(
    "(?ms)^\`$script:VendorPublicKeyPem = @'.*?^'@",
    "(?ms)^function Get-VendorKeyDer \{.*?^\}",
    "(?ms)^function ConvertFrom-DerEcdsaSignature \{.*?^\}",
    "(?ms)^function Test-VendorSignature \{.*?^\}",
    "(?ms)^function Get-ManifestSha256 \{.*?^\}"
)
foreach ($re in $wanted) {
    $m = [regex]::Match($src, $re)
    if (-not $m.Success) {
        throw "install.ps1 から定義を取り出せない: $re`n書き方を変えたなら、このテストも追随させること。"
    }
    Invoke-Expression $m.Value
}

Write-Host "`n== DER 署名の分解 =="
# .NET が出す r||s を自分で DER に包み直し、パーサがそれを元に戻せることを見る。
$k = [System.Security.Cryptography.ECDsa]::Create(
    [System.Security.Cryptography.ECCurve]::CreateFromValue('1.2.840.10045.3.1.7'))
try {
    $msg = [Text.Encoding]::UTF8.GetBytes('roundtrip')
    $p1363 = $k.SignData($msg, [System.Security.Cryptography.HashAlgorithmName]::SHA256)

    function ConvertTo-DerInteger([byte[]]$v) {
        $i = 0
        while ($i -lt $v.Length - 1 -and $v[$i] -eq 0) { $i++ }
        $b = $v[$i..($v.Length - 1)]
        if ($b[0] -band 0x80) { $b = @([byte]0) + $b }   # 正の数であることを示す 0x00
        return @([byte]0x02, [byte]$b.Length) + $b
    }
    $rDer = ConvertTo-DerInteger $p1363[0..31]
    $sDer = ConvertTo-DerInteger $p1363[32..63]
    $body = $rDer + $sDer
    $der  = @([byte]0x30, [byte]$body.Length) + $body

    $back = ConvertFrom-DerEcdsaSignature -Der $der
    Assert ($back.Length -eq 64) 'r||s が 64 バイトに戻る'
    Assert (-not (Compare-Object $back $p1363)) 'DER に包んで戻すと元の r||s と一致する'
}
finally { $k.Dispose() }

Write-Host "`n== Go が署名したものを検証する =="
$payload = [IO.File]::ReadAllBytes((Join-Path $testdata 'release.json'))
$sigB64  = (Get-Content -Path (Join-Path $testdata 'release.json.sig') -Raw).Trim()
$testKey = Get-Content -Path (Join-Path $testdata 'testkey.pub.pem') -Raw

# 署名対象はファイルのバイト列そのもの。**checkout で改行が変換されていれば落ちる。**
# 落ちたときにそれと分かるようにしておく（testdata/.gitattributes が `* -text` で
# 止めているが、止まっていなかったときに原因が分からないのがいちばん高くつく）。
if ($payload -contains [byte]0x0D) {
    Write-Host '  NOTE  release.json に CR が入っている。checkout で LF→CRLF に変換された可能性が高い' -ForegroundColor Yellow
    Write-Host '        deploy/install/tests/testdata/.gitattributes の `* -text` が効いているか確認すること' -ForegroundColor Yellow
}
Assert (Test-VendorSignature -Payload $payload -SignatureBase64 $sigB64 -PublicKeyPem $testKey) `
    'SignDetached が作った署名を検証できる'

$tampered = [byte[]]$payload.Clone()
$tampered[$tampered.Length - 2] = [byte](($tampered[$tampered.Length - 2] + 1) % 256)
Assert (-not (Test-VendorSignature -Payload $tampered -SignatureBase64 $sigB64 -PublicKeyPem $testKey)) `
    '1 バイト変えると落ちる'

# **文字列を経由させてはいけない**ことを固定する。
#
# `(Invoke-WebRequest ...).Content` は復号済みの文字列を返す。サーバは release.json を
# charset 無しの application/json で返すので、Windows PowerShell 5.1 はこれを
# ISO-8859-1 として復号する。UTF8.GetBytes で戻しても元のバイト列にはならない。
# **notes に日本語が 1 文字でもあれば検証が落ち、検証付きの Windows 導入が全て止まる**
# （2026-09-16 のレビュー指摘。fixture の notes に非 ASCII を入れてあるのはこのため）。
$viaString = [Text.Encoding]::UTF8.GetBytes(
    [Text.Encoding]::GetEncoding('ISO-8859-1').GetString($payload))
Assert ($null -ne (Compare-Object $viaString $payload -SyncWindow 0)) `
    'fixture に非 ASCII が含まれている（この確認が意味を持つ前提）'
Assert (-not (Test-VendorSignature -Payload $viaString -SignatureBase64 $sigB64 -PublicKeyPem $testKey)) `
    '文字列を経由したバイト列では検証が落ちる（だから生バイトを読む）'

# 別の鍵で検証すれば落ちること（鍵を見ずに通していないこと）。
$other = [System.Security.Cryptography.ECDsa]::Create(
    [System.Security.Cryptography.ECCurve]::CreateFromValue('1.2.840.10045.3.1.7'))
try {
    $otherPem = "-----BEGIN PUBLIC KEY-----`n" +
        ([Convert]::ToBase64String($other.ExportSubjectPublicKeyInfo())) +
        "`n-----END PUBLIC KEY-----"
    Assert (-not (Test-VendorSignature -Payload $payload -SignatureBase64 $sigB64 -PublicKeyPem $otherPem)) `
        '別の鍵では通らない'
}
catch [System.Management.Automation.RuntimeException] {
    # ExportSubjectPublicKeyInfo は .NET Core 3.0+ のみ。5.1 では飛ばす
    # （この確認は pwsh 側の実行で取れている）。
    Write-Host '  SKIP  別の鍵では通らない（ExportSubjectPublicKeyInfo 無し）' -ForegroundColor Yellow
}
finally { $other.Dispose() }

Write-Host "`n== マニフェストからの digest 取り出し =="
$script:ReleaseManifest = [Text.Encoding]::UTF8.GetString($payload) | ConvertFrom-Json
Assert ((Get-ManifestSha256 -Filename 'edr-agent-linux-amd64') -eq
        'aaaabbbbccccddddeeeeffff00001111222233334444555566667777888899990') `
    '既定ビルドの digest を引ける'
Assert ((Get-ManifestSha256 -Filename 'edr-agent-linux-amd64-ebpf') -eq
        '1111111111111111111111111111111111111111111111111111111111111111') `
    'variant を取り違えない'
Assert ($null -eq (Get-ManifestSha256 -Filename 'edr-agent-darwin-arm64')) `
    '載っていない配布物には digest を返さない'

Write-Host ''
if ($failures.Count -gt 0) {
    Write-Host "FAILED: $($failures.Count) 件" -ForegroundColor Red
    exit 1
}
Write-Host 'install.ps1 の検証経路は、この PowerShell で動く' -ForegroundColor Green
