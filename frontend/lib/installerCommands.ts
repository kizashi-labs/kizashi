// Install commands shown on /admin/installer (buildInstallCommand / downloadUrl)
// and installer URLs for /admin/agent-deployment (installerOS 以下、ファイル後半)。
//
// Every command here ends in a route the API actually serves
// (server/internal/api/handlers/installer_handler.go) and carries an
// **enrollment token** — one issued with an expiry and a use limit
// (/api/v1/settings/enrollment-tokens, migration 521), or during the transition
// the shared settings.enrollment_token. Those are the only tokens the server
// accepts when an agent enrolls (store.AgentStore.VerifyEnrollmentToken).
//
// これまでの版は 3 つとも動かなかった:
//   - macOS は存在しない `/api/v1/installer/macos/:arch` を指していた（404）。
//   - Windows はスクリプトをトークン無しで iex した後、どこにも定義されて
//     いない `Install-EDRAgent` 関数を呼んでいた。
//   - どの OS も `installer_tokens` のトークンを渡していたが、サーバはそれを
//     登録で一切受け付けない（発行・一覧・失効しかしない）。

export type InstallerOS = 'linux' | 'windows' | 'macos'
export type InstallerArch = 'amd64' | 'arm64'

/** The path segment the API uses for each OS (`darwin`, not `macos`). */
export function apiOS(os: InstallerOS): 'linux' | 'windows' | 'darwin' {
  return os === 'macos' ? 'darwin' : os
}

/**
 * A SHA-256 fingerprint as 64 upper-case hex digits, from openssl's `AB:CD:…`
 * form, plain hex or lower case. `null` when it is not one.
 */
export function normalizeFingerprint(s: string): string | null {
  const hex = s.replace(/[:\s]/g, '').toUpperCase()
  return /^[0-9A-F]{64}$/.test(hex) ? hex : null
}

// ─── CA の指紋照合（caFingerprint を渡したとき） ─────────────────────────────
//
// サーバが配るスクリプトは、プラットフォーム CA を本体に埋め込んでいる
// （ingestion が mTLS のとき）。**スクリプトの中で指紋を確かめても意味が無い** ——
// スクリプトを差し替えられる相手は、確かめる処理ごと消せる。確かめるのは
// スクリプトの外、運用者が貼るこのコマンドで行う: スクリプトをファイルに落とし、
// 埋め込まれた CA の SHA-256 を、運用者が**別経路で**確かめた値と比べ、一致した
// ときだけ実行する（`curl | bash` はやめる）。
//
// 守れるのは CA とスクリプト本体まで。スクリプトが落とすエージェント本体は
// 同じサーバから来るので、これでは確かめていない（台帳 P1-13）。

function shWithCACheck(scriptUrl: string, fp: string, run: string): string {
  return [
    `f=$(mktemp) && curl -fsSL ${shSingleQuote(scriptUrl)} -o "$f" \\`,
    `  && fp=$(sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' "$f" | openssl x509 -noout -fingerprint -sha256 2>/dev/null | sed 's/^[^=]*=//' | tr -d ':') \\`,
    `  && if [ "$fp" = ${shSingleQuote(fp)} ]; then ${run.replace('SCRIPT', '"$f"')}; ` +
      `else echo "EDR: the CA in the installer does not match the fingerprint (got \${fp:-no CA}); not running it" >&2; false; fi`,
  ].join('\n')
}

function psWithCACheck(fp: string): string[] {
  return [
    "$m = [regex]::Match([IO.File]::ReadAllText($f), '-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\\s]+)-----END CERTIFICATE-----')",
    "$fp = if ($m.Success) { [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Convert]::FromBase64String(($m.Groups[1].Value -replace '\\s', '')))) -replace '-', '' } else { '' }",
    `if ($fp -eq ${psSingleQuote(fp)}) { powershell -NoProfile -ExecutionPolicy Bypass -File $f } ` +
      `else { Write-Error "EDR: the CA in the installer does not match the fingerprint (got $fp); not running it" }`,
  ]
}

export function buildInstallCommand(
  os: InstallerOS,
  arch: InstallerArch,
  serverUrl: string,
  token: string,
  service: boolean,
  caFingerprint?: string,
): string {
  const base = serverUrl.replace(/\/+$/, '')
  const tok = token || '<TOKEN>'
  const fp = caFingerprint ? normalizeFingerprint(caFingerprint) : null

  if (os === 'windows') {
    // スクリプトは ASCII のみなので、BOM が無くても -File で PowerShell 5.1 が読める。
    // サービスは常に登録する（ウォッチドッグ）。
    // トークンは URL ではなく Authorization で送る（見直し B4。サーバは ?token= を断る）。
    const url = `${base}/api/v1/installer/windows/${arch}`
    return [
      '# 管理者として開いた PowerShell で実行:',
      '[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072',
      "$f = Join-Path $env:TEMP 'Install-EDRAgent.ps1'",
      `Invoke-WebRequest -UseBasicParsing -Uri ${psSingleQuote(url)} ${psTokenHeaders(tok)} -OutFile $f`,
      ...(fp ? psWithCACheck(fp) : ['powershell -NoProfile -ExecutionPolicy Bypass -File $f']),
    ].join('\n')
  }

  // Linux と macOS はサーバ側で同じ組み立て（installer_linux_script.go）の bash インストーラ
  // （macOS は launchd、Linux は systemd に登録する）。どちらも --server / --token を引数で受け取る。
  const path = os === 'macos' ? `script/darwin/${arch}` : `linux/${arch}`
  const serviceFlag = service ? '' : ' --no-service'
  const args = `--server ${shSingleQuote(base)} --token ${shSingleQuote(tok)}${serviceFlag}`
  const scriptUrl = `${base}/api/v1/installer/${path}`
  if (fp) {
    return shWithCACheck(scriptUrl, fp, `sudo bash SCRIPT ${args}`)
  }
  return `curl -fsSL ${shSingleQuote(scriptUrl)} | sudo bash -s -- ${args}`
}

/**
 * Linux / macOS の、スクリプトを読んでから実行する手順。経路と引数は
 * buildInstallCommand と同じ（Windows は buildInstallCommand がもうファイルに
 * 落とす形なので、別の手順は要らない）。
 */
export function buildReviewedInstallSteps(
  os: 'linux' | 'macos',
  arch: InstallerArch,
  serverUrl: string,
  token: string,
): string {
  const oneliner = buildInstallCommand(os, arch, serverUrl, token, true)
  const [fetchScript, run] = oneliner.split(' | sudo bash -s -- ')
  const check = os === 'macos'
    ? "sudo launchctl print system/com.edrplatform.agent | grep -E 'state|pid'"
    : 'systemctl status edr-watchdog   # edr-watchdog と edr-agent の 2 つが見えること'
  return `# 1. インストーラを取得する
${fetchScript} -o install-edr-agent.sh

# 2. 中身を確認する
less install-edr-agent.sh

# 3. 実行する（登録からサービスの起動まで行います）
sudo bash install-edr-agent.sh ${run}

# 4. 動いているか確認する
${check}`
}

/**
 * The command that removes an agent installed with buildInstallCommand
 * (GET /api/v1/installer/uninstall/:os). No token: the script only removes.
 *
 * The uninstall-protection password is asked for on the terminal by the script
 * itself (not echoed), so it never appears in the command or the shell history.
 * Windows downloads to a file and runs it with -File, like the installer, so
 * that -Purge / -Yes can be passed.
 */
export function buildUninstallCommand(os: InstallerOS, serverUrl: string): string {
  const url = `${serverUrl.replace(/\/+$/, '')}/api/v1/installer/uninstall/${apiOS(os)}`
  if (os === 'windows') {
    return [
      '# 管理者として開いた PowerShell で実行:',
      '[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072',
      "$f = Join-Path $env:TEMP 'Uninstall-EDRAgent.ps1'",
      `Invoke-WebRequest -UseBasicParsing -Uri ${psSingleQuote(url)} -OutFile $f`,
      'powershell -NoProfile -ExecutionPolicy Bypass -File $f',
    ].join('\n')
  }
  return `curl -fsSL ${shSingleQuote(url)} | sudo bash -s`
}

/** Binary download link for one OS/arch. */
export function downloadUrl(serverUrl: string, os: InstallerOS, arch: InstallerArch): string {
  return `${serverUrl.replace(/\/+$/, '')}/api/v1/installer/download/${apiOS(os)}/${arch}`
}

// エージェント展開画面のインストーラ URL。
//
// 画面の platform（'macos'）とサーバのインストーラが受け取る OS 名（'darwin'）は
// 違う。以前は platform をそのまま URL に入れていたので、macOS はワンライナーが
// 404（/installer/macos/:arch という経路は無い）、「スクリプトを確認」
// 「ダウンロード」が 400（無効なOSです: macos）だった。

// 変換そのものは apiOS に任せる（macos → darwin を 2 か所で持たない）。
// ここで足すのは「未選択（null）や未知の値は linux」だけ。
export function installerOS(platform: string | null): 'linux' | 'darwin' | 'windows' {
  return apiOS(platform === 'macos' || platform === 'windows' ? platform : 'linux')
}

// macOS は Apple Silicon を既定にする（サーバの darwinInstallScript と同じ）。
export function installerArch(platform: string | null): 'amd64' | 'arm64' {
  return platform === 'macos' ? 'arm64' : 'amd64'
}

// ─── 登録トークンの渡し方（見直し B4） ──────────────────────────────────────
//
// **登録トークンは URL に載せない。** URL はブラウザの履歴、リバースプロキシの
// アクセスログ（deploy/docker/Caddyfile の log）、Referer に残る。以前の展開
// ウィザードは `/installer/script/…?token=…` をワンライナーにも「スクリプトを
// 確認」のリンクにも使っていた。サーバ（installer_handler.go の scriptInputs）は
// いまは ?token= を 400 で断り、`Authorization: Bearer <トークン>` だけを受ける。
// Authorization は Caddy が既定でアクセスログから伏せる見出しで、スクリプトが
// バイナリを落とすときにも同じ形で送っている。

/** The Authorization header value the installer routes take the token from. */
export function installerAuthorization(token: string): string {
  return `Bearer ${token}`
}

/** curl の引数: `-H 'Authorization: Bearer …'`（sh の単一引用符で包む）。 */
export function shTokenHeader(token: string): string {
  return `-H ${shSingleQuote(`Authorization: ${installerAuthorization(token)}`)}`
}

/** Invoke-WebRequest の引数: `-Headers @{ Authorization = 'Bearer …' }`。 */
export function psTokenHeaders(token: string): string {
  return `-Headers @{ Authorization = ${psSingleQuote(installerAuthorization(token))} }`
}

// GET /api/v1/installer/script/:os/:arch — 3 OS すべてが持つ経路。
// トークンは入れない（上の注記）。group は秘密ではない（サーバは読んでいない）。
export function installerScriptURL(
  serverURL: string,
  platform: string | null,
  group?: string,
): string {
  const q = group ? `?${new URLSearchParams({ group }).toString()}` : ''
  return `${serverURL}/api/v1/installer/script/${installerOS(platform)}/${installerArch(platform)}${q}`
}

// PowerShell の単一引用符リテラルにする。'…' の中では $ も ` も展開されず、
// 引用符を 2 つ重ねることだけが脱出になる。PowerShell は ‘ ’ ‚ ‛ も単一引用符
// として扱うので、これらも重ねる（サーバの psQuote と同じ規則）。
// 画面に出す PowerShell 手順へ値を差し込むときは、必ずこれを通す。
export function psSingleQuote(s: string): string {
  return `'${s.replace(/['\u2018\u2019\u201A\u201B]/g, (q) => q + q)}'`
}

// sh の単一引用符リテラルにする。'…' の中では何も展開されず、' だけを
// '\'' で閉じ直す（サーバの shQuote と同じ規則）。画面で書き換えられる
// 値がコマンドに入るところは必ずこれを通す。
export function shSingleQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`
}
