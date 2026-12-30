import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { buildInstallCommand, buildUninstallCommand, downloadUrl } from '../../lib/installerCommands'

// The routes the API serves (server/internal/api/router.go, `installer` group).
// Every command must end at one of them; the macOS command used to point at
// /api/v1/installer/macos/:arch, which does not exist.
const router = readFileSync(join(__dirname, '../../../server/internal/api/router.go'), 'utf8')
const served = [...router.matchAll(/installer\.GET\("([^"]+)"/g)].map((m) => m[1])

function routeOf(url: string): string {
  const path = new URL(url).pathname.replace('/api/v1/installer', '')
  return path
}

function servedBy(path: string): boolean {
  return served.some((r) => {
    const re = new RegExp('^' + r.replace(/:[a-z]+/g, '[^/]+') + '$')
    return re.test(path)
  })
}

const TOKEN = '3f1c2a9e-7b4d-4e21-9c0a-5d6e7f8a9b0c'

describe('buildInstallCommand', () => {
  it('reads the installer routes from the router', () => {
    expect(served).toContain('/linux/:arch')
    expect(served).toContain('/script/:os/:arch')
  })

  it.each([
    ['linux', 'amd64'],
    ['linux', 'arm64'],
    ['macos', 'amd64'],
    ['macos', 'arm64'],
    ['windows', 'amd64'],
    ['windows', 'arm64'],
  ] as const)('%s/%s points at a route the server serves', (os, arch) => {
    const cmd = buildInstallCommand(os, arch, 'https://edr.example.com', TOKEN, true)
    const url = cmd.match(/https:\/\/edr\.example\.com\/api\/v1\/installer\/[^'\s]+/)?.[0]
    expect(url, cmd).toBeDefined()
    expect(servedBy(routeOf(url!)), `${url} is not a served route`).toBe(true)
  })

  it('macOS uses the darwin installer, never /installer/macos', () => {
    const cmd = buildInstallCommand('macos', 'arm64', 'https://edr.example.com', TOKEN, true)
    expect(cmd).toContain('/api/v1/installer/script/darwin/arm64')
    expect(cmd).not.toContain('/installer/macos')
  })

  it('bash commands pass the enrollment token as arguments the script reads', () => {
    for (const os of ['linux', 'macos'] as const) {
      const cmd = buildInstallCommand(os, 'amd64', 'https://edr.example.com/', TOKEN, false)
      expect(cmd).toContain(`--token '${TOKEN}'`)
      expect(cmd).toContain(`--server 'https://edr.example.com'`)
      expect(cmd).toContain('--no-service')
      expect(cmd).toContain('| sudo bash -s --')
    }
  })

  it('Windows downloads the script with the token and runs it, instead of calling an undefined function', () => {
    const cmd = buildInstallCommand('windows', 'amd64', 'https://edr.example.com', TOKEN, true)
    expect(cmd).toContain(`-Uri 'https://edr.example.com/api/v1/installer/windows/amd64' -Headers @{ Authorization = 'Bearer ${TOKEN}' }`)
    expect(cmd).not.toContain('?token=')
    expect(cmd).toContain('powershell -NoProfile -ExecutionPolicy Bypass -File $f')
    expect(cmd).not.toContain('Install-EDRAgent -Server')
    expect(cmd).not.toMatch(/\biex\b/)
  })

  it('quotes values so a pasted URL or token cannot break out of the command', () => {
    const cmd = buildInstallCommand('linux', 'amd64', "https://x/'; rm -rf / #", "a'b", true)
    expect(cmd).toContain(`'a'\\''b'`)
    const win = buildInstallCommand('windows', 'amd64', 'https://x', "a'b", true)
    // PowerShell の単一引用符文字列の中では ' は '' に重ねる
    expect(win).toContain("Authorization = 'Bearer a''b'")
    // ‘ ’ ‚ ‛ も PowerShell では単一引用符なので、同じく重ねる。
    const curly = buildInstallCommand('windows', 'amd64', 'https://x/\u2019;calc;\u2018', 'tok', true)
    expect(curly).toContain("-Uri 'https://x/\u2019\u2019;calc;\u2018\u2018/api/v1/installer/")
  })
})

// 管理画面のインストーラで入れた端末を消すコマンド。以前は手段が無く、
// deploy/install/uninstall.sh は別の配置を見ていたので、実体と設定が残った。
describe('buildUninstallCommand', () => {
  it.each(['linux', 'macos', 'windows'] as const)('%s points at a route the server serves', (os) => {
    const cmd = buildUninstallCommand(os, 'https://edr.example.com/')
    const url = cmd.match(/https:\/\/edr\.example\.com\/api\/v1\/installer\/[^'\s]+/)?.[0]
    expect(url, cmd).toBeDefined()
    expect(url).toContain('/uninstall/')
    expect(servedBy(routeOf(url!)), `${url} is not a served route`).toBe(true)
  })

  it('macOS uses darwin, never /uninstall/macos', () => {
    expect(buildUninstallCommand('macos', 'https://x')).toContain('/api/v1/installer/uninstall/darwin')
  })

  // パスワードはスクリプトが端末で聞く。コマンド（シェル履歴に残る）には載せない。
  it('carries no token and no password', () => {
    for (const os of ['linux', 'macos', 'windows'] as const) {
      const cmd = buildUninstallCommand(os, 'https://x')
      expect(cmd).not.toMatch(/token|EDR_UNINSTALL_PASSWORD/)
    }
  })

  // Windows はファイルに落として -File で流す（iwr | iex では -Purge / -Yes を渡せない）。
  it('Windows downloads the script and runs it with -File', () => {
    const cmd = buildUninstallCommand('windows', 'https://x')
    expect(cmd).toContain('powershell -NoProfile -ExecutionPolicy Bypass -File $f')
    expect(cmd).not.toMatch(/\biex\b/)
  })

  it('quotes the server URL', () => {
    expect(buildUninstallCommand('linux', "https://x/'; rm -rf / #")).toContain(`'\\''`)
    expect(buildUninstallCommand('windows', "https://x/'a")).toContain("-Uri 'https://x/''a/api/v1/installer/uninstall/windows'")
  })
})

describe('downloadUrl', () => {
  it('uses darwin for macOS (the server rejects "macos")', () => {
    expect(downloadUrl('https://edr.example.com', 'macos', 'arm64')).toBe(
      'https://edr.example.com/api/v1/installer/download/darwin/arm64',
    )
  })
})

describe('CA fingerprint check (server-generated installers)', () => {
  const FP = 'AB:'.repeat(31) + 'AB'

  it('normalizes and validates fingerprints', async () => {
    const { normalizeFingerprint } = await import('../../lib/installerCommands')
    expect(normalizeFingerprint(FP)).toBe('AB'.repeat(32))
    expect(normalizeFingerprint(' ab'.repeat(32))).toBe('AB'.repeat(32))
    expect(normalizeFingerprint('abc')).toBeNull()
    expect(normalizeFingerprint('ZZ'.repeat(32))).toBeNull()
  })

  it('without a fingerprint the commands are unchanged', () => {
    expect(buildInstallCommand('linux', 'amd64', 'https://x', TOKEN, true)).toContain('| sudo bash -s --')
    expect(buildInstallCommand('linux', 'amd64', 'https://x', TOKEN, true, 'not-a-fingerprint')).toContain('| sudo bash -s --')
  })

  // curl | bash runs whatever arrives; the check needs the script on disk first.
  it.each(['linux', 'macos', 'windows'] as const)('%s: checks before running, never pipes', (os) => {
    const cmd = buildInstallCommand(os, 'amd64', 'https://x', TOKEN, true, FP)
    expect(cmd).not.toContain('| sudo bash')
    expect(cmd).toContain('AB'.repeat(32))
  })
})
