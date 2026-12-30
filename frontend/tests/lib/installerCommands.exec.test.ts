// Runs the commands /admin/installer generates, for real, against a local
// server that plays the API: the installer must run only when the CA it
// carries matches the fingerprint the operator typed.
import { execFile, execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { buildInstallCommand } from '../../lib/installerCommands'

// Async: the fake API server runs in this process, and a synchronous spawn
// would block the event loop it needs to answer the command's curl.
function run(file: string, args: string[]): Promise<{ out: string; code: number }> {
  return new Promise((resolve) => {
    execFile(file, args, { encoding: 'utf8', timeout: 60_000 }, (err, stdout, stderr) => {
      const code = err ? (typeof (err as { code?: unknown }).code === 'number' ? (err as { code: number }).code : 1) : 0
      resolve({ out: stdout + stderr, code })
    })
  })
}

function has(bin: string): boolean {
  return spawnSync('sh', ['-c', `command -v ${bin}`]).status === 0
}

const canRun = process.platform !== 'win32' && has('bash') && has('openssl') && has('curl')

function makeCA(dir: string, name: string): { pem: string; fp: string } {
  const key = join(dir, `${name}.key`)
  const crt = join(dir, `${name}.crt`)
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
    '-keyout', key, '-out', crt, '-subj', `/CN=${name}`, '-days', '1'], { stdio: 'ignore' })
  const fp = execFileSync('openssl', ['x509', '-noout', '-fingerprint', '-sha256', '-in', crt]).toString()
    .replace(/^[^=]*=/, '').trim()
  return { pem: readFileSync(crt, 'utf8'), fp }
}

describe.skipIf(!canRun)('generated commands, executed', () => {
  let server: Server
  let base = ''
  let dir = ''
  let ca: { pem: string; fp: string }
  let other: { pem: string; fp: string }
  let served = ''

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), 'edr-cmd-'))
    ca = makeCA(dir, 'platform')
    other = makeCA(dir, 'other')
    server = createServer((_req, res) => {
      res.end(served)
    })
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()))
    const addr = server.address()
    base = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
  })
  afterAll(() => {
    server?.close()
  })

  // The shape of installer_linux_script.go: the CA in a heredoc.
  function bashInstaller(pem: string): string {
    return `#!/bin/bash\ncat > /dev/null <<'EOFCA'\n${pem.trim()}\nEOFCA\necho "INSTALLER RAN $*"\n`
  }

  // sudo is not what is under test; run the command as-is.
  const runBash = (cmd: string) => run('bash', ['-c', `sudo() { "$@"; }\n${cmd}`])

  it('runs the installer when the embedded CA matches', async () => {
    served = bashInstaller(ca.pem)
    const { out, code } = await runBash(buildInstallCommand('linux', 'amd64', base, 'tok', true, ca.fp.toLowerCase()))
    expect(code, out).toBe(0)
    expect(out).toContain("INSTALLER RAN --server")
  })

  it('does not run an installer carrying another CA, or none', async () => {
    for (const body of [bashInstaller(other.pem), '#!/bin/bash\necho "INSTALLER RAN"\n']) {
      served = body
      const { out, code } = await runBash(buildInstallCommand('macos', 'arm64', base, 'tok', true, ca.fp))
      expect(code, out).not.toBe(0)
      expect(out).not.toContain('INSTALLER RAN')
      expect(out).toContain('does not match the fingerprint')
    }
  })

  // The Windows command, under pwsh when it is installed (Linux CI runners
  // have it). The script shape follows windowsCABlock in installer_handler.go.
  it.skipIf(!has('pwsh'))('Windows: runs only on a matching CA', async () => {
    const psInstaller = (pem: string) => `@'\n${pem.trim()}\n'@ | Out-Null\nWrite-Output 'INSTALLER RAN'\n`
    const runPs = (fp: string) => {
      const cmd = buildInstallCommand('windows', 'amd64', base, 'tok', true, fp)
        .replace(/^#.*\n/, '')
        // Linux pwsh: no Windows PowerShell and no $env:TEMP.
        .replace("Join-Path $env:TEMP 'Install-EDRAgent.ps1'", `'${join(dir, 'Install-EDRAgent.ps1')}'`)
        .replace('powershell -NoProfile', 'pwsh -NoProfile')
      const file = join(dir, 'cmd.ps1')
      writeFileSync(file, cmd)
      return run('pwsh', ['-NoProfile', '-File', file])
    }
    served = psInstaller(ca.pem)
    expect((await runPs(ca.fp)).out).toContain('INSTALLER RAN')
    served = psInstaller(other.pem)
    const bad = await runPs(ca.fp)
    expect(bad.out).not.toContain('INSTALLER RAN')
    expect(bad.out).toContain('does not match the fingerprint')
  })
})
