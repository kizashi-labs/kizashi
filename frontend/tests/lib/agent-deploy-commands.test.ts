import { describe, it, expect } from 'vitest'
import { readFileSync, readdirSync, mkdtempSync, existsSync } from 'fs'
import { tmpdir } from 'os'
import path from 'path'
import { execFileSync } from 'child_process'
import { buildInstallCommand, buildReviewedInstallSteps } from '@/lib/installerCommands'

// /agents/deploy の手順。以前は、どこにも無い /install.sh・/install-macos.sh を
// 案内していて（2026-12-26 に検証 EC2 で 404）、手動の手順も、取得方法の無い
// install.sh や存在しない `edr-agent install` を実行させていた。
//
// ここでは手順を本物の bash で流し、コマンドは偽物の関数にして、値が 1 つの
// 引数としてそのまま届くこと・何も実行されないこと・宛先がサーバに在る経路で
// あることを確かめる。

const evilURL = `https://edr.example.com/"; touch PWNED_URL; echo "$(touch PWNED_SUB)\`touch PWNED_BT\`'x`
const evilToken = `tok'en; touch PWNED_TOKEN $(touch PWNED_TSUB)`

// 偽のコマンド: 呼ばれるたびに、受け取った引数を 1 行ずつ別のファイル（ARGS.*）に書く。
// `curl … | sudo bash …` は両側が同時に走るので、1 つのファイルに追記すると行が混ざる。
const stubs = `
record() { f=$(mktemp ./ARGS.XXXXXX); for a in "$@"; do printf '%s\\n' "$a"; done > "$f"; }
curl() { record curl "$@"; }
less() { record less "$@"; }
systemctl() { record systemctl "$@"; }
grep() { cat > /dev/null; }
sudo() { record sudo "$@"; }
`

function run(script: string): { dir: string; args: string[][] } {
  const dir = mkdtempSync(path.join(tmpdir(), 'deploy-cmd-'))
  execFileSync('bash', ['-c', stubs + script], { cwd: dir })
  const args = readdirSync(dir)
    .filter((f) => f.startsWith('ARGS.'))
    .map((f) => readFileSync(path.join(dir, f), 'utf-8').replace(/\n$/, '').split('\n'))
  return { dir, args }
}

function expectNothingRan(dir: string) {
  for (const f of ['PWNED_URL', 'PWNED_SUB', 'PWNED_BT', 'PWNED_TOKEN', 'PWNED_TSUB']) {
    expect(existsSync(path.join(dir, f)), f).toBe(false)
  }
}

const arg = (a: string[], flag: string) => a[a.indexOf(flag) + 1]

describe.each([
  ['linux', '/api/v1/installer/linux/amd64'],
  ['macos', '/api/v1/installer/script/darwin/amd64'],
] as const)('%s の手順', (os, route) => {
  it('ワンライナー: サーバに在る経路から取り、パイプ先の bash に値がそのまま渡る', () => {
    const { dir, args } = run(buildInstallCommand(os, 'amd64', evilURL, evilToken, true))
    expectNothingRan(dir)
    expect(args.find((a) => a[0] === 'curl')).toContain(evilURL + route)
    const sudo = args.find((a) => a[0] === 'sudo')!
    expect(sudo.slice(0, 4)).toEqual(['sudo', 'bash', '-s', '--'])
    expect(arg(sudo, '--server')).toBe(evilURL)
    expect(arg(sudo, '--token')).toBe(evilToken)
  })

  it('確認してから実行する手順: 落としたファイルを読み、同じファイルを実行する', () => {
    const { dir, args } = run(buildReviewedInstallSteps(os, 'amd64', evilURL, evilToken))
    expectNothingRan(dir)
    const curl = args.find((a) => a[0] === 'curl')!
    expect(curl).toContain(evilURL + route)
    const file = arg(curl, '-o')
    expect(args).toContainEqual(['less', file])
    const install = args.find((a) => a[0] === 'sudo' && a[1] === 'bash')!
    expect(install[2]).toBe(file)
    expect(arg(install, '--server')).toBe(evilURL)
    expect(arg(install, '--token')).toBe(evilToken)
  })
})

describe('agents/deploy page', () => {
  const page = readFileSync(path.resolve(__dirname, '../../app/agents/deploy/page.tsx'), 'utf-8')

  it('手順を画面の中で組み立てず、インストーラ画面と同じ関数を使う', () => {
    expect(page).toContain('buildInstallCommand(tab, arch, serverURL, token, true)')
    expect(page).not.toMatch(/\$\{serverURL[^}]*\}/)
    expect(page).not.toMatch(/\$\{token[^}]*\}/)
  })

  it('サーバに無い経路と、存在しないサブコマンドを案内しない', () => {
    const code = page.replace(/^\s*\/\/.*$/gm, '')
    expect(code).not.toMatch(/install(-macos)?\.sh|edr-agent install|Install-EDRAgent/)
  })
})
