import { describe, it, expect, afterEach } from 'vitest'
import { render, screen, cleanup } from '@testing-library/react'
import { WatchdogUpdatePanel, AgentUpdateBadges, type WatchdogSummary } from '@/components/WatchdogUpdatePanel'

afterEach(cleanup)

const clean: WatchdogSummary = { total: 10, reporting: 10, silent: 0, failing: 0, failures: [] }

describe('ウォッチドッグの更新状況', () => {
  // **この画面が存在する理由そのもの。** 据え付けの失敗は長く端末のログにしか
  // 出ていなかった。
  it('失敗している端末の理由とホスト名を出す', () => {
    render(<WatchdogUpdatePanel summary={{
      total: 3, reporting: 3, silent: 0, failing: 1,
      failures: [{
        agent_id: 'a-1', hostname: 'web-01', os_type: 'linux',
        error: '自己検査に失敗しました: exec format error',
        error_at: '2026-09-10T01:00:00Z',
      }],
    }} />)
    expect(screen.getByText('web-01')).toBeTruthy()
    expect(screen.getByText(/exec format error/)).toBeTruthy()
  })

  // **0 件には 2 つの意味がある。** 報告してこない端末を「更新できている」に
  // 混ぜると、配れていないことが問題なしに見える。
  it('報告なしを「更新できている」に数えない', () => {
    const { container } = render(<WatchdogUpdatePanel
      summary={{ total: 10, reporting: 2, silent: 8, failing: 0, failures: [] }} />)
    const text = container.textContent ?? ''
    expect(text).toContain('報告なし')
    // 更新できている = reporting - failing = 2。total の 10 ではない。
    expect(text).toMatch(/更新できている\s*2/)
    expect(text).not.toMatch(/更新できている\s*10/)
  })

  it('報告なしがあるとき、手で入れ替えるまで届かないと書く', () => {
    render(<WatchdogUpdatePanel
      summary={{ total: 5, reporting: 1, silent: 4, failing: 0, failures: [] }} />)
    expect(screen.getByText(/自動更新は届きません/)).toBeTruthy()
  })

  it('全台が報告していて失敗ゼロなら注意書きを出さない', () => {
    const { container } = render(<WatchdogUpdatePanel summary={clean} />)
    const text = container.textContent ?? ''
    expect(text).not.toContain('自動更新は届きません')
    expect(text).not.toContain('据え付けに失敗している端末')
  })

  // **catch が成功に見える値を作らないこと。** この repo で 13 画面が踏んだ型。
  it('取得できなかったとき 0 件と描かない', () => {
    render(<WatchdogUpdatePanel isError />)
    const text = screen.getByRole('alert').textContent ?? ''
    expect(text).toContain('取得できませんでした')
    expect(text).toContain('0 台という意味ではありません')
  })

  it('summary が無いときも取得失敗として扱う', () => {
    render(<WatchdogUpdatePanel />)
    expect(screen.getByRole('alert')).toBeTruthy()
  })

  // 件数だけあって内訳が無い（limit で切れた等）ときに、失敗を無かったことにしない。
  it('失敗件数があるのに内訳が空なら、そう書く', () => {
    const { container } = render(<WatchdogUpdatePanel
      summary={{ total: 9, reporting: 9, silent: 0, failing: 3, failures: [] }} />)
    expect(container.textContent).toContain('内訳を取得できませんでした')
  })

  it('壊れた時刻でも描画を落とさない', () => {
    render(<WatchdogUpdatePanel summary={{
      total: 1, reporting: 1, silent: 0, failing: 1,
      failures: [{ agent_id: 'a-1', hostname: 'h', error: 'x', error_at: 'いつか' }],
    }} />)
    expect(screen.getByText('h')).toBeTruthy()
  })

  // ── silent の足切り ────────────────────────────────────────────
  //
  // silent が答えるのは「手で入れ替えに行ける端末は何台か」。とうに居ない
  // 登録を混ぜると、その数は永久に減らない。

  it('足切りした分を黙って消さず、そう書く', () => {
    const { container } = render(<WatchdogUpdatePanel
      summary={{ total: 10, reporting: 6, silent: 2, stale: 2, failing: 0, failures: [] }} />)
    const text = container.textContent ?? ''
    expect(text).toContain('ほかに 2 台')
    expect(text).toContain('報告なしに数えていません')
    // 足切りした分を silent の数字に混ぜない。
    expect(text).toMatch(/報告なし（自己更新に未対応）\s*2/)
  })

  it('足切り対象がなければ何も足さない', () => {
    const { container } = render(<WatchdogUpdatePanel
      summary={{ total: 3, reporting: 3, silent: 0, stale: 0, failing: 0, failures: [] }} />)
    expect(container.textContent).not.toContain('報告なしに数えていません')
  })

  // stale を返さない古いサーバでも壊れないこと。
  it('stale が無い応答でも描ける', () => {
    const { container } = render(<WatchdogUpdatePanel
      summary={{ total: 3, reporting: 3, silent: 0, failing: 0, failures: [] }} />)
    expect(container.textContent).not.toContain('報告なしに数えていません')
    expect(container.textContent).not.toContain('NaN')
  })

  // **失敗した直後に連絡が途絶えた端末が、いちばん重い形。**
  // 設計メモ §9-C: 据えた実体が監督ループで落ちると 5 秒で端末に何も残らない。
  it('失敗した端末の連絡が絶えていることを出す', () => {
    const old = new Date(Date.now() - 5 * 86_400_000).toISOString()
    render(<WatchdogUpdatePanel summary={{
      total: 2, reporting: 2, silent: 0, stale: 0, failing: 1,
      failures: [{ agent_id: 'a-1', hostname: 'web-9', error: '据え付け後に起動しませんでした', last_seen: old }],
    }} />)
    expect(screen.getByText(/5 日連絡がありません/)).toBeTruthy()
  })

  it('連絡のある端末には無沙汰の注記を出さない', () => {
    const { container } = render(<WatchdogUpdatePanel summary={{
      total: 2, reporting: 2, silent: 0, stale: 0, failing: 1,
      failures: [{ agent_id: 'a-1', hostname: 'web-9', error: 'x', last_seen: new Date().toISOString() }],
    }} />)
    expect(container.textContent).not.toContain('連絡がありません')
  })

  // **ウォッチドッグの居ない端末は「更新できている」でも「据え付けに失敗」でもない。**
  // 2026-09-29、RHEL 機: agent だけの端末が更新を適用して終了し、約 3 時間黙った。
  it('監督者の居ない端末を別に数え、更新できているに混ぜない', () => {
    const { container } = render(<WatchdogUpdatePanel summary={{
      total: 5, reporting: 5, silent: 0, failing: 0, failures: [],
      unsupervised: 2,
      unsupervised_agents: [{
        agent_id: 'a-9', hostname: 'LINUX-ENDPOINT-01', os_type: 'linux',
        error: 'ウォッチドッグの監督下にありません。エージェントの自動更新は適用されません（版 1.4.20 の適用を保留中）',
        last_seen: '2026-09-29T01:20:00Z',
      }],
    }} />)
    const text = container.textContent ?? ''
    expect(text).toMatch(/更新できている\s*3/)
    expect(text).toContain('ウォッチドッグなし（自動更新が入らない）2 台')
    expect(screen.getByText('LINUX-ENDPOINT-01')).toBeTruthy()
    expect(text).not.toContain('据え付けに失敗している端末')
  })

  it('古いサーバ（unsupervised を返さない）でも従来どおり描く', () => {
    const { container } = render(<WatchdogUpdatePanel summary={clean} />)
    expect(container.textContent ?? '').not.toContain('ウォッチドッグなし')
  })

  // パッケージ（deb / rpm）で入れた端末は自己更新しない（台帳 P1-13）。
  // 失敗でも監督者なしでもなく、「更新できている」にも混ぜない。
  it('パッケージ管理下の端末を別に数え、どの端末を apt / yum で上げるかを出す', () => {
    const { container } = render(<WatchdogUpdatePanel summary={{
      total: 6, reporting: 6, silent: 0, failing: 0, failures: [],
      unsupervised: 0, unsupervised_agents: [],
      package_managed: 2,
      package_managed_agents: [{
        agent_id: 'a-deb', hostname: 'deb-host-1', os_type: 'linux',
        error: 'パッケージ管理下の端末です。自動更新は行わず、パッケージ管理（apt / yum）で更新します（版 1.4.60 はパッケージで入れてください）: deb/rpm',
        last_seen: '2026-12-07T01:00:00Z',
      }],
    }} />)
    const text = container.textContent ?? ''
    expect(text).toMatch(/更新できている\s*4/)
    expect(text).toContain('パッケージ管理下（apt / yum で更新する）2 台')
    expect(screen.getByText('deb-host-1')).toBeTruthy()
    expect(text).toContain('1.4.60')
    expect(text).toMatch(/据え付けに失敗\s*0/)
    expect(text).not.toContain('ウォッチドッグなし')
  })

  it('古いサーバ（package_managed を返さない）では節を出さない', () => {
    const { container } = render(<WatchdogUpdatePanel summary={clean} />)
    expect(container.textContent ?? '').not.toContain('パッケージ管理下')
  })

  // 提示の直後に黙った端末は「オフライン」に紛れさせない。
  it('更新の提示後に連絡が途絶えた端末を出す', () => {
    render(<WatchdogUpdatePanel summary={{
      ...clean,
      silent_after_update: 1,
      silent_after_update_agents: [{
        agent_id: 'a-7', hostname: 'LINUX-ENDPOINT-01', os_type: 'linux',
        agent_version: '1.4.19', offered_version: '1.4.20',
        offered_at: '2026-09-29T01:22:00Z', last_seen: '2026-09-29T01:22:40Z',
      }],
    }} />)
    expect(screen.getByText('更新の提示後に連絡が途絶えた端末 1 台')).toBeTruthy()
    expect(screen.getByText('LINUX-ENDPOINT-01')).toBeTruthy()
    expect(screen.getByText(/1\.4\.20 を提示/)).toBeTruthy()
  })

  it('提示後に黙った端末が無ければ何も出さない（古いサーバも同じ）', () => {
    const { container } = render(<WatchdogUpdatePanel summary={clean} />)
    expect(container.textContent ?? '').not.toContain('更新の提示後に連絡が途絶えた')
  })

  // ── エージェント自身の更新の中止と、配布していない版 ─────────────────
  //
  // 2026-10-01 から 4 日間、RHEL 検証端末（手ビルドで版 0.1.0）は毎時
  // 「更新を中止しました」で止まっていたが、端末のログにしか無く、
  // サーバもコンソールも誰も気づかなかった。

  const rhel = {
    agent_id: '11111111-3700-4cd8-993e-c59b02c4f8cf', hostname: 'LINUX-ENDPOINT-01', os_type: 'linux',
    agent_version: '0.1.0', kind: 'attempts_exhausted',
    error: '更新を中止しました: 版 1.4.21 の適用を 3 回試しましたが、再起動後も中身が変わっていません',
    target_version: '1.4.21', from_version: '0.1.0',
    since: new Date(Date.now() - 4 * 86_400_000).toISOString(),
    at: new Date().toISOString(), last_seen: new Date().toISOString(),
  }

  it('更新の中止を、種類・理由・版・いつからつきで出す', () => {
    const { container } = render(<WatchdogUpdatePanel summary={{
      ...clean, update_aborted: 1, update_aborted_agents: [rhel],
      unreleased_version: 0, unreleased_version_agents: [], released_versions: ['1.4.21'],
    }} />)
    const text = container.textContent ?? ''
    expect(text).toMatch(/エージェントの更新を中止中\s*1/)
    expect(text).toContain('エージェントの更新が中止されている端末 1 台')
    expect(text).toContain('入れ替えが繰り返し失敗（試行の上限）')
    expect(text).toContain('0.1.0 → 1.4.21')
    expect(text).toContain('4 日前から中止が続いています')
    expect(text).toContain('3 回試しましたが')
  })

  // 中止は failing（ウォッチドッグの据え付けの失敗）とも unsupervised とも別の事実。
  it('中止を「据え付けに失敗」や「ウォッチドッグなし」に混ぜない', () => {
    const { container } = render(<WatchdogUpdatePanel summary={{
      ...clean, update_aborted: 1, update_aborted_agents: [rhel],
    }} />)
    const text = container.textContent ?? ''
    expect(text).toMatch(/据え付けに失敗\s*0/)
    expect(text).not.toContain('ウォッチドッグなし')
    expect(text).not.toContain('据え付けに失敗している端末')
  })

  it('配布していない版の端末を、版と種類つきで出す', () => {
    const { container } = render(<WatchdogUpdatePanel summary={{
      ...clean, update_aborted: 0, update_aborted_agents: [],
      unreleased_version: 3, released_versions: ['1.4.21', '1.4.20'],
      unreleased_version_agents: [
        { agent_id: 'r', hostname: 'LINUX-ENDPOINT-01', agent_version: '0.1.0', kind: 'placeholder' },
        { agent_id: 'd', hostname: 'dev-box', agent_version: 'dev-e4d7052', kind: 'dev' },
        { agent_id: 'u', hostname: 'odd-box', agent_version: '1.4.25', kind: 'unreleased' },
      ],
    }} />)
    const text = container.textContent ?? ''
    expect(text).toMatch(/配布していない版\s*3/)
    expect(text).toContain('配布していない版の端末 3 台')
    expect(text).toContain('版が入っていないビルド（既定値）')
    expect(text).toContain('dev-e4d7052')
    expect(text).toContain('手ビルド（開発版）')
    expect(text).toContain('配布の記録に無い版')
    expect(text).not.toContain('照合はしていません')
  })

  // 照合先が無いことを「配布外 0 台」と描かない。
  it('照合先が無いときは、照合していないと書く', () => {
    const { container } = render(<WatchdogUpdatePanel summary={{
      ...clean, update_aborted: 0, unreleased_version: 0, released_versions: [],
    }} />)
    expect(container.textContent ?? '').toContain('照合はしていません')
  })

  // 古いサーバは返さない。undefined を 0 台と描かない。
  it('古いサーバ（中止・配布外を返さない）では節ごと出さない', () => {
    const { container } = render(<WatchdogUpdatePanel summary={clean} />)
    const text = container.textContent ?? ''
    expect(text).not.toContain('エージェントの更新を中止中')
    expect(text).not.toContain('配布していない版')
  })

  it('端末一覧の行に、配布外の版と更新中止の印を付ける', () => {
    const summary: WatchdogSummary = {
      ...clean, update_aborted: 1, update_aborted_agents: [rhel], unreleased_version: 1,
      unreleased_version_agents: [{ agent_id: rhel.agent_id, agent_version: '0.1.0', kind: 'placeholder' }],
    }
    const { container } = render(<AgentUpdateBadges agentId={rhel.agent_id} summary={summary} />)
    const text = container.textContent ?? ''
    expect(text).toContain('配布外の版 0.1.0')
    expect(text).toContain('更新中止: 入れ替えが繰り返し失敗（試行の上限）')
    cleanup()
    const other = render(<AgentUpdateBadges agentId="someone-else" summary={summary} />)
    expect(other.container.textContent ?? '').toBe('')
  })

  it('署名済みのリリースを照合に使えなかったことを言う', () => {
    const { container } = render(<WatchdogUpdatePanel summary={{
      ...clean, unreleased_version: 0, released_versions: ['1.4.21'],
      release_reference_error: 'release.json の署名が合いません: 前の版の署名です',
    }} />)
    const text = container.textContent ?? ''
    expect(text).toContain('照合に使えませんでした')
    expect(text).toContain('前の版の署名です')
  })
})
