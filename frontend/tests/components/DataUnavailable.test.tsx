import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { DataUnavailable } from '@/components/DataUnavailable'

// サーバは読み取りに失敗したとき 200 と空のリストを返すのをやめ、500 を
// 返すようになりました。しかし画面は data が undefined になったとき
// `?? []` / `?? 0` でそのまま 0件・0 を描画します。
//
// 「脆弱性0件」「未対応アラート0件」は SOC が行動を決める情報です。
// それが「取得できなかった」であることは、画面の中で言われなければ
// 伝わりません。この帯が黙ると、サーバを正直にした意味が消えます。

describe('DataUnavailable', () => {
  it('エラーが無ければ何も描画しない — 一覧の上に置きっぱなしにできる', () => {
    const { container } = render(<DataUnavailable error={undefined} />)
    expect(container).toBeEmptyDOMElement()
  })

  it('errors がすべて undefined でも何も描画しない', () => {
    const { container } = render(<DataUnavailable errors={[undefined, null, undefined]} />)
    expect(container).toBeEmptyDOMElement()
  })

  it('エラーがあれば「表示されている件数は実際の値ではない」と言う', () => {
    render(<DataUnavailable error={new Error('HTTP 500')} what="脆弱性" />)
    expect(screen.getByRole('alert')).toBeInTheDocument()
    expect(screen.getByText(/脆弱性を取得できませんでした/)).toBeInTheDocument()
    expect(screen.getByText(/実際の値ではありません/)).toBeInTheDocument()
  })

  it('what が無くても成立する', () => {
    render(<DataUnavailable error={new Error('x')} />)
    expect(screen.getByText(/データを取得できませんでした/)).toBeInTheDocument()
  })

  it('複数のクエリのうち1つでも失敗していれば表示する', () => {
    render(<DataUnavailable errors={[undefined, new Error('HTTP 500'), undefined]} what="脅威情報" />)
    expect(screen.getByRole('alert')).toBeInTheDocument()
  })

  it('複数失敗しているときはその件数を言う', () => {
    render(<DataUnavailable errors={[new Error('a'), new Error('b')]} />)
    expect(screen.getByText(/2件の取得が失敗しています/)).toBeInTheDocument()
  })

  it('サーバのメッセージを出す — 原因の切り分けに要る', () => {
    render(<DataUnavailable error={new Error('データベース操作に失敗しました')} />)
    expect(screen.getByText('データベース操作に失敗しました')).toBeInTheDocument()
  })

  it('onRetry が無ければ再試行ボタンを出さない', () => {
    render(<DataUnavailable error={new Error('x')} />)
    expect(screen.queryByRole('button', { name: /再試行/ })).not.toBeInTheDocument()
  })

  it('onRetry があれば押せる', async () => {
    const onRetry = vi.fn()
    render(<DataUnavailable error={new Error('x')} onRetry={onRetry} />)
    await userEvent.click(screen.getByRole('button', { name: /再試行/ }))
    expect(onRetry).toHaveBeenCalledTimes(1)
  })

  // 支援技術に届かないと、スクリーンリーダー利用者には 0件 のままです。
  it('role="alert" を付ける', () => {
    render(<DataUnavailable error={new Error('x')} />)
    expect(screen.getByRole('alert')).toBeInTheDocument()
  })

  // 501 は「この機能はまだ実装されていません」で、障害ではありません。
  // 赤い帯で「取得できませんでした／表示されている件数は実際の値では
  // ありません」と言うと、運用担当は障害として扱い、決して直らない
  // 再試行を押し続けます（DRP・ITDR・security-assessment・alert-routing・
  // compliance-remediation の 5 画面が実際にこれでした）。
  function notImplemented(msg = 'DRPは未実装です') {
    const e = new Error(msg) as Error & { status: number }
    e.status = 501
    return e
  }

  it('501 だけのときは障害と言わず、再試行も出さない', () => {
    render(<DataUnavailable error={notImplemented()} what="監視" />)
    expect(screen.getByText(/この機能はまだ実装されていません/)).toBeInTheDocument()
    expect(screen.queryByText(/取得できませんでした/)).not.toBeInTheDocument()
    expect(screen.queryByText(/実際の値ではありません/)).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /再試行/ })).not.toBeInTheDocument()
    // 障害ではないので alert ではありません。
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    expect(screen.getByRole('status')).toBeInTheDocument()
  })

  it('501 でもサーバの理由はそのまま出す', () => {
    render(<DataUnavailable error={notImplemented('DRPは未実装です。監視の一覧を作る仕組みがサーバにありません')} />)
    expect(screen.getByText(/監視の一覧を作る仕組みがサーバにありません/)).toBeInTheDocument()
    // ★理由だけなら赤い帯でも出るので、どちらの帯かも見る
    //（見ないと 501 の判定を壊しても気づけない）。
    expect(screen.getByRole('status')).toBeInTheDocument()
  })

  // 402 plan_required はプランに無い機能で、障害ではない。検証 EC2 の
  // コンプライアンス・エグゼクティブダッシュボード・API キー管理が、赤い帯
  // 「取得できませんでした / plan_required」と作り物の 0 を出していた。
  function planRequired(plan = 'enterprise') {
    const e = new Error('plan_required') as Error & { status: number; requiredPlan: string; upgradeMessage: string }
    e.status = 402
    e.requiredPlan = plan
    // 見出しと同じ文言にすると getByText が 2 件に当たって落ちるので、別の文言にする。
    e.upgradeMessage = '営業窓口へお問い合わせください'
    return e
  }

  it('402 だけのときは障害と言わず、必要なプランを言い、再試行も出さない', () => {
    render(<DataUnavailable error={planRequired()} onRetry={() => {}} />)
    expect(screen.getByText(/Enterpriseプラン以上で利用できます/)).toBeInTheDocument()
    // サーバの案内文もそのまま出す
    expect(screen.getByText('営業窓口へお問い合わせください')).toBeInTheDocument()
    expect(screen.queryByText(/取得できませんでした/)).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /再試行/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    expect(screen.getByRole('status')).toBeInTheDocument()
  })

  it('★402 と本物の失敗が混ざったら赤のまま — プランの陰に障害を隠さない', () => {
    render(<DataUnavailable errors={[planRequired(), new Error('HTTP 500')]} what="脆弱性" />)
    expect(screen.getByRole('alert')).toBeInTheDocument()
    expect(screen.getByText(/脆弱性を取得できませんでした/)).toBeInTheDocument()
  })

  it('★501 と本物の失敗が混ざったら赤のまま — 未実装の陰に障害を隠さない', () => {
    render(<DataUnavailable errors={[notImplemented(), new Error('HTTP 500')]} what="脆弱性" />)
    expect(screen.getByRole('alert')).toBeInTheDocument()
    expect(screen.getByText(/脆弱性を取得できませんでした/)).toBeInTheDocument()
  })
})
