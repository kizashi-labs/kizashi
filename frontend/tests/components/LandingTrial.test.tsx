import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'

const push = vi.fn()
vi.mock('next/navigation', () => ({ useRouter: () => ({ push }), usePathname: () => '/landing' }))

const contact = { supportEmail: '', salesEmail: '' }
vi.mock('@/lib/useContact', () => ({ useContact: () => contact }))

async function show(path: string | null) {
  vi.resetModules()
  vi.doMock('@/lib/signup', () => ({ SIGNUP_PATH: path, SIGNUP_TRIAL_DAYS: 14 }))
  const { default: LandingPage } = await import('@/app/landing/page')
  render(<LandingPage />)
}

describe('紹介ページの無料トライアルと問い合わせ', () => {
  beforeEach(() => {
    push.mockClear()
    contact.salesEmail = ''
  })

  it('無料トライアルのボタンは、どれも申し込み画面へ進む', async () => {
    await show('/signup')
    const buttons = screen.getAllByRole('button', { name: /無料トライアル/ })
    expect(buttons).toHaveLength(5)
    buttons.forEach((b) => fireEvent.click(b))
    expect(push.mock.calls).toEqual(Array(5).fill(['/signup']))
    expect(screen.getByText(/自動で課金が始まります/)).toBeInTheDocument()
  })

  it('問い合わせは営業の宛先へ。ログイン画面へは送らない', async () => {
    contact.salesEmail = 'sales@kizashi.example'
    await show('/signup')
    expect(screen.getByRole('link', { name: 'お問い合わせ' })).toHaveAttribute('href', 'mailto:sales@kizashi.example')
  })

  it('宛先が未設定なら、押せるものは出さず案内だけにする', async () => {
    await show('/signup')
    expect(screen.queryByRole('link', { name: 'お問い合わせ' })).toBeNull()
    expect(screen.getByText('営業窓口へお問い合わせください')).toBeInTheDocument()
  })

  it('申し込み画面の無い公開版では、無料トライアルを案内しない', async () => {
    await show(null)
    expect(document.body.textContent).not.toMatch(/トライアル|無料期間/)
    screen.getAllByRole('button', { name: 'ログイン' }).forEach((b) => fireEvent.click(b))
    expect(new Set(push.mock.calls.flat())).toEqual(new Set(['/login']))
  })
})
