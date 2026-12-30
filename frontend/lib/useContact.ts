import { useEffect, useState } from 'react'
import { apiFetch } from './api'

interface Contact {
  supportEmail: string
  salesEmail: string
}

const NONE: Contact = { supportEmail: '', salesEmail: '' }

/**
 * 画面に出す問い合わせ先（サーバの SUPPORT_EMAIL / SALES_EMAIL）。
 *
 * 設定が無い・読めないときは空文字。**仮の宛先を代わりに出さないこと** ——
 * 以前は example.com の宛先を固定で出していて、送っても届かなかった。
 */
export function useContact(): Contact {
  const [contact, setContact] = useState<Contact>(NONE)

  useEffect(() => {
    let active = true
    apiFetch<{ support_email?: string; sales_email?: string }>('/api/v1/contact')
      .then((r) => {
        if (active) setContact({ supportEmail: r?.support_email ?? '', salesEmail: r?.sales_email ?? '' })
      })
      .catch((err) => console.warn('問い合わせ先を取れませんでした', err))
    return () => {
      active = false
    }
  }, [])

  return contact
}
