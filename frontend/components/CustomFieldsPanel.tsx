'use client'

import { useState } from 'react'
import Link from 'next/link'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Layers, Pencil, Loader2, AlertTriangle } from 'lucide-react'
import { apiFetch } from '@/lib/api'
import { useCanWrite } from '@/lib/auth'

// アラート詳細・端末詳細に出すカスタムフィールド（定義は /admin/custom-fields）。
//
// ★**値が無いことと、読めなかったことを混ぜない。** 取得に失敗したら誤りを出し、
// 空の欄として描かない。保存に失敗したら、サーバの言う理由をそのまま出す
// （「保存しました」を先に出さない）。

export type CustomFieldEntity = 'alert' | 'endpoint'

interface FieldValue {
  id: string
  field_name: string
  display_name: string
  field_type: 'text' | 'number' | 'boolean' | 'select' | 'date'
  required: boolean
  default_value?: string | null
  options: string[]
  value: string | null
  updated_by?: string
  value_updated_at?: string
}

interface ValuesResponse {
  fields: FieldValue[]
}

const inputCls =
  'w-full bg-[#080c14] text-white px-2.5 py-1.5 rounded-lg border border-[#1e2d42] text-sm focus:outline-hidden focus:border-[#1a6bff]'

function shown(f: FieldValue): { text: string; isDefault: boolean } | null {
  const v = f.value ?? null
  if (v !== null && v !== '') return { text: label(f, v), isDefault: false }
  if (f.default_value) return { text: label(f, f.default_value), isDefault: true }
  return null
}

function label(f: FieldValue, v: string): string {
  if (f.field_type === 'boolean') return v === 'true' ? 'はい' : 'いいえ'
  return v
}

export function CustomFieldsPanel({ entityType, entityId }: { entityType: CustomFieldEntity; entityId: string }) {
  const qc = useQueryClient()
  const canWrite = useCanWrite()
  const key = ['custom-field-values', entityType, entityId]

  const { data, error, isLoading } = useQuery<ValuesResponse>({
    queryKey: key,
    queryFn: () => apiFetch<ValuesResponse>(`/api/v1/custom-fields/values/${entityType}/${entityId}`),
    enabled: !!entityId,
  })

  const [editing, setEditing] = useState(false)
  // 原型の無い器にする。`__proto__` という項目名でも、原型の setter に化けない。
  const [draft, setDraft] = useState<Record<string, string>>(() => Object.create(null))
  const [saveError, setSaveError] = useState<string | null>(null)
  // 編集を始めた時点の値と、この利用者が触った項目。比べる相手を最新の取得結果に
  // すると、編集中に他の分析者が書いた値を、触っていない項目ごと古い値で上書きする
  // （背景の再取得で fields が入れ替わるため）。
  const [base, setBase] = useState<Record<string, string>>(() => Object.create(null))
  const [touched, setTouched] = useState<Set<string>>(() => new Set())

  const fields = data?.fields ?? []

  const save = useMutation({
    mutationFn: (values: Record<string, string | null>) =>
      apiFetch<ValuesResponse>(`/api/v1/custom-fields/values/${entityType}/${entityId}`, {
        method: 'PUT', body: JSON.stringify({ values }),
      }),
    onSuccess: (res) => {
      qc.setQueryData(key, res)
      setEditing(false)
      setSaveError(null)
    },
    onError: (e: Error) => setSaveError(e.message || '保存に失敗しました'),
  })

  const startEdit = () => {
    const d: Record<string, string> = Object.create(null)
    for (const f of fields) d[f.field_name] = f.value ?? ''
    setDraft(d)
    setBase(Object.assign(Object.create(null), d))
    setTouched(new Set())
    setSaveError(null)
    setEditing(true)
  }

  // 触って、かつ編集を始めた時点から変えた項目だけを送る（送らない項目はサーバ側で
  // 触らない）。空にした項目は null（消す）。
  const submit = () => {
    const changed: Record<string, string | null> = Object.create(null)
    for (const name of touched) {
      const before = base[name] ?? ''
      const after = (draft[name] ?? '').trim()
      if (after !== before) changed[name] = after === '' ? null : after
    }
    if (Object.keys(changed).length === 0) {
      setEditing(false)
      return
    }
    save.mutate(changed)
  }

  const missingRequired = fields.filter(f => f.required && shown(f) === null)

  // ★**経路そのものが無いサーバ（公開版）では、欄ごと出さない。** 公開版は
  // routes_noncore.go を落とすので、この口が無い。そのとき gin は JSON でない
  // 「404 page not found」を返し、apiFetch の文は `HTTP 404` になる。
  // 「対象が見つかりません」（JSON の 404）や 500 は誤りとして出す —— 読めな
  // かったことを空の欄に見せない。
  const routeMissing = (error as (Error & { status?: number }) | null)?.status === 404
    && (error as Error).message === 'HTTP 404'
  if (routeMissing) return null

  return (
    <div className="bg-[#0d1220] border border-[#1e2d42] rounded-xl p-5">
      <div className="flex items-center justify-between mb-3">
        <h2 className="text-sm font-semibold text-cyan-400 flex items-center gap-2">
          <Layers className="w-4 h-4" />
          カスタムフィールド
        </h2>
        {canWrite && fields.length > 0 && !editing && (
          <button
            onClick={startEdit}
            className="flex items-center gap-1 px-2.5 py-1 text-xs rounded-lg bg-[#111827] border border-[#1e2d42] text-[#7d92b0] hover:text-cyan-300 hover:border-cyan-700/60 transition-colors"
          >
            <Pencil className="w-3 h-3" />
            編集
          </button>
        )}
      </div>

      {isLoading ? (
        <p className="text-xs text-[#7d92b0]">読み込み中...</p>
      ) : error ? (
        <p className="text-xs text-[#e8002d] flex items-center gap-1.5">
          <AlertTriangle className="w-3.5 h-3.5" />
          カスタムフィールドを読めませんでした（{(error as Error).message}）
        </p>
      ) : fields.length === 0 ? (
        <p className="text-xs text-[#7d92b0]">
          {entityType === 'alert' ? 'アラート' : 'エンドポイント'}のフィールドは定義されていません。
          <Link href="/admin/custom-fields" className="text-cyan-400 hover:underline ml-1">定義する</Link>
        </p>
      ) : editing ? (
        <div className="space-y-3">
          {fields.map(f => (
            <div key={f.id}>
              <label className="text-[#8899aa] text-xs block mb-1">
                {f.display_name}{f.required && <span className="text-[#e8002d] ml-0.5">*</span>}
              </label>
              <FieldInput
                field={f}
                value={draft[f.field_name] ?? ''}
                onChange={v => {
                  setTouched(t => new Set(t).add(f.field_name))
                  setDraft(d => Object.assign(Object.create(null), d, { [f.field_name]: v }))
                }}
              />
            </div>
          ))}
          {saveError && (
            <p className="text-xs text-[#e8002d] flex items-center gap-1.5">
              <AlertTriangle className="w-3.5 h-3.5" />
              {saveError}
            </p>
          )}
          <div className="flex justify-end gap-2 pt-1">
            <button
              onClick={() => { setEditing(false); setSaveError(null) }}
              className="px-3 py-1.5 text-xs rounded-lg border border-[#1e2d42] text-[#7d92b0] hover:text-white"
            >
              キャンセル
            </button>
            <button
              onClick={submit}
              disabled={save.isPending}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs rounded-lg bg-[#1a6bff] hover:bg-[#1558d6] text-white disabled:opacity-50"
            >
              {save.isPending && <Loader2 className="w-3 h-3 animate-spin" />}
              保存
            </button>
          </div>
        </div>
      ) : (
        <dl className="space-y-2 text-sm">
          {fields.map(f => {
            const s = shown(f)
            return (
              <div key={f.id} className="flex items-start justify-between gap-3">
                <dt className="text-[#7d92b0] text-xs pt-0.5">
                  {f.display_name}{f.required && <span className="text-[#e8002d] ml-0.5">*</span>}
                </dt>
                <dd className="text-right text-[#c9d6e8] break-all">
                  {s === null ? (
                    <span className="text-[#4a5a72] text-xs">未入力</span>
                  ) : (
                    <>
                      {s.text}
                      {s.isDefault && <span className="text-[#4a5a72] text-[10px] ml-1">（既定値）</span>}
                    </>
                  )}
                </dd>
              </div>
            )
          })}
          {missingRequired.length > 0 && (
            <p className="text-xs text-amber-400 flex items-center gap-1.5 pt-1">
              <AlertTriangle className="w-3.5 h-3.5" />
              必須の項目が未入力です: {missingRequired.map(f => f.display_name).join('、')}
            </p>
          )}
        </dl>
      )}
    </div>
  )
}

function FieldInput({ field, value, onChange }: { field: FieldValue; value: string; onChange: (v: string) => void }) {
  switch (field.field_type) {
    case 'boolean':
      return (
        <select value={value} onChange={e => onChange(e.target.value)} className={inputCls}>
          <option value="">（未入力）</option>
          <option value="true">はい</option>
          <option value="false">いいえ</option>
        </select>
      )
    case 'select':
      return (
        <select value={value} onChange={e => onChange(e.target.value)} className={inputCls}>
          <option value="">（未入力）</option>
          {field.options.map(o => <option key={o} value={o}>{o}</option>)}
          {/* 選択肢から外れた古い値も消さずに見せる（保存すると選択肢の検査で断られる） */}
          {value !== '' && !field.options.includes(value) && <option value={value}>{value}（選択肢にありません）</option>}
        </select>
      )
    case 'number':
      return <input type="number" value={value} onChange={e => onChange(e.target.value)} className={inputCls} />
    case 'date':
      return <input type="date" value={value} onChange={e => onChange(e.target.value)} className={inputCls} />
    default:
      return (
        <input
          type="text"
          value={value}
          maxLength={1000}
          placeholder={field.default_value ? `既定値: ${field.default_value}` : ''}
          onChange={e => onChange(e.target.value)}
          className={inputCls}
        />
      )
  }
}
