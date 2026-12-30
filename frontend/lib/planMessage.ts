/**
 * 402 plan_required（`server/internal/middleware/plan_gate.go` の RequireFeature）を
 * 画面に出す文。`lib/api.ts`（エラーの message）と `DataUnavailable`（帯の見出し）が
 * 同じ文を使う。
 *
 * ★依存を持たないファイルにしてある。`DataUnavailable` が `@/lib/api` を読むと、
 * `vi.mock('@/lib/api', …)` で apiFetch だけを差し替える試験で関数が消える。
 */
const PLAN_LABELS: Record<string, string> = {
  free: 'Free', lite: 'Lite', starter: 'Starter', professional: 'Professional', enterprise: 'Enterprise',
}

/** プランの内部名（`enterprise` など）を画面に出す名前にする。知らない名前はそのまま返す。 */
export function planLabel(p: string): string {
  return PLAN_LABELS[p] ?? p
}

/**
 * 402 plan_required を人が読める文にする。必要なプランが分かればそれを言う。
 * `DataUnavailable` の帯の見出しと同じ文にしてある（同じ答えを画面ごとに
 * 別の言い方で出さないため）。
 */
export function planRequiredMessage(requiredPlan?: string): string {
  return requiredPlan
    ? `この機能は${planLabel(requiredPlan)}プラン以上で利用できます`
    : 'この機能はご契約のプランでは利用できません'
}
