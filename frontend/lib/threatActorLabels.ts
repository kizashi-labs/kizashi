// 脅威アクター（/api/v1/threat-intel/actors）の、画面の形とサーバの形の対応。
//
// サーバの threat_actors 表が持つのは名前・種別・説明・別名・ラベル・観測の
// 期間だけです（migration 301、STIX の threat-actor に寄せた形）。画面の
// 洗練度・支援元・動機・出身・標的の業種は列が無く、以前は送っても捨てられ、
// 読み直すと消えていました。STIX のラベルは自由な語なので、`接頭辞:値` の
// ラベルとして保存し、読むときに戻します。
//
// 画面が固定値で埋めていた項目（状態・マルウェア・最終活動）は送りません。
// サーバの行から読めるもの（最終観測 → 最終活動、マルウェアの種別 → マルウェア）
// だけを戻し、無いものは空にします。帰属の確度・インフラ・関連アクターは
// migration 562 から列と子表があり、作成でも送れます。

export const LABEL_PREFIX = {
  sophistication: 'sophistication:',
  sponsorship: 'sponsorship:',
  motivation: 'motivation:',
  origin: 'origin:',
  sector: 'sector:',
} as const

export interface ActorLabelFields {
  sophistication?: string
  sponsorship?: string
  motivation?: string[]
  origin_country?: string
  target_sectors?: string[]
}

export function actorLabels(f: ActorLabelFields): string[] {
  const out: string[] = []
  const put = (prefix: string, v?: string) => {
    const t = v?.trim()
    if (t) out.push(prefix + t)
  }
  put(LABEL_PREFIX.sophistication, f.sophistication)
  put(LABEL_PREFIX.sponsorship, f.sponsorship)
  put(LABEL_PREFIX.origin, f.origin_country)
  for (const m of f.motivation ?? []) put(LABEL_PREFIX.motivation, m)
  for (const s of f.target_sectors ?? []) put(LABEL_PREFIX.sector, s)
  return out
}

export function fieldsFromLabels(labels: string[] | null | undefined): Required<ActorLabelFields> {
  const out: Required<ActorLabelFields> = {
    sophistication: '', sponsorship: '', motivation: [], origin_country: '', target_sectors: [],
  }
  for (const l of labels ?? []) {
    if (l.startsWith(LABEL_PREFIX.sophistication)) out.sophistication = l.slice(LABEL_PREFIX.sophistication.length)
    else if (l.startsWith(LABEL_PREFIX.sponsorship)) out.sponsorship = l.slice(LABEL_PREFIX.sponsorship.length)
    else if (l.startsWith(LABEL_PREFIX.origin)) out.origin_country = l.slice(LABEL_PREFIX.origin.length)
    else if (l.startsWith(LABEL_PREFIX.motivation)) out.motivation.push(l.slice(LABEL_PREFIX.motivation.length))
    else if (l.startsWith(LABEL_PREFIX.sector)) out.target_sectors.push(l.slice(LABEL_PREFIX.sector.length))
  }
  return out
}

export const RELATION_LABELS: Record<string, string> = {
  same_group: '同グループ',
  allied: '同盟',
  inspired: '影響を受けた',
  // STIX 2.1 の relationship_type
  'attributed-to': '帰属',
  'related-to': '関連',
  'derived-from': '派生',
  'duplicate-of': '同一',
  'variant-of': '亜種',
  uses: '使用',
  targets: '標的',
  'authored-by': '作成者',
  'impersonates': 'なりすまし',
  'compromises': '侵害',
}

// relationLabel は関連の語と向きを 1 つの表示にします。incoming は「相手 → このアクター」。
export function relationLabel(r: { relationship: string; direction?: 'outgoing' | 'incoming' }): string {
  const word = RELATION_LABELS[r.relationship] ?? r.relationship
  return r.direction === 'incoming' ? `${word}（相手から）` : word
}

/** サーバの行（threatActor）。 */
export interface ServerActor {
  id: string
  name: string
  description?: string
  aliases?: string[] | null
  malware_types?: string[] | null
  labels?: string[] | null
  first_seen?: string
  last_seen?: string
  target_industries?: string[] | null
  origin_country?: string
  origin_flag?: string
  motivation?: string[] | null
  ttps?: unknown
  campaigns?: unknown[] | null
  /** 0〜100。null は未記録（migration 562）。 */
  attribution_confidence?: number | null
  infrastructure?: {
    domains?: string[] | null
    ips?: string[] | null
    hosting_providers?: string[] | null
    geolocations?: string[] | null
  } | null
  related_actors?: { id: string; name: string; relationship: string; direction?: 'outgoing' | 'incoming' }[] | null
}
