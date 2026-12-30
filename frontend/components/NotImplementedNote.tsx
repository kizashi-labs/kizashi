'use client'

import { Info } from 'lucide-react'

/**
 * NotImplementedNote は「この操作にはサーバ側の受け口が無い」ことを画面に出します。
 *
 * かつてここにあったボタンは、待ち時間を挟んで無条件に「成功」を表示していました
 * (#1047 で撤去)。その後は実在しない宛先を正直に呼ぶようになりましたが、押せば
 * 必ず 404 になります。**押せてしまうこと自体が誤解のもと**なので、押せない状態に
 * したうえで理由を書きます。
 *
 * 実装が入ったら、このコンポーネントの利用箇所ごと消してください。
 * `server/internal/api/testdata/frontend_route_gaps.txt` の該当行も一緒に消えます
 * (残すと「もう当てはまらない、行を消せ」で CI が落ちます)。
 */
export function NotImplementedNote({ what }: { what: string }) {
  return (
    <p className="flex items-start gap-1.5 text-xs text-[#7d92b0]">
      <Info className="w-3.5 h-3.5 mt-px shrink-0" />
      <span>{what}はまだ実装されていません。サーバ側に受け口が無いため、操作できません。</span>
    </p>
  )
}

/** ボタンの title 属性に入れる短い理由。ホバーで読めます。 */
export const NOT_IMPLEMENTED_TITLE = 'この操作はまだ実装されていません（サーバ側に受け口がありません）'
