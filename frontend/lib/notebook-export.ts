// ハンティングノートブックを Markdown にする。ノートブックはサーバに保存されず、
// 再読み込みで消えるので、これが内容を残す唯一の手段になる。

interface ExportCell {
  type: 'query' | 'note' | 'visualization' | 'artifact' | 'finding'
  query?: string
  time_range?: string
  results?: { columns: string[]; rows: string[][] }
  note_content?: string
  artifact_hash?: string
  artifact_filename?: string
  artifact_enrichment?: string
  finding_title?: string
  finding_severity?: string
  finding_description?: string
  finding_evidence?: string
  finding_action?: string
}

export interface ExportNotebook {
  title: string
  description: string
  status: string
  tags: string[]
  created_at: string
  updated_at: string
  assigned_to: string
  hypothesis: string
  assumptions: string
  success_criteria: string
  cells: ExportCell[]
  conclusion_summary: string
  verdict: string | null
  recommendations: string[]
}

const or = (s: string | null | undefined) => (s && s.trim() !== '' ? s : '（未記入）')

// 中身に ``` があっても閉じないように、中の最長より 1 つ長い柵で囲む。
function fence(text: string, lang = ''): string {
  const longest = Math.max(2, ...(text.match(/`+/g) ?? []).map(s => s.length))
  const bar = '`'.repeat(longest + 1)
  return `${bar}${lang}\n${text}\n${bar}`
}

const tableCell = (s: string) => s.replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ')
const tableRow = (cols: string[]) => `| ${cols.map(tableCell).join(' | ')} |`

function cellBody(c: ExportCell): string[] {
  switch (c.type) {
    case 'query':
      return [
        `期間: ${c.time_range ?? '24h'}`,
        fence(c.query ?? '', 'sql'),
        c.results
          ? [tableRow(c.results.columns), tableRow(c.results.columns.map(() => '---')), ...c.results.rows.map(tableRow)].join('\n')
          : '結果: 未実行',
      ]
    case 'note':
      return [or(c.note_content)]
    case 'visualization':
      return ['（直前のクエリ結果のグラフ。書き出しには含まれません）']
    case 'artifact':
      return [
        `- ファイル名 / IOC: ${or(c.artifact_filename)}\n- ハッシュ: ${or(c.artifact_hash)}\n- 照合結果: ${c.artifact_enrichment ?? '未実行'}`,
      ]
    case 'finding':
      return [
        `- タイトル: ${or(c.finding_title)}\n- 深刻度: ${c.finding_severity ?? 'medium'}\n- 証拠: ${or(c.finding_evidence)}\n- 推奨アクション: ${or(c.finding_action)}`,
        or(c.finding_description),
      ]
  }
}

const CELL_LABEL: Record<ExportCell['type'], string> = {
  query: 'クエリ', note: 'ノート', visualization: '可視化', artifact: 'アーティファクト', finding: '発見事項',
}

export function notebookToMarkdown(nb: ExportNotebook): string {
  const parts = [
    `# ${nb.title}`,
    `- 状態: ${nb.status}\n- 担当: ${or(nb.assigned_to)}\n- 作成: ${nb.created_at}\n- 更新: ${nb.updated_at}\n- タグ: ${nb.tags.join(', ') || 'なし'}`,
    or(nb.description),
    '## 仮説', or(nb.hypothesis),
    '## 前提条件', or(nb.assumptions),
    '## 成功基準', or(nb.success_criteria),
    '## セル',
    ...(nb.cells.length === 0 ? ['（なし）'] : nb.cells.flatMap((c, i) => [`### #${i + 1} ${CELL_LABEL[c.type]}`, ...cellBody(c)])),
    '## 結論', or(nb.conclusion_summary),
    `判定: ${nb.verdict ?? '未判定'}`,
    '## 推奨事項',
    nb.recommendations.map((r, i) => `${i + 1}. ${r}`).join('\n') || '（なし）',
  ]
  return parts.join('\n\n') + '\n'
}

/** ファイル名に使えない文字を落とす。全部落ちたら notebook。 */
export function notebookFilename(title: string): string {
  const base = title.replace(/[\\/:*?"<>|\u0000-\u001f]/g, '_').trim().slice(0, 80)
  return `${base || 'notebook'}.md`
}
