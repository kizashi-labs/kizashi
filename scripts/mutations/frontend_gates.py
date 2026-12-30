#!/usr/bin/env python3
"""フロントエンドのゲートが骨抜きにされたら気づけること。

対象:
  frontend/tests/lib/blank-noise.ts               （すべての判定の下ごしらえ）
  frontend/tests/lib/raw-fetch.test.ts            （素の fetch の応答確認）
  frontend/tests/lib/mutation-failure-surface.test.ts （保存の失敗を出す手段）
  frontend/tests/lib/catch-scan.ts               （読み取りの失敗を答えにすり替える — 上限と台帳はここ）
  frontend/tests/lib/silent-writes.test.ts        （書き込みの失敗を握りつぶす）
  frontend/tests/lib/executive-demo-constants.test.ts （/executive のデモ定数のガード漏れ）

`blank-noise.ts` を最初に置いているのは、**5本すべてがこれを通した後の
文字列しか見ないから**です。ここが1つ見落とすと、その範囲はどの判定からも
消えます。正規表現リテラルを知らなかったあいだ、9ファイル・1,668行が
どのゲートにも映っていませんでした。**空白になったコードは、無いコードと
同じ形をしています。**

1回の実行に3分ほどかかります（判定が app/ + components/ + lib/ を毎回
読み直すため）。15件で50分近くになるので、CI には載せていません。

最初に通したとき、1件だけ生き残りました: `respondsToFailure` の窓を次の
fetch の手前で切る行です。**判定は直っていましたが、それを守るものが
ありませんでした。** ソースのコメントには /settings/cloud で実際に起きた
ことまで書いてあるのに、その形の検査が無かったので、行を消しても誰も
気づきません。`raw-fetch.test.ts` に検査を足しました。

その後 `--isolated` で通し直して 15/15 kill、生存0、SKIP 0。

なお blank-noise.ts は fabricated-verdict.test.ts の中にありました。7本の
ゲートがそこから import していたので、**どれを走らせてもあちらのテストが
丸ごと一緒に走ります** — 65秒かかるものを含めて。道具として import した
テストファイルは、その実行を連れてきます。この仕様書を書くために時間を
測って気づきました。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mutate import Harness  # noqa: E402

BN = 'frontend/tests/lib/blank-noise.ts'
RF = 'frontend/tests/lib/raw-fetch.test.ts'
RS = 'frontend/tests/lib/route-scan.ts'
MF = 'frontend/tests/lib/mutation-failure-surface.test.ts'
# 上限と台帳は catch-scan.ts にあります。swallowed-reads.test.ts は
# 検査 (describe/it) だけを持ち、道具はそこから import します。
# **写しを消したときに、この目印だけが古い file を指したまま残りました。**
CS = 'frontend/tests/lib/catch-scan.ts'
# 許可の「守り」が実際にある側。**理由ではなくコードを留める。**
ST = 'frontend/app/status/page.tsx'
SW = 'frontend/tests/lib/silent-writes.test.ts'
# 台帳（DEMO_CONSTANTS）と判定が同じ file にあります。**台帳は空にすれば
# 黙る**ので、目印を自称している定数を拾って突き合わせる検査も同じ file です。
ED = 'frontend/tests/lib/executive-demo-constants.test.ts'

CASES = [
    # ── 下ごしらえ（ここが漏れると、全ゲートが同時に目を潰されます）──────
    (BN, "    if (c === '/' && src[i + 1] !== '>' && regexCanStartHere(tail)) {",
         "    if (false) {",
     '正規表現リテラルを、また文字列として読む（引用符の対応がずれる）'),
    (BN, "  if ('(,=:[!&|?{};+-*~%^'.includes(last)) return true",
         "  if ('(,=:[!&|?{};+-*~%^<'.includes(last)) return true",
     'JSX の閉じタグ </div> を正規表現の開始として読む'),
    # 閉じタグとは別の壊れ方です。自己閉じ `<X … />` の `/` は直前が `}` で、
    # `}` は正規表現が始まってよい位置なので、regexCanStartHere では止まり
    # ません。この守りを外すと 466 file 中 433 file が走査から消えます。
    (BN, "    if (c === '/' && src[i + 1] !== '>' && regexCanStartHere(tail)) {",
         "    if (c === '/' && regexCanStartHere(tail)) {",
     'JSX の自己閉じ /> を正規表現の開始として読む'),
    (BN, "        else if (src[j] === '\\n') break // 1行で閉じない = 正規表現ではなかった",
         "        else if (src[j] === '\\n') { j += 1; continue }",
     '1行で閉じない / を正規表現として食べ続ける'),

    # ── 素の fetch ─────────────────────────────────────────────────────────
    (RF, "const RAW = /(?<![.\\w])fetch\\s*\\(/g",
         "const RAW = /fetch\\s*\\(/g",
     'refetch() を fetch として数え始める'),
    (RF, "    if (new RegExp(`\\\\b${V}\\\\.status\\\\b`).test(text)) return true",
         '',
     'res.status を見ている箇所を「確かめていない」に数える'),
    (RF, "  const nextFetch = clean.slice(end).search(/(?<![.\\w])fetch\\s*\\(/)",
         "  const nextFetch = -1",
     '隣の fetch が書いた !r.ok を、こちらの確認として数える'),
    (RF, "  'lib/auth.tsx':\n    'ログアウトの投げっぱなし。サーバ側のセッション失効が失敗しても、' +",
         "  'lib/auth.tsx.gone':\n    'ログアウトの投げっぱなし。サーバ側のセッション失効が失敗しても、' +",
     '理由が、もう存在しないファイルを指している'),

    # ── 認証を名乗らない fetch ─────────────────────────────────────────────
    #
    # 素の fetch の、応答確認とは別の欠陥です。apiFetch の外に出ると
    # Authorization が付きません。/threat-intel はこれで一度も動いた
    # ことがなく、res.ok は見ていたので上の判定は全部通っていました。
    (RS, "const SENDS_AUTH = /Authorization|authHeaders\\s*\\(/",
         "const SENDS_AUTH = /Authorization|authHeaders\\s*\\(|credentials/",
     "credentials: 'include' を「名乗った」と数える（何も送られないのに）"),
    (RS, "        sendsAuth: !raw || SENDS_AUTH.test(args),",
         "        sendsAuth: true,",
     '素の fetch を、常に名乗っていることにする'),
    (RS, "    if (chain.some(n => authed.has(n))) addRoute(routes, method, path)",
         "    addRoute(routes, method, path)",
     '認証前の経路まで「認証が要る」に数える（ログイン画面が違反になる）'),
    (RF, "      if (!call.raw || call.sendsAuth) continue",
         "      continue",
     '名乗らない fetch を1件も報告しなくなる'),

    # ── 保存の失敗を出す手段 ───────────────────────────────────────────────
    (MF, "    /\\bonError\\s*:/.test(clean) ||        // その mutation で個別に出す",
         '',
     'onError を「失敗を出す手段」と数えなくなる'),
    (MF, "  return /\\buseMutation\\s*[<(]/.test(clean)",
         "  return /\\buseMutationX\\s*[<(]/.test(clean)",
     '走査が useMutation を1つも見つけなくなる'),
    (MF, "      const clean = blankNoise(f.src)\n      return hasMutations(clean) && !showsSaveFailures(clean)",
         "      const clean = f.src\n      return hasMutations(clean) && !showsSaveFailures(clean)",
     'コメントの中の onError を、手段として数える'),

    # ── 読み取りの失敗 ─────────────────────────────────────────────────────
    # 上限は **画面ごと**になった（合計 1 本だと、ある画面が増えても
    # 他が同じだけ減れば気づけない）。起点もその画面の期待値に移す。
    (CS, 'export const STATUS_SWALLOWED_READS = 3',
         'export const STATUS_SWALLOWED_READS = 300',
     'その画面で握りつぶす箇所の期待値を上げる'),
    (CS, 'export const STATUS_SWALLOWED_READS = 3',
         'export const STATUS_SWALLOWED_READS = 0',
     '期待値が実測を下回っても言わなくなる、の逆確認'),
    # ★画面ごとにして**初めて留められるようになった形**。
    # 綴りを間違えると recalibrate_ratchets.py は黙って手作業に回すだけで、
    # ラチェットが自動で下がらなくなったことに誰も気づかない。
    (CS, "    ceilingName: 'STATUS_SWALLOWED_READS',",
         "    ceilingName: 'STATUS_SWALLOWED_READZ',",
     '期待値の定数名の綴りを崩す（自動の引き下げが静かに効かなくなる）'),
    (CS, "  'app/status/page.tsx': {\n    count: STATUS_SWALLOWED_READS,",
         "  'app/status/page.tsx.gone': {\n    count: STATUS_SWALLOWED_READS,",
     '理由が、もう存在しないファイルを指している'),
    # ★**理由だけの許可を許してしまう形。** 走査は握り潰しを見つけるだけで
    # 「なぜ許されるのか」は見ないので、守りを書かせないと許可が空文に戻る。
    (CS, "    guards: [\n      // uptime: ",
         "    guards: [].concat([]) as string[], _unused: [\n      // uptime: ",
     '許可の守りを空にする（理由だけの行が通るようになる）'),
    # ★**許可を成り立たせている行が消えた形。** 握り潰しも理由も残るので、
    # 走査だけでは緑のまま。画面は静かに「0 台」と言い始める。
    (ST, "      let agentsStatus: ServiceStatus = apiStatus === 'ok' ? 'ok' : 'checking'",
         "      let agentsStatus: ServiceStatus = 'ok'",
     '読めなくても checking にしない（守りが消えても許可が残る）'),

    # ── 書き込みの失敗 ─────────────────────────────────────────────────────
    (SW, 'const SILENT_WRITE_CEILING = 0', 'const SILENT_WRITE_CEILING = 10',
     '黙って捨てる書き込みの上限を0から上げる'),
    (SW, "  'app/live-response/page.tsx':\n"
         "    'useEffect の後始末で、コンポーネントが消える瞬間にセッションを閉じます。' +",
         "  'app/live-response/page.tsx.gone':\n"
         "    'useEffect の後始末で、コンポーネントが消える瞬間にセッションを閉じます。' +",
     '理由が、もう存在しないファイルを指している'),

    # ── /executive のデモ定数 ──────────────────────────────────────────────
    (ED, "const DEMO_CONSTANTS = ['TOP_RISKS', 'MONTHLY_TRENDS', 'ASSET_PROTECTION', 'EXTRA_INVESTMENTS'] as const",
         "const DEMO_CONSTANTS = [] as const",
     '台帳を空にして、どの定数も見なくなる'),
    (ED, "    out.push(`${i + 1}: ${line.trim()}`)",
         '',
     '走査が、見つけたガード漏れを1件も報告しなくなる'),
    (ED, "      if (lines[j].includes('USE_MOCK のときだけ使います')) { out.push(decl[1]); break }",
         "      if (false) { out.push(decl[1]); break }",
     '自称している定数を1つも拾わなくなり、台帳の突き合わせが空振りする'),
]

FILES = [
    'tests/lib/blank-noise.ts',  # 走らせる対象ではありませんが、変異の対象です
    'tests/lib/fabricated-verdict.test.ts',  # blankNoise 自身の検査
    'tests/lib/raw-fetch.test.ts',
    'tests/lib/mutation-failure-surface.test.ts',
    'tests/lib/swallowed-reads.test.ts',
    'tests/lib/silent-writes.test.ts',
    'tests/lib/executive-demo-constants.test.ts',
]

HARNESS = Harness(
    root=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    cmd=['npx', 'vitest', 'run'] + [f for f in FILES if f.endswith('.test.ts')],
    cwd='frontend',
    # vitest は構文エラーを Transform failed / Failed to load として出します。
    # 判定が落ちたのではないので kill には数えません。
)

if __name__ == '__main__':
    sys.exit(HARNESS.run(CASES))
