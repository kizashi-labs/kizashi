#!/usr/bin/env python3
"""「終わっている」アラートの綴りが、1か所から配られ続けること。

対象:
  server/internal/alertstatus/alertstatus.go
  server/internal/alertstatus/closed_vocabulary_test.go

`alerts.status` の「もう終わっている」を、**19 か所がそれぞれ手書き**して
いました（2026-09-04 実測）。19 か所すべてが `auto_resolved` を落として
います。`auto_resolved` は `stale_alert_closer` と `agent_health_alerter`
が付ける「人ではなく仕組みが閉じた」印です。

落とす向きで壊れ方が変わります:

    IN     に落とす  →  保持期間を過ぎても消えない（溜まり続ける）
    NOT IN に落とす  →  未対応として数え続ける（KPI が膨らむ）

検証EC2 の実測では後者が `open_alerts` を 45,838 → 207,231 に見せて
いました。保持期間の 2 経路を `alertstatus` へ寄せ、残る 17 か所は
**欠陥の記録**として台帳に載せてあります。

**判定は関数に切り出してあります。** 最初は走査の結果を直に `if` で見て
いて、この仕様書で 4 件が生き残りました —— **いま違反が 0 件なので、
その分岐を潰しても木は緑のまま**だったからです。合成入力で判定そのものを
見る形（`TestTheLedgerJudgementsRecogniseTheRealThing`）にして殺せる
ようにしました。

置いていない変異:

  **読めない / 解析できない file を黙って飛ばす**変異は外しました。木に
  そういう file が1つも無いので、どう壊してもその分岐に入りません ——
  置いておくと毎回 SURVIVED が出て、本物の生き残りがそこに埋もれます。
  （代わりに、飛ばさず `t.Fatalf` で落とす形をコードに残してあります。）

  **リテラルを1つも数えなくする変異**（`found[rel]++` を潰す）は外しました。
  台帳が空で木も綺麗な今、手書きが1つも無いので、数えなくしても結果は
  同じ「違反 0 件」です。**殺せない変異を並べておくと、毎回 SURVIVED が
  出て本物の生き残りがそこに埋もれます。** 代わりに、実際の問い合わせを
  手書きに戻す変異（下の M）が、走査がソースを読めていることまで見ます。

  走査範囲を狭める変異（`scanRoot`）は残しました。**こちらは
  `TestTheScanActuallyReadsTheTree` が殺します** —— 読んだ file 数と
  移設済み file 数に下限を置いてあるので、範囲を狭めると下回ります。
  この正の対照を入れるまでは、この変異も生き残っていました
  （「違反が無い」と「何も読んでいない」が同じ形だったため）。

  **台帳の数をいじる変異は置けなくなりました。** 19 か所すべてを直した
  結果、台帳は空になっています —— 数を持つ行が無いので、書き換える対象が
  ありません。代わりに、実際の問い合わせを手書きに戻す変異を置いて
  います（そちらの方が、走査がソースを読めていることまで見ます）。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mutate import Harness  # noqa: E402

G = 'server/internal/alertstatus/alertstatus.go'
T = 'server/internal/alertstatus/closed_vocabulary_test.go'
M = 'server/internal/scheduler/security_metrics_collector.go'
I = 'server/internal/alertstatus/incident.go'
IM = 'server/internal/scheduler/incident_escalation.go'

CASES = [
    # ── incidents の語彙 ───────────────────────────────────────────────────
    #
    # **`alerts` とは別の語彙です。** 取り違えると静かに数が狂います:
    # `contained`（封じ込め済みだが未解決）を「終わっている」に入れると、
    # 未対応の数から落ちます。
    (I, 'var IncidentClosed = []string{"resolved", "closed"}',
        'var IncidentClosed = []string{"resolved", "closed", "contained"}',
     '`contained` を incidents の「終わっている」に入れる（**封じ込め済み'
     'でも未解決なので、未対応の数から落ちます**）'),
    (I, 'const IncidentClosedSQL = `\'resolved\',\'closed\'`',
        'const IncidentClosedSQL = `\'resolved\'`',
     '`IncidentClosedSQL` を `IncidentClosed` とずらす（Go の判定と SQL の'
     '判定が別のことを言い始めます）'),

    # ── incidents の走査 ───────────────────────────────────────────────────
    (T, r'(?:FROM|JOIN|UPDATE|INTO)\s+incidents\b',
        r'(?:FROM|JOIN)\s+incidents\b',
     '`UPDATE incidents` を走査から外す（**書く側の手書きが素通りします** ——'
     '実際これで 2 箇所落としました）'),
    # gofmt は連結の空白を詰めるので `` ` + x + ` `` ではなく `` `+x+` ``。
    (IM, 'AND status NOT IN (`+alertstatus.IncidentClosedSQL+`)',
        "AND status NOT IN ('resolved','closed')",
     '実際の UPDATE を手書きに戻す（**台帳が空なので新しい手書きとして'
     '挙がらなければならない**）'),

    # ── 語彙そのもの ───────────────────────────────────────────────────────
    (G, '"resolved", "auto_resolved", "false_positive", "closed"',
        '"resolved", "false_positive", "closed"',
     '`auto_resolved` を語彙から落とす（**保持期間で消えず、未対応として'
     '数え続ける状態に戻ります**）'),
    (G, 'var Closed = []string{"resolved", "auto_resolved", "false_positive", "closed"}',
        'var Closed = []string{"resolved", "auto_resolved", "false_positive", "closed", "open"}',
     '`open` を「終わっている」に入れる（**対応中のアラートが保持期間で'
     '消えます**）'),

    # ── 手書きの判定 ───────────────────────────────────────────────────────
    (T, 'strings.Contains(run, "\'false_positive\'") &&', 'false &&',
     '手書きを1件も挙げなくなる（**新しい手書きが黙って増えます**）'),
    (T, '!strings.Contains(run, "\'auto_resolved\'")', 'true',
     '`auto_resolved` が入っていても手書き扱いにする（判定が向きを'
     '見なくなります）'),

    # ── 走査の範囲 ─────────────────────────────────────────────────────────
    (T, 'const scanRoot = "../.."', 'const scanRoot = "."',
     '走査の範囲を自分の package だけに狭める'),

    # ── 台帳の判定（合成入力で殺せる形にしてある） ─────────────────────────
    (T, 'if _, known := ledger[path]; !known {',
        'if _, known := ledger[path]; known && !known {',
     '台帳に無い新しい手書きを報告しない（**このゲートの本体です**）'),
    (T, 'if n, ok := found[path]; ok && n != want {',
        'if n, ok := found[path]; ok && n != want && false {',
     '台帳の数と実測がずれても報告しない'),
    (T, 'if found[path] == 0 {', 'if found[path] == 0 && false {',
     '直した箇所が台帳に残り続けても報告しない（**まだそこにあると'
     '読めます**）'),
    (T, 'if found[path] != 0 {', 'if found[path] != 0 && false {',
     '保持期間の経路が手書きに戻っても報告しない'),

    # ── 実際の木で、手書きに戻す ───────────────────────────────────────────
    #
    # **これがこの仕様書でいちばん価値のある変異です。** 上の判定は合成
    # 入力で見ているので、走査が本当にソースを読めているかは別に要る。
    (M, 'NOT IN (` + alertstatus.ClosedSQL + `)',
        "NOT IN ('resolved','false_positive','closed')",
     '実際の問い合わせを手書きに戻す（**台帳が空なので、これは新しい'
     '手書きとして挙がらなければならない**）'),
]

HARNESS = Harness(
    root=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    cmd=['go', 'test', './internal/alertstatus/...', '-count=1'],
    cwd='server',
)

if __name__ == '__main__':
    sys.exit(HARNESS.run(CASES))
