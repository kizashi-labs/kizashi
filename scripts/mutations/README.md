# 変異の仕様書

このディレクトリのファイルは、**各ゲートが何を捕まえなければならないか**を
1件ずつ書いたものです。`scripts/mutate.py` が読み、対象を1箇所だけ壊して、
そのゲートが赤くなることを確かめます。

ゲート自身のテストとは別物です。ゲートのテストは「判定が正しく動くこと」を
確かめます。こちらは「**判定を骨抜きにしたら気づけること**」を確かめます。
上限を1つ上げる、例外リストを空にする、走査の範囲を狭める — どれも
コードは通り、テストも通り、報告される件数だけが静かに正しくなくなります。

## 走らせ方

    python3 scripts/run_mutations.py                 # 全部
    python3 scripts/run_mutations.py server_answer   # 1つ

**並列にはできません。** どのハーネスも復元手順をリポジトリ直下の同じ
`.mutate-journal.json` に書くので、2本同時に走ると片方がもう片方の
journal を上書きします。CI には載せていません — 1本あたり Go のテストを
変異の数だけ回すので、数分かかります。

長く走らせるときは `--isolated` を使ってください。使い捨ての git worktree
で走るので、**元の作業ツリーは最後まで無傷**です。付けないと、測っている
あいだ壊れたコードが「未コミットの変更」として見え続けます。実際にそれで
「未コミットの変更がある」と指摘され、**走行中の変異をコミットしかけました。**

## 落ちるとき

- `SURVIVED` — 壊したのにゲートが赤くなりませんでした。そのゲートは
  その形を見ていません。
- `SKIP (pattern absent)` — **これも失敗です。** 対象が動いて、仕様書の
  patternが当たらなくなっています。放っておくと、走らせるたびに全 SKIP で
  緑を返す文書になります。「壊せない検査」と「壊してみていない検査」は
  同じ形をしています。
- `NOT-A-KILL (build)` — 壊し方が乱暴で、ビルドが落ちただけです。判定が
  働いたのかどうかは分かりません。仕様書側を直します。

## 置いていない変異

1箇所だけ壊すハーネスでは殺せない形があります。仕様書のコメントに
その都度書いてあります。主なものは2つです。

- **ビルドが落ちるだけの壊し方。** 例えば `metrics.` の呼び出しが1つしか
  無いファイルからそれを消すと、import が未使用になります。判定が落ちたのか
  import が落ちたのかが区別できないので、置きません。
- **木がきれいなあいだ、結果が変わらない壊し方。** `main()` が判定の結果を
  無視するようにしても、問題が0件なら出力は同じです。これは汚した入力を
  渡さないと見分けられないので、判定側のテストで見ています
  （`check_prometheus_rules_test.py` の `TestMainActsOnWhatItFound`）。

## ここで見つかったこと

移す作業そのものが、6つ見つけました。**ゲートを1本も直さずに、
ゲートの穴が6つ出ました。**

1. `fail_reaches_someone_test.go` が `if !strings.Contains(body, …)` を
   並べていたので、**探す文字列を空にする変異が生き残りました。**
   ゲートの判定を骨抜きにしても、木がきれいなら誰も気づけません。
   求めるものを一覧にして、負の対照（足りないものを正しく挙げられるか）を
   付けました。
2. 最初に `server_scheduler.py` を走らせたとき、`-run` に
   `tick_outcome_test.go` を入れ忘れていました。実際には存在する検査が
   走らないまま「この形は見られていない」と読み違えました。
   **動いていない検査と、通った検査は、要約行が同じです。**
3. `answerContinueCeiling = 0` が、実測380箇所を380箇所とも除外していました。
   除外の一覧が「行スキャン」ではなく `if err != nil { continue }` 全部を
   返していたためです。0 は「continue で片付けている箇所は無い」と読めますが、
   言えていたのは「どれも何かログを書いている」まででした。
4. フロントエンドのゲート7本が `blankNoise` を **テストファイルから**
   import していました。道具のつもりの import が、そのファイルのテスト
   （65秒かかるものを含む）を毎回連れてきます。時間を測って気づきました。
   `tests/lib/blank-noise.ts` に移して、1回あたり2分20秒 → 1分6秒。
5. `respondsToFailure` が窓を次の fetch の手前で切る行に、検査が
   ありませんでした。**直した箇所に、直したことを守るものが無い** —
   ソースのコメントには実際に起きた事例まで書いてあるのに、消しても
   誰も気づきません。コメントは記録であって、検査ではありません。
6. `run_mutations.py` が `timeout` に落とされたとき、worktree を
   /tmp に残しました。`finally` は SIGTERM では走りません — **ハーネスが
   journal で塞いだのと同じ穴を、それを作る側で作り直していました。**

2 と、`frontend_routes` で「素の fetch を宛先の判定から外す」が生存と
出たのは同じ形です。どちらも検査は在って、私が走らせる対象から
落としていただけでした。**このキャンペーンで3度あり、3度とも
「検査が無い」ではなく「走らせていない」でした。**

## いまあるもの

| 仕様書 | 変異 | 1回 |
|---|---:|---:|
| `server_answer` | 21 | 約1分 |
| `prometheus_rules` | 39 | 数秒 |
| `frontend_routes` | 17 | 約8分 |
| `server_background` | 16 | 約1分 |
| `frontend_gates` | 15 | 約3分 |
| `server_scheduler` | 12 | 約1分 |
| `server_reachable` | 12 | 約1分 |
| `server_raw_event` | 12 | 約1分 |

すべて生存0・SKIP 0 で通しています。合計すると3時間半ほどかかるので、
CI には `--check`（pattern が当たるかだけ、数秒）だけを置いています。

この表は手で書いています。件数がずれても何も落ちません —— 落ちるのは
`--check` の側で、そちらは仕様書を直接読みます。**`prometheus_rules` は
16 と書いたまま 39 まで増えていました。**

## DB が要る仕様書（47 本中 31 本）

`./internal/store/` や `./internal/api/handlers/` を対象にしている仕様書は、
`TEST_DATABASE_URL` が無いと**検査そのものが skip します。** skip した検査は
何も捕まえないので、変異は全部「SURVIVED」と出ます —— **それは「ゲートが
効かない」ではなく「確かめていない」です。**

実測 (2026-09-06) の例:

```
suppression_flags   DB 無し → survived=5   (CANNOT-VERIFY)
suppression_flags   DB あり → killed=5     ゲートに欠陥は無かった
```

**CI はこれを拾いません。** `ci.yml` の Mutation Harness は `--check` しか
走らせないので、変異を実際に走らせるのは手元だけです。手元で誤読すると、
それを正す機会はどこにもありません。

### 手順（Windows / Docker Desktop）

migration 適用済みの Postgres と、Linux の Go を容器で用意します。ホストの
Go で回すと Defender が test バイナリを検疫します。

```bash
docker run -d --name edrtest-pg --network edrtest \
  -e POSTGRES_USER=edr -e POSTGRES_PASSWORD=edr -e POSTGRES_DB=edrplatform_test \
  timescale/timescaledb:latest-pg16
docker run -d --name edrtest-go --network edrtest -e GOTOOLCHAIN=auto \
  golang:1.26 sleep infinity
```

migration を流したあと（`internal/store/migrate.go` と同じ順序。**2回流す**
—— 依存の前後で1回目に落ちるものがあります）、ソースを容器へ入れて走らせます。
bind mount からの `docker cp` は 40 分を超えるので、tar を流します:

```bash
git archive HEAD | docker exec -i edrtest-go sh -c 'rm -rf /work && mkdir -p /work && tar -x -C /work'
docker exec -e TEST_DATABASE_URL='postgres://edr:edr@edrtest-pg:5432/edrplatform_test?sslmode=disable' \
  edrtest-go sh -c 'cd /work && python3 scripts/mutations/suppression_flags.py'
```

`docker exec -w /work/...` は使えません —— Git Bash が `/work` を
`C:/work` に書き換えて `Cwd must be an absolute path` で落ちます。
`sh -c 'cd ... && ...'` にしてください。
