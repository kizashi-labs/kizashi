# 予算ブロック中のセルフホストランナー

GitHub Actions の予算ブロック（2026-09-20〜）は **GitHub ホストのランナーにだけ効く**。
セルフホストは分単位の課金対象外なので、ブロック中も動く（2026-08-18 に probe で実証）。

ここにあるのは、**軽い検査だけ**を回すランナー 1 台と、テスト用の Postgres / NATS。

## ★ 2026-12-14〜 の退避（予算の復旧は 2027-01 の予定）

	CI_RUNNER        edr-selfhosted        12-14 02:51Z に設定
	CI_RUNNER_LIGHT  edr-selfhosted-light  同上
	CI_RUNNER_SLOW   edr-selfhosted-slow   12-15 に設定（runner-slow を 2 CPU にした上で）

**`CI_RUNNER_SLOW` を外したままだと、Mutation Harness が重いランナーに乗る。**
12-14 02:30Z〜12-15 01:40Z の 23 時間で、重いランナーの実走は 1,237 分
（稼働率 89%）で、うち 385 分（31%）が Mutation Harness だった。Targeted
checks の待ちは中央値 210 分・最長 615 分。同じ間、`runner-slow` は 0 本。
11-30 に外した理由（1 CPU で promtool の段が時間切れ）は、`cpus: 2` と段の
上限 20 分で塞いである。**予算が戻ったら 3 つとも消す。**

## ★ いま設定されているか（2026-11-10 時点）

**4 つとも未設定。** したがってすべてのジョブが GitHub ホストで走る。
この README の「設定すると」は、**いまは起きていない。**

	CI_RUNNER        未設定（00:58 に設定し 13:45 に外した。下記）
	CI_RUNNER_SLOW   未設定（同上）
	CI_RUNNER_LIGHT  未設定（00:48 に設定し 15:1x に外した。下記）
	CI_RUNNER_EBPF   未設定（`edr-ci-runner-ebpf` が offline。設定すると
	                 該当ジョブが永久に待つ）

**2026-11-10 に 3 つを設定し、同日すべて外した。** 予算ブロック中は有効だったが、
復旧後は 2 種類の害が出た。下の 2 節がその実測である。

読むのは `gh api repos/{owner}/{repo}/actions/variables`。**GitHub のリポジトリ
変数には `edr-change` のような変更記録が無い**ので、ここに書くしかない。

### なぜ設定したか

2026-11-10 00:07〜00:27Z のあいだに **10 回目の予算ブロック**が始まり、
`heartbeat`（毎時、検証環境の `/health`）と `scheduled-gates`（定期ゲートの
最後の緑を見る）が `steps=0` で止まった。**箱が落ちても誰も気づかない状態**に
なるので、退避を武装した。

武装したことは実走で確かめてある:

	run 42731100538（workflow_dispatch）
	  検証環境の応答          success  steps=3  runner=edr-ci-light
	  レーンが詰まっていないか  success  steps=6  runner=edr-ci-light

予算は同日 01:05Z までに復旧した（GitHub ホストのジョブに `steps` が付き、
`runner_id` が実在する値になったことで確認）。**それでも外していない** ——
ブロックは 2026-09-20 以降くり返し起きており、次に備えて残している。

### ★ 見張りを自分の機械に寄せると、見張りの死が静かになる（2026-11-10）

**`heartbeat` と `scheduled-gates` は同じ式を持つ。** `CI_RUNNER_LIGHT` を
設定すると、**両方が同じ 1 台に乗る。**

	heartbeat        検証 EC2 を見張る            → edr-ci-light
	scheduled-gates  heartbeat ほか 10 本を見張る → edr-ci-light（同じ）

**その 1 台が死ぬと両方止まり、報告するものが無い。** この故障様態は実在する
—— 同じ一覧の `edr-ci-ebpf` が **offline のまま 12 日**気づかれなかった
（`CI_RUNNER_EBPF` が未設定で実害が無かったため。`edr-ci-light` なら気づく
という根拠は無い）。

外した理由は**故障の出方が非対称**だから:

	設定する    予算ブロックは生き延びる。
	            機械やコンテナが死ぬと**静かに**止まる（誰も言わない）
	設定しない  機械の死に影響されない。
	            予算ブロックで止まるが、**全 PR が赤になるので騒がしい**

**静かに壊れる方を避ける。** 鳴らない警報より鳴る警報を採るのが、この repo が
一貫して採ってきた判断である（`heartbeat.yml` の冒頭も同じことを言っている
——「箱が落ちれば監視も一緒に黙る」）。

採らなかった代案と理由:

	GitHub ホストと自前の 2 本に分ける   「仕事を分けろ」に沿うが、ブロック中は
	                                     片方が steps=0 で赤くなり、本物の赤と
	                                     区別できない警報が増える
	continue-on-error を付ける           常に緑になる。論外

### ★ 重い方を自分の機械に寄せると、上限に当たる（2026-11-10 実測）

**`CI_RUNNER` と `CI_RUNNER_SLOW` は、同日に設定して同日に外した。**
予算ブロック中は有効だったが、復旧後は実害になった。

`Mutation Harness` の 1 ステップ（`Alert rules fire on the regressions they
were written for`、`timeout-minutes: 10`）の所要:

	10:40:13 → 10:44:50   4 分 37 秒   success
	12:33:06 → 12:40:32   7 分 26 秒   success
	12:49:08 → 12:59:24  10 分 16 秒   **時間切れ**

**2 時間半で 4 分半から上限超えまで伸びた。** 内容は変わっていない。この
ランナーを動かしている機械で、同時に docker が 32 本と `go test` が走って
いたからである（[[feedback_local_docker_starves_selfhosted_ci]] の型）。

そのうえ **`queued` に入ったジョブは作成時に解決した `runs-on` を保持する**
ので、変数を消しても待ち行列からは外れない。走行中の run は再実行も受け
付けない（`This workflow is already running`）。**走り切るのを待ってから
流し直す**必要がある。

`timeout-minutes` を上げるのは誤り（CLAUDE.md「上限を上げるな・仕事を
分けろ」）。**重いジョブは GitHub ホストに置く。**

	残す    CI_RUNNER_LIGHT  45 秒〜2 分の軽いジョブだけ。
	        heartbeat と scheduled-gates がブロック中も生き残る
	外す    CI_RUNNER / CI_RUNNER_SLOW  重いジョブを 1 台に寄せると詰まる。
	        次にブロックが来たら、そのとき立て直す

### ★ 外すかどうかを決めるときに知っておくこと

**`heartbeat` と `scheduled-gates` の可用性が、GitHub ホストから
`deploy/ci-runner/compose.yml` を動かしている機械に移った。**

	変更前  GitHub ホスト（こちらの設備に依存しない）
	変更後  ランナーを動かしている PC の Docker コンテナ

**その機械が落ちている・スリープしている・Docker を止めている間、毎時の
ハートビートは走らない。** 検証 EC2 が黙っても気づけない。これは
`heartbeat.yml` の冒頭が書いている「監視が監視対象と一緒に黙る」とは別の形
だが、**可用性の前提が弱くなっていること自体は同じ**である。

外す判断は、次のどちらを重く見るかで決まる:

- **残す**: 次の予算ブロックでも見張りが生き、Actions の分を使わない
- **外す**: 見張りが手元の機械に依存しなくなる。ただしブロック中は黙る

どちらにするにせよ、**変えたらこの節を書き換えること。**

## 何が走り、何が走らないか

`vars.CI_RUNNER` を設定すると、次のジョブがセルフホストに来る。**★印の軽いジョブ**は
`vars.CI_RUNNER_LIGHT` があれば軽量ランナー（`runner-light`、768m、ラベル `edr-selfhosted-light`）が受け持つ。
1 台だと数十秒のジョブが十数分の Go テストの後ろに並び、毎時の Heartbeat が役を果たさなかった
（2026-10-22 実測: キュー 29 本、Targeted 平均 7 分・最大 14 分、軽いジョブは 45 秒〜2 分）。

| ワークフロー | ジョブ | 中身 |
|---|---|---|
| `merge-gate.yml` | Cross-PR consistency | migration 番号・負債台帳 ID の一意性 |
| `merge-gate.yml` | ★Open PR collision radar | **開いている PR 全部**の migration 番号を main と PR 同士で突き合わせ |
| `workflow-lint.yml` | ★Workflow files are loadable | ワークフローの静的検査 |
| `docs-gate.yml` | Debt Ledger Consistency | 負債台帳の整合性 |
| `heartbeat.yml` | ★検証環境の応答 | 毎時、検証環境の `/health` を `curl`。**止まると検証環境の停止に誰も気づかない**（2026-10-22 追加） |
| `security.yml` | ★Gitleaks — Secret Scanning | 秘密情報の混入検査（ブロッキング）。Trivy / Semgrep は重いので GitHub ホストのまま（2026-10-22 追加）。★PR / push の**差分走査は 1〜2 分**で収まるが、範囲の無い起動（`workflow_dispatch` 等）の**全履歴走査は 20 分で時間切れ**になる（`blob:none` の中身を 1 つずつ取りに行くため。2026-10-22 実測）。全履歴は予算が戻ってから GitHub ホストで |
| `ci-selfhosted.yml` | Targeted checks | **PR が触った** Go パッケージの gofmt / vet / staticcheck / `go test -race`（DB あり。`handlers` と `store` は `scripts/go-test-split.sh` で前半・後半に分ける）、フロントの lint / tsc / mock guard / vitest、変異の目印 |
| `ci.yml` | ★Changed areas (`changes`) | 触った領域の判定。**下流 11 本が `needs: changes` なので、これが割り当てを得られないと全部 `skipped` になる** —— 退避の前提条件（2026-10-27 追加） |
| `ci.yml` | 検査が実際に走ったか (`ci-verdict`) | 割り当たらなかったジョブを名指しし、再実行してよいかを言う（2026-10-27 追加） |
| `shipped-binaries.yml` | 配布バイナリの鮮度とライセンス | 強制版 2 本を `scripts/release/build-forced.sh` で焼き、版・タグ・copyleft を測る（2026-12-15 から。それまでは `downloads/` の実体）。Go と eBPF の道具（clang・bpftool・BTF）が要るので**軽量側ではなく `CI_RUNNER`**（2026-10-27 追加） |
| `ci.yml` | ☆Mutation Harness | 変異ハーネス自身が戻ることの確認。**純 Python**（go test は回さない）。`vars.CI_RUNNER_SLOW` があれば `runner-slow`（768m、ラベル `edr-selfhosted-slow`）が受け持つ |

☆**長いが Go も DB も要らないジョブ**は `runner-slow` に出す。理由は下の実測。

**走らないもの**（`ci.yml` のうち上の 2 本を除く残り、`security.yml` の Trivy / Semgrep ほか）は
GitHub ホストのまま置いてあり、ブロック中は `steps=0` で赤くなる。**それは判定ではない。**
復旧したら `gh run rerun` で流し直す。
`ci-selfhosted.yml` のまとめにも毎回「走らなかったもの」を名指しで出す。

**`windows-latest` が要るもの（`Windows platform tests`）は退避できない。**
セルフホストに Windows 機が無いので、ブロック中は空白のまま残る。変数では埋まらない。

### 作業ツリーは共有されている（`fetch-depth` の注意）

同じランナーの全ワークフローが `_work/<repo>/<repo>` を共有する。`ci-selfhosted.yml` は
浅く取る（既定の `fetch-depth: 1` ＋ `--depth=200`）ので、**後から `fetch-depth: 0` で
取るジョブは `--unshallow` を踏みうる**。リポジトリは 2.3 GB あるため、
`fetch-depth: 0` を使うジョブには `filter: blob:none` を付けること
（`changes`・`shipped-binaries` は付けてある）。
## checkout が成功するのに作業ツリーが空

> **2026-10-27 のこの事象は復旧済み**（08:34:15、案 0 のワークフローが 35 秒で）。
> この節は、次に起きたときの手順として残してある。**まず「直し方」の案 0。**

**2026-10-27、軽量ランナー `edr-ci-light` でこれが起きた。** `actions/checkout` が
27 秒かけて success を報告するのに、ジョブから見えるディスクにファイルが無い。
`.git` は無傷。

```
git ls-files -- '.github/workflows/*.yml'   → 25 本    （index には在る）
glob.glob('.github/workflows/*.yml')        → 0 本     （ディスクには無い）
```

同一プロセス・同一 cwd での対比。git が index を読めている＝cwd は正しいリポジトリ。

### 原因（実測で確定、2026-10-27 07:56Z）

**`sparse-checkout` が index に残した `skip-worktree` ビット。** 置いた床が
job 122072163130（PR #1642 の Gitleaks）でこう報告した:

```
git は 4650 本を挙げますが、うち 4436 本がディスクにありません（skip-worktree=4436 本）
```

**欠けた本数と `skip-worktree` の本数が完全に一致する。** 残った 214 本
（4650 − 4436）は、`ci.yml` の 1 ジョブに一度付けた `sparse-checkout: scripts`
（非 cone）が残す本数と一致する —— つまり**あのパターンが選んだ木が、そのまま
index に凍結されている**。

正確には「空」ではなく **`scripts/` の 214 本だけが在る木**。`.gitleaks.toml` や
`.github/workflows/*.yml` は `scripts` に当たらないので消えている。最初の観測で
「0 本」と見えたのは、数えた対象がどちらも `scripts/` の外だったため。

#### なぜ `actions/checkout` では直らないのか（実測、git 2.43）

**効いているのは 2 つのことで、どちらも測ってある。**

**(1) `git checkout --force` は `skip-worktree` が立っているパスを展開しない。**
だからビットが残っている限り、checkout が何度 success を返しても木は欠けたまま。

**(2) ビットは `disable` で落ちる。落ちたあとに、checkout 自身が戻している。**
4 ファイルの木で再現した順番:

```
壊れた木                                  missing=4  skip-worktree=4
git sparse-checkout disable               missing=0  skip-worktree=0  ← 直る
git config --local --unset-all extensions.worktreeConfig
git checkout --force HEAD                 missing=4  skip-worktree=4  ← 戻る
```

`disable` は `core.sparseCheckout=true` を `.git/config` に残したまま、**生きている
値を `.git/config.worktree`（sparse 無効）側へ移す**。`actions/checkout` は続けて
`extensions.worktreeConfig` を unset するので、**git は `.git/config.worktree` を
読まなくなり、`.git/config` に残った `true` と `.git/info/sparse-checkout` の
パターンが生き返る。** 以後どの checkout も木を狭め直す。

**これが「枝を問わず、何回 rerun しても同じ赤が出続けた」理由。** 壊れた状態が
残っているのではなく、**毎回の checkout が作り直している。**

##### ★ (2) が成立する条件 —— `core.sparseCheckout` が `.git/config` 側にあること

**この順番を再現したいときは、壊し方を間違えないこと。** `git sparse-checkout set`
で掛けた sparse は、値を `.git/config.worktree` に書く。その経路では
`extensions.worktreeConfig` を unset しても `.git/config` に `true` が無いので、
**生き返るものが無く、戻らない**（自己治癒する）。実測:

| sparse の掛け方 | `disable` → unset → `checkout --force` |
|---|---|
| `git sparse-checkout init/set`（値は `.git/config.worktree`） | missing 4→0→**0**　戻らない |
| **`git config core.sparseCheckout true`（値は `.git/config`）** | missing 4→0→**4**　**戻る** |

**`actions/checkout` は下の行を使う。** job 122027975522（2026-10-27T05:29:20Z、
`sparse-checkout: scripts` を付けた回）のログに残っている:

```
##[group]Setting up sparse checkout
[command]/usr/bin/git config core.sparseCheckout true
[command]/usr/bin/git rev-parse --git-path info/sparse-checkout
.git/info/sparse-checkout
```

`git sparse-checkout set` ではなく `git config core.sparseCheckout true` ——
**`--worktree` が付かないので `.git/config` に入る。** だから実機は上の表の下の行で、
(2) が成立する。**手元で `git sparse-checkout set` を使って再現しようとすると
再現しないので、この文書が間違っていると読まないこと。**

##### ついでに: `Updating files: N/N` は木の大きさではない

同じログで、狭められた checkout が

```
Updating files: 100% (4442/4442), done.
```

と出している。**ディスクに置いた本数ではなく、index を処理した本数。** この行を
「全部取れている」と読んで「sparse は効いていない」と誤判定した回がある
（2026-10-27、原因の特定が 1 周遅れた）。木の大きさは `git ls-files` と
ディスクを突き合わせて測ること —— それが床のやっていること。

★**帰結として、指定（`core.sparseCheckout` とパターンファイル）を消さない直し方は
1 ジョブしか持たない。** 下の「直し方」の節を参照。

### どう見えるか（これが厄介な理由）

| ジョブ | 出た症状 | 読み違え |
|---|---|---|
| `Gitleaks — Secret Scanning` | `open .gitleaks.toml: no such file or directory` | **「秘密が見つかった」ではない。走査せずに落ちている。**「秘密なし」とも「異常なし」とも読めない |
| `Workflow files are loadable` | 0 本を走査して「すべて読み込み可能です」で**緑** | ジョブ自体は後続ステップで落ちたので偽の緑は外に出ていないが、原因の特定を大きく遅らせた |
| `Open PR collision radar` | `python3 scripts/…` が開けず終了コード 2 | 2 は radar の「判定できない」と同じ番号なので**緑にはならない**。ただしログは `can't open file` の 1 行だけで、理由は読めない |

**どのジョブも「走っていない」のに、その事実を名乗らなかった。** 2026-10-27 の
対策で、checkout する 3 ジョブに床を置いた（`security.yml` / `merge-gate.yml`、
`workflow-lint.yml` は #1632）。床は**ワークフローの YAML に直書きしてある** ——
判定を `scripts/` に置くと、守りたい障害のときに判定自身がディスクから消えている
（radar がまさにそうなった）。

### 枝のせいではない

当初「特定の PR の枝だけで起きている」と見えたが、**ランナー側**だった。
実測 (2026-10-27):

| 時刻 | 枝 | 結果 |
|---|---|---|
| 06:52 | `ci/selfhost-checks-actually-ran` (#1632) | 空ツリー |
| 06:52 | `claude/gracious-darwin-27si9c` (#1637) | 空ツリー |
| **06:59** | **`main` への push** | **空ツリー** |
| 07:14 | `fix/patch-automation-shape` (#1566) | 空ツリー |

`main` で再現したら、枝の内容は原因ではない。

### 診断（ランナーの中で実行）

```bash
docker compose -p edr-ci -f deploy/ci-runner/compose.yml exec runner-light bash
cd /home/runner/actions-runner/_work/edr-platform/edr-platform

ls .github/workflows | wc -l       # 期待 25。0 なら症状が出ている
git ls-files | wc -l               # 期待 約 4650

# ★ これが決め手。skip-worktree が立っている本数
git ls-files -v | awk '$1 == "S"' | wc -l

git config --list --show-origin | grep -iE 'sparse|worktreeConfig'
cat .git/info/sparse-checkout 2>/dev/null
cat .git/config.worktree 2>/dev/null
```

**`skip-worktree` が欠けた本数と一致すれば、2026-10-27 と同じ残りビット**
（→ 下の案 0）。**0 なら別の原因**で、ディスクの実体がなぜ消えたかを
別途追う（`work-light` ボリュームの容量・マウントが怪しい）。

床を入れたので、**この 2 つの本数はジョブのログに出る**。ランナーに入らずに
切り分けられる —— 2026-10-27 の原因確定は、実際にランナーへ入らずにこの
出力だけで付いた。

### 直し方

#### 案 0: `Runner Worktree Repair` を回す（**まずこれ。ランナーに入らない**）

Actions から `.github/workflows/runner-worktree-repair.yml` を `workflow_dispatch`
で回す（`runner` でラベルを選べるので、重い方のランナーにも使える）。

**壊れているのはランナー自身の `_work` の中なので、そのランナーに来たジョブが
自分で直せる。** `actions/checkout` を置かないことが条件で、そうすれば壊れた木の
上でも動く（`ci.yml` の ci-verdict と同じ形）。測る → 指定とパターンファイルごと
消して展開する → **測り直してから**判定する、の 3 ステップ。健全な木では
「直すものが無い」と言って何もしない（冪等）。

**実績 (2026-10-27 08:33:40〜08:34:15、job 122087431635)**:

```
欠け 4441 → 0      skip-worktree 4441 → 0      sparse の指定: なし
追跡 4655 本すべてがディスクに在る
```

**所要 35 秒。誰もランナーに入っていない。** そのあと同じランナーで、別の枝の
`Workflow Lint` / `Gitleaks` が **3 回連続で両方緑**（08:34:39・08:36:33・08:49:49）。
24 秒後の最初の checkout で戻っていないので、耐久性もここで確認できている。

下の案 1〜4 は、Actions が止まっていてワークフローを回せないときの手動の経路。

---

★**案 1〜3 はランナーのコンテナの中で実行する。** ホスト側のクローン
（`project_claude/edr-platform` や `.claude/worktrees/*`）で叩いても意味が無い ——
壊れているのはコンテナの中の `_work` だけで、ホストの木は無関係。まず入る:

```bash
docker compose -p edr-ci -f deploy/ci-runner/compose.yml exec runner-light bash
```

★**Git Bash (MINGW64) から `exec ... bash -lc '…'` で絶対パスを渡さないこと。**
MSYS が `/home/runner/…` を Windows のパスに書き換える。上のように**対話で入って
から**打つか、どうしても 1 行で渡すなら `MSYS_NO_PATHCONV=1` を前置する。

```bash
# ここから下はコンテナの中
cd /home/runner/actions-runner/_work/edr-platform/edr-platform

# ★★ 案 1〜3 は、これだけでは直りません（下の警告を読むこと）★★

# 案 1: 素直に解除
git sparse-checkout disable
git ls-files -v | awk '$1 == "S"' | wc -l   # 0 になったか
ls .github/workflows | wc -l                # 25 に戻ったか

# 案 2: worktree config を一度戻してから解除（案 1 が効かないとき）
git config extensions.worktreeConfig true
git sparse-checkout disable
git config --unset extensions.worktreeConfig

# 案 3: ビットを直接落とす
git ls-files -z | xargs -0 git update-index --no-skip-worktree
git reset --hard HEAD

# ★ 案 1〜3 のどれを使っても、**最後にこれを足すこと。**
#   指定を消さないと、次の checkout が同じ木を作り直します（「原因」節）。
git config --local --unset-all core.sparseCheckout
git config --local --unset-all extensions.worktreeConfig
rm -f .git/info/sparse-checkout .git/config.worktree
git ls-files -z | xargs -0 git update-index --no-skip-worktree
git reset --hard HEAD

# 案 4: 作業ディレクトリごと捨てる（確実。clone 1 回分の費用）
#   ★ホスト側で実行する（コンテナの外）
#   ★`stop` では消せない。コンテナを**削除**すること（下記）
docker compose -p edr-ci -f deploy/ci-runner/compose.yml rm -sf runner-light
docker volume rm edr-ci_work-light
docker compose -p edr-ci -f deploy/ci-runner/compose.yml up -d runner-light
```

★★ **案 1〜3 は、それだけでは 1 ジョブしか持たない。** ★★

`git sparse-checkout disable`（案 1・2）もビットの直接落とし（案 3）も、
`core.sparseCheckout=true` と `.git/info/sparse-checkout` を**残す**。
次の `actions/checkout` が `extensions.worktreeConfig` を unset した瞬間に
それが生き返り、**木が狭め直される**（「原因」節の実測）。

```
案 1 だけ → 直後 missing=0 → 次のジョブの checkout で missing=4 に戻る
```

**いちばん厄介なのは、確認が通ってしまうこと。** 上の 2 行
（`git ls-files -v | awk … | wc -l` → 0、`ls .github/workflows | wc -l` → 25）は
**どちらも「直った」を返す**。手で直して確かめた人は直ったと読み、次の CI で
赤に戻る。だから各案の末尾に、指定を消す 5 行を足してある。

**案 4 は確実。** 指定ごと消えるから。登録情報は `state-light` ボリュームなので、
作業ツリーを捨ててもランナーの登録は残る。`work-light` は作業ツリー専用。

★**`docker compose stop` だけでは `docker volume rm` は通らない。**

```
Error response from daemon: remove edr-ci_work-light: volume is in use - [1e9215e4…]
```

docker は**停止中のコンテナが参照しているボリュームも拒否する**ので、`stop` では
足りない。`rm -sf`（停止してからコンテナを削除）が要る。2026-10-27 に実際に
これで詰まった。消せないときは、誰が掴んでいるか名前で確かめられる:

```bash
docker ps -a --filter volume=edr-ci_work-light --format '{{.ID}} {{.Names}} {{.State}}'
```

**壊れた検査の再実行だけでは直らない。** 毎回の checkout が木を作り直すので
（「原因」節）、`Workflow Lint` や `Gitleaks` を何回 rerun しても同じ赤が出る。
実測: 2026-10-27 07:48Z に `main` の `Workflow Lint` が再実行されたが、
同じ壊れた木のまま落ちている。

**ただし「ランナーの中に入るまで直らない」ではない。** 案 0 のワークフローは
そのランナーに来たジョブとして指定ごと消すので、**実際に 35 秒で直っている**
（08:34:15 の実績）。直すジョブは checkout しないので、壊れた木の上でも動く。

### 直ったことの確かめ方

**案 0 なら、ジョブ自身が測り直して判定する**ので、success がそのまま証拠になる
（指定が残っていれば「次の checkout で狭め直されます」で落ちる）。

★ただし **success を読むときに、ログの 1 行目のランナー名を見ること。**
`vars.CI_RUNNER_LIGHT` と `vars.CI_RUNNER` がどちらも空だと `runs-on` は
`ubuntu-latest` に落ちる。そこには直す木が無いので、**直したいセルフホストの木が
壊れたままでも緑になりうる**。ジョブは GitHub ホストだと分かれば（`RUNNER_ENVIRONMENT`）
落とすようにしてあるが、ラベルの付け替えなどで**別のセルフホスト**に着いた場合は
判別できない —— そのときは「git のリポジトリがありません」の警告が出る。

手で直した場合は、任意の PR で `Workflow Lint` と `Gitleaks — Secret Scanning` を
再実行し、**両方**緑になれば復旧。片方だけを見ないこと。床があるので、直って
いなければ欠けたファイルを名指しして落ちる。

★**1 回の緑では、指定が残っていないことまでは言えない。** 案 1〜3 を手で使った
ときは、**別のジョブがもう 1 回 checkout したあと**を見ること（2026-10-27 の
復旧確認は、3 枝・3 回連続の緑で取った）。手元で確かめるならこの 2 つが 0 と
「なし」であること:

```bash
git config --list --local | awk 'tolower($0) ~ /sparse/' | wc -l   # 0
ls .git/info/sparse-checkout                                        # 無いこと
```

### 再発させない

**セルフホストのランナーでは `sparse-checkout` を使わない。** 作業ディレクトリを
実行をまたいで使い回すので、狭めた木が**次にその木を使う別のワークフロー**に
残る。壊れるのは指定した本人ではなく他人で、しかも `actions/checkout` は
success を報告する。得るものは秒の単位（4,650 ファイル、checkout は 9〜27 秒）で、
**狭める利得より他人の木を壊す害のほうが大きい。**

`workflow-lint.yml` がワークフロー内の `sparse-checkout:` を**落とす**ので、
綴りで入れ直されることはない。判定スクリプトだけが欲しいジョブは、checkout せず
contents API で `$RUNNER_TEMP` に取る形がある（`ci.yml` の ci-verdict）。

## 重いランナーが詰まるとき —— どのジョブを動かすかは実測で決める

**2026-10-27、重いランナー `edr-selfhosted` に 58 本が並び、最長 230 分待ちになった。**

### 故障ではない

ランナーは生きていて、**速い**。詰まっているのは待ち行列だけ。

| 測った値 | |
|---|---|
| キュー | 58 本（5 種類がほぼ均等に 11〜12 本ずつ ＝ 約 12 PR イベント分） |
| 最長の待ち | 230 分 |
| 最後の完走 | 15:46:41（`edr-ci-6d3f22155cfa`） |
| **実行時間の中央値** | **約 41 秒** |
| 待ち時間 | 6,669〜21,097 秒（1.9〜5.9 時間） |

**40 秒のジョブが数時間待っている。** 速い機械を用意する話ではない。

### 1 PR イベントあたりの作業量（これが分母）

| ジョブ | 実行時間 | 要るもの |
|---|---|---|
| Cross-PR consistency | 35 秒 | Go |
| Debt Ledger Consistency | 42 秒 | Go |
| The sync did not drop anything | （未実測） | Python のみ |
| **Mutation Harness** | **665 秒** | **Python のみ** |
| Targeted checks | 39〜1034 秒（変更パッケージ次第） | Go ＋ DB |

合計 **781〜1776 秒（13〜30 分）/ イベント** → **1 台で 2.0〜4.6 イベント/時**。
実際の到着は 14 時台に 32 本（6.4 イベント相当）。**到着が処理能力を超えているので、
キューは減りも爆発もせず数時間ぶんで定常化する。**

### ★ 短いジョブを動かしても解けない

最初は「短いものを軽量ランナーへ移すのが一番安い」と考えたが、**合計してみると
Cross-PR consistency と Debt Ledger は 2 本で 77 秒 ＝ 全体の 4.3〜9.9% しかない。**
動かしても滞留は解けない。しかも**この 2 本は Go を使い、軽量ランナーには
`gocache` / `gopath` / `toolcache` のボリュームが無い** ——
移すと `setup-go` の取得が毎回走り（初回 8 分）、768m で `go test` を回すことになる。
**移してはいけない。**

**効くのは `Mutation Harness`（665 秒）だけ。** しかも純 Python で Go も DB も
要らないので、`runner-slow`（768m）に出せる。重いランナーの per-event は
**116〜1111 秒**に下がる。

### なぜ「重いランナーを 2 台」にしないか

`runner` は 3g で、ホストは 7.8GB。現状の合計は

	runner 3g ＋ runner-light 768m ＋ postgres 1g ＋ nats 256m ＝ 5.0GB

もう 1 台 3g を置くと 8.0GB で**足りない**。768m の `runner-slow` なら 5.8GB で収まる。

### 次に詰まったら

**ジョブ名ごとの実行時間を合計してから動かすこと。** 中央値や平均ではなく
**per-event の合計**を見る（本数の多い短いジョブに目を奪われる）。測り方:

```bash
gh api "repos/:owner/:repo/actions/runs/<ID>/jobs" \
  --jq '.jobs[]|select((.labels[0]//"")=="edr-selfhosted")
        | [((.completed_at|fromdate)-(.started_at|fromdate)), .name] | @tsv'
```

★**`started_at` がキュー時刻のままのジョブが混ざる**（dequeue されていないもの）。
`started_at > created_at` で絞らないと、待ち時間を実行時間として数えてしまう
（2026-10-27、これで「平均 15.7 分」と誤って測った。実際は 3.1 分）。

## 権限の考え方

- **docker socket はマウントしない。** `services:` を使うジョブはここでは回さず、
  Postgres/NATS は compose で常駐させ、ジョブごとに DB を作って消す
- Postgres / NATS はホストにポートを公開しない（`internal: true` のネットワークだけ）
- ランナーは非 root（uid 1001）、`mem_limit: 3g` / `cpus: 4`。上限を超えたら
  **Docker Desktop ではなくジョブが**死ぬ（以前、上限無しで `go build ./...` がエンジンごと落とした）
- ジョブの `GITHUB_TOKEN` は各ワークフローの `permissions:`（いずれも `contents: read`、
  radar だけ `pull-requests: read`）
- `pull_request_target` のワークフロー（`sync-guard.yml`）も、2026-10-26 の #1622 で
  対象になっている（この行は 10-22 時点の記述で、**4 日後の変更に追いついていなかった**）。
  **PR のコードは実行しない作りなので成立している** —— base 側だけを
  `persist-credentials: false` で checkout し、PR head は tarball で取って**展開しない**、
  `permissions: contents: read`。★ただし**攻撃者が中身を決められる tarball を、
  使い捨てでない機械の上で base のトークンを持ったまま解析する**ことは残る。
  GitHub ホストでも同じ解析をするが、あちらは使い捨て。許容するかは運用判断で、
  戻すなら `sync-guard.yml` の `runs-on` を `ubuntu-latest` に固定する
- private リポジトリなので fork PR からの任意コード実行の心配は無いが、**このランナーは
  PR のコードを実行する**。同じ PC の他のコンテナ（`host.docker.internal` 経由のサービス）には届く

## 立て方

登録トークンは 1 時間で失効し、登録にしか使えない。**表示しない**（変数に入れて渡すだけ）。

```bash
export RUNNER_TOKEN="$(gh api -X POST repos/kizashi-labs/kizashi/actions/runners/registration-token --jq .token)"
docker compose -p edr-ci -f deploy/ci-runner/compose.yml up -d --build
unset RUNNER_TOKEN
```

登録情報は `state` ボリュームに残るので、2 回目以降の `up -d` にトークンは要らない。
登録後に `docker inspect` の Env に失効済みのトークンが残るので、気になるなら
`RUNNER_TOKEN` 無しで `up -d --force-recreate runner` し直す。

### ★ 2 週間以上止めたら、トークンを渡して上げ直す

**GitHub は 14 日以上オフラインのセルフホストランナーの登録を自動で消す。** `state`
ボリュームの `.runner` は残るので、そのまま上げると**消えた ID で繋ぎに行って失敗する。**
PC を長く止めたとき、そして profile で常駐させない `runner-ebpf` は撤収のたびに起きる。

`entrypoint.sh` は、**登録済みでも `RUNNER_TOKEN` が渡されたら登録し直す**（2026-11-22 から）。
上げるときにトークンを渡せばよい:

```bash
export RUNNER_TOKEN="$(gh api -X POST repos/kizashi-labs/kizashi/actions/runners/registration-token --jq .token)"
docker compose -p edr-ci -f deploy/ci-runner/compose.yml up -d --force-recreate <サービス>
unset RUNNER_TOKEN
```

**登録し直しに失敗したら、元の登録情報に戻して起動を続ける。** Env に失効済みの
トークンが残ったままコンテナが再起動する（PC の再起動）たびに止まると、有効な登録を
持つランナーまで起動しなくなるため。その場合はログに「登録し直しに失敗しました」と出る。

**実測 (2026-11-22)**: 10/28 に撤収した `runner-ebpf` の `state` は agentId 25 を指していたが、
GitHub の一覧は 22/23/24 だけだった。それまでの `entrypoint.sh` は `.runner` があると
登録を飛ばしたので、**README の手順どおりトークンを渡しても使われなかった。**
どこに登録が残っているかは `gh api repos/kizashi-labs/kizashi/actions/runners` で見る。

### ★ ランナーを 1 台**足す**ときも、その 1 台にはトークンが要る

**「2 回目以降は要らない」はボリュームごとの話。** 新しいサービスには新しい
`state-*` ボリュームが作られ、そこに `.runner` が無いので**登録が必要**。

実測 (2026-10-28、`runner-slow` を足したとき): `RUNNER_TOKEN` 無しで
`up -d --build` し、`Volume edr-ci_state-slow Created` と
`Container edr-ci-runner-slow-1 Started` が出た。**それでも登録はされていない。**
`entrypoint.sh` は

```bash
if [ ! -e .runner ]; then
  if [ -z "${RUNNER_TOKEN:-}" ]; then
    echo "未登録です。…" >&2
    exit 1
```

で終了し、`restart: unless-stopped` が再起動を繰り返す。足した 1 台だけに渡す:

```bash
export RUNNER_TOKEN="$(gh api -X POST repos/kizashi-labs/kizashi/actions/runners/registration-token --jq .token)"
docker compose -p edr-ci -f deploy/ci-runner/compose.yml up -d --force-recreate runner-slow
unset RUNNER_TOKEN
```

#### ★★ `docker ps` の `Up` は登録の証拠にならない

**再起動を繰り返しているコンテナも `Up 3 seconds` と出る。** 実測で、登録に失敗した
`runner-slow` が `Up 3 seconds` を返していた —— 起動直後と区別が付かない。
`docker logs --tail 5` も、起動から数秒では**空で返る**（+7 秒で空だった）。
**`Up` も空のログも、どちらも「登録できた」を意味しない。**

### 足したランナーが仕事を取れるかを測る

ラベルを名指しして `Runner Worktree Repair` を回すのがいちばん安い。**`apply: false`
なら測るだけで何も変えない。**

```
Actions → Runner Worktree Repair → Run workflow
  runner: edr-selfhosted-slow     ← 足したランナーのラベル
  apply:  false
```

- **そのランナーに割り当たって完走すれば、登録できていて仕事を取れている**
- `queued` のまま動かなければ、登録できていない（上のトークンの受け渡しを見直す）

新しい `_work` は空なので「git のリポジトリがありません（使い捨てのランナーか、
初回）。直すものはありません」で緑になる。**これが正常。**

実測 (2026-10-28): `結論=success / labels=[edr-selfhosted-slow] /
runner=edr-ci-slow / 24 秒`。これで登録を確認した。

### 一覧で確認する

```bash
gh api repos/kizashi-labs/kizashi/actions/runners --jq '.runners[] | [.name, .status, (.labels|map(.name)|join(","))] | @tsv'
```

★ クラウドのセッションからはこのパスがプロキシに拒否される（`actions/runners` も
`actions/variables` も 403）。**その場合は上の `Runner Worktree Repair` で測る**
——ジョブの割り当ては Actions の API から読めるので、ランナーの生死は分かる。

## ★★ ランナーの版には期限がある（切れると 3 台とも止まる）

**GitHub は古い版のランナーにジョブを渡さなくなる。** ここは `--disableupdate`
で登録していて（`entrypoint.sh`）、版は `Dockerfile` に固定してあるので、
**誰かが上げるまで上がらない。** 予算ブロック中は PR を判定できるのがこの 3 台
だけなので、期限を過ぎると CI の判定が無くなる。

### 気づき方: CI の注釈の「Runner Version」を見る

期限が近づくと、このランナーで走った**すべてのジョブに警告の注釈が付く**。
**ジョブの結論は success のまま**なので、赤を見ているだけでは気づけない。

	Runner Version 2.337.0 will no longer be able to run jobs on December 25, 2026, please update your runner version.

**実測 (2026-12-22)**: 遅くとも 12-18 からこの警告が出ていたが、気づいたのは
期限の 3 日前だった。**月に 1 度と、ランナーを触るときに**これを流す
（何も出なければ警告は無い。**エラーが出たら「警告なし」とは読まない**）:

```bash
R=repos/kizashi-labs/kizashi
gh api $R/actions/runners --jq '.runners[] | [.name, .status, .version] | @tsv'   # いまの版
gh api repos/actions/runner/releases/latest --jq '.tag_name, .published_at'        # 最新の版
run=$(gh run list --workflow heartbeat.yml --status completed --limit 1 --json databaseId --jq '.[0].databaseId')
for j in $(gh api "$R/actions/runs/$run/jobs" --jq '.jobs[].id'); do
  gh api "$R/check-runs/$j/annotations" --jq '.[] | select(.message | test("Runner Version")) | .message'
done
```

### 上げ方（1. PR）

1. いまの版から目標の版までの**全リリースノート**を読む
   （<https://github.com/actions/runner/releases>）。見るのは同梱 Node の削除と、
   登録・待ち受けの変更
2. `Dockerfile` の `RUNNER_VERSION` と `RUNNER_SHA256` を上げる。sha256 は
   リリースの記載と、**落とした tarball を自分で測った値**の両方で合わせる
3. **別のタグで**試しに焼く。`compose build` は稼働中のイメージのタグ
   （`edr-ci-runner` ほか）を付け替えるので、ここでは使わない

```bash
docker build -t ci-runner-trial:<版> deploy/ci-runner
docker run --rm --network none --entrypoint ./bin/Runner.Listener ci-runner-trial:<版> --version
```

### 上げ方（2. マージ後の入れ替え。1 台ずつ）

**main を取り込んだ作業ツリーから流す。** 順番は `runner-light` → `runner-slow` →
`runner`（すぐ終わるジョブで確かめられるものから）。登録トークンは要らない
（登録は `state*` ボリュームに残る）。**`--no-deps` を落とさない**
（`postgres` / `nats` まで作り直しうる）。

```bash
R=repos/kizashi-labs/kizashi
S=runner-light;  L=edr-selfhosted-light       # 次は S=runner-slow; L=edr-selfhosted-slow / S=runner; L=edr-selfhosted

# 0) 戻せるように、いま動いているイメージへ名前を付ける（最初に 1 回。3 台とも同じ物なら 1 つでよい）
docker tag "$(docker inspect --format '{{.Image}}' edr-ci-$S-1)" ci-runner-rollback:<いまの版>

# 1) 焼く。この時点では稼働中のコンテナは変わらない
docker compose -p edr-ci -f deploy/ci-runner/compose.yml build $S

# 2) 走行中のジョブが無いこと（busy=false）を見て、すぐ入れ替える。true なら終わるのを待つ
gh api $R/actions/runners --jq '.runners[] | [.name, .status, .busy, .version] | @tsv'
docker compose -p edr-ci -f deploy/ci-runner/compose.yml up -d --no-deps --no-build $S

# 3) その 1 台が online・新しい版になったこと
docker logs --tail 5 edr-ci-$S-1               # "Listening for Jobs"
gh api $R/actions/runners --jq '.runners[] | [.name, .status, .busy, .version] | @tsv'

# 4) その 1 台でジョブが 1 本通ること（apply=false は測るだけ）。緑を見てから次の S へ
gh workflow run runner-worktree-repair.yml -f runner=$L -f apply=false
gh run list --workflow runner-worktree-repair.yml --limit 1
```

2) の確認と入れ替えのあいだにジョブが入ると、そのジョブは落ちる。落ちたら再実行する。

★**入れ替え直後の 2〜4 分は offline になる。失敗ではないので、戻さずに待つ。**
前のコンテナの接続が GitHub 側に残っているあいだ、ログにこれが繰り返し出る:

	A session for this runner already exists.
	Runner connect error: Error: Conflict. Retrying until reconnected.

ランナーが自分で繋ぎ直し、`Runner reconnected.` → `Listening for Jobs` と出れば
online になる。それまで 3) の一覧は **`offline` と前の版**を返すので、
「上がっていない」と読まない。トークンを渡した登録し直しも要らない。

**実測 (2026-12-22、2.337.0 → 2.339.1)**: 3 台とも自動で復帰した（再起動 0 回）。
入れ替え開始から `Listening for Jobs` まで light 3 分 00 秒、slow 2 分 25 秒、
runner 3 分 23 秒。**10 分たっても `Listening for Jobs` が出なければ、下の手順で戻す**
（10 分は実測の約 3 倍に置いた目安）。

#### ★ `runner` だけは、キャッシュを温めて Targeted checks を通すまでが入れ替え

**4) の確認用ジョブは Go をビルドしないので、`runner` の確認には足りない。**

イメージを焼き直すと、`apt` の gcc が新しくなることがある。すると Go のビルド
キャッシュ（`gocache` ボリューム）が効かなくなり、依存を 1 からコンパイルし直す。
`aws-sdk-go-v2/service/ec2` はそのとき大量のメモリを使い、他と並列だと上限の 3g を
超えて kill される。**落ちるとキャッシュに残らないので、再実行しても直らない。**

	github.com/aws/aws-sdk-go-v2/service/ec2: …/compile: signal: killed

いまは CI が自分で防ぐ。`ci-selfhosted.yml` の「ec2 ライブラリを先にコンパイルする」
段（`scripts/ci-warm-ec2.sh`）が、Go をビルドする前に並列数 1 で入れておく。だから
入れ替えのあとは、本物の CI を通せばよい:

```bash
# 5) 本物の CI を 1 本通す。緑を見て、初めて入れ替えが済んだことになる
gh workflow run ci-selfhosted.yml --ref main
```

- キャッシュが空だと、この段は通常用 434 秒・`-race` 用 387 秒かかる（2026-12-22 実測、
  CI と重ならない状態）。2 回目からは 4 秒と 1 秒
- 5) は変更パッケージが 0 件なので `-race` の段は飛ばされる。`-race` まで見るなら、
  `server` の Go を変えた直近の run を再実行する

**この段が赤で「kill されました」と出たら、** 走行中のジョブが無いこと（busy=false）を
見てから、手で同じものを流す。コンテナの 3g を分け合うので、CI と重ねない:

```bash
docker exec -i edr-ci-runner-1 bash -s <<'SH'
set -euo pipefail
cd ~/actions-runner/_work/edr-platform/edr-platform
export PATH="$HOME/toolcache/go/$(awk '$1=="go"{print $2}' server/go.mod)/x64/bin:$PATH" GOTOOLCHAIN=local
bash scripts/ci-warm-ec2.sh
bash scripts/ci-warm-ec2.sh race ./internal/cspm/awsscan
SH
```

- 効いたかは、**同じものをもう 1 度流すとすぐ終わる**ことで分かる
- `CGO_ENABLED`・`-tags`・`-trimpath` を足さない。CI と条件が変わると、別の
  キャッシュになって効かない
- 単独でも kill されるなら、下の手順で `runner` を戻す

**実測 (2026-12-22)**: gcc-13 が `13.3.0-6ubuntu2~24.04.1` から `~24.04.2` に変わり、
確認用ジョブは緑だったのに、続く Targeted checks が 4 本とも上の形で落ちた（同じ
コミットの入れ替え前の run は緑）。並列数 1・`GOGC=50` で流すと kill されずに終わった。
コンパイラの常駐メモリは、空のキャッシュで通常用 2,453MiB・`-race` 用 2,781MiB。**上限の 3g まで余裕は
少ない**ので、`GOGC=50` を外さず、他のジョブと重ねない。

**失敗したら、その 1 台だけ戻して、次へは進まない:**

```bash
docker tag ci-runner-rollback:<前の版> edr-ci-$S:latest
docker compose -p edr-ci -f deploy/ci-runner/compose.yml up -d --no-deps --no-build --force-recreate $S
```

★**戻せるのは前の版の期限まで。** 期限を過ぎた版へ戻してもジョブは来ない。
だから期限の当日ではなく、戻す余裕があるうちに入れ替える。

## 切り替えと戻し

```bash
gh variable set CI_RUNNER --body edr-selfhosted              # セルフホストへ
gh variable set CI_RUNNER_LIGHT --body edr-selfhosted-light  # ★の軽いジョブを軽量ランナーへ
gh variable set CI_RUNNER_SLOW --body edr-selfhosted-slow    # ☆の長い Python ジョブを runner-slow へ
gh variable delete CI_RUNNER_SLOW                            # GitHub ホストへ戻す（3 つとも消す）
gh variable delete CI_RUNNER_LIGHT
gh variable delete CI_RUNNER                                 # （ci-selfhosted.yml は skipped になる）
```

★★**変数を設定した瞬間に、道具の無い機械へ移るジョブがある。** `runs-on` は
`${{ vars.CI_RUNNER_LIGHT || vars.CI_RUNNER || 'ubuntu-latest' }}` なので、
**ワークフローも Dockerfile も 1 行も変えずに行き先が変わる。** GitHub ホストが
最初から持っていたものは、ここには無い。

**実測 (2026-11-24〜29)**: `CI_RUNNER_LIGHT` を作った（11-24 09:16Z）あと、
`heartbeat.yml` の `notify-path` が **5 日間毎時赤**だった。

	deploy/scripts/ssm-run.sh: line 172: aws: command not found

最後の緑は 11-24 05:15Z で、**ランナーは GitHub ホスト**だった。後段の
「検知そのものが壊れていないか」は skipped。**赤は出ていたが、通知経路が
壊れているかどうかは 5 日間誰も測っていない**（「未実行は判定ではない」）。
`aws` は image に入れた（#1596 で Heartbeat を退避させた時点では変数が空で、
この穴は出ていなかった）。

★ 同じ型を次に出さないため、`scripts/selfhosted_jobs_have_their_tools.py` が
`Workflow Lint` で留める。**ジョブの `run:` に道具の名前が出てこない経路**
（`ssm-run.sh` → `aws`）も対応表で引き受ける。

★**既存の PR には、この変更を含む main をマージするか close/reopen するまで反映されない**
（`pull_request` はマージコミット上のワークフロー定義で走る。rerun は元の定義のまま）。
radar は main への push で**全 PR を**見るので、こちらは main に入った時点で効く。

## レーンが止まっていないか（印と検知）

**止まったレーンは、赤ではなく「何も起きない」として現れます。** 実測
2026-10-28: eBPF ビルドのために重いランナーを下の手順どおり止めたセッションが、
**撤収を実行しないまま消えました**。`edr-selfhosted` を要求する検査はどれも
実行できる先が無いまま 9 時間が過ぎ、待ち行列は 153 件に積み上がりました。
誰も気づかなかったのは、失敗していないからです —— run は queued のまま、
赤も緑も出しません。

**待っているだけの run は、いつまでも判定を出しません。** 実測 2026-10-29:
最古の待機は 37.6 時間でした（GitHub の文書には 24 時間を超えた run を破棄すると
ありますが、この repo では 37 時間待っている run が残っていました。**破棄される
かどうかに関わらず、判定は出ていません**）。「実行されていない緑/赤」と同じです。

### 印: 既定と違う構成で上げるときは書く

検証 EC2 の `.verify-in-progress` と同じ考えです。**既定（`runner` /
`runner-light` / `runner-slow`）と違う構成にする前に書き、戻したら消します。**

```bash
# 上げる前
echo "ebpf profile を上げ、runner を止めた 2026-10-28T06:50Z #1234"   > deploy/ci-runner/.lane-in-progress
# 戻したあと
rm deploy/ci-runner/.lane-in-progress
```

**見慣れない構成や、長く詰まった行列を見つけたら、まずこのファイルを見ること。**
あれば誰かが作業中なので、触らずに確認してください。

```bash
cat deploy/ci-runner/.lane-in-progress 2>/dev/null || echo なし
```

### 検知: 印を忘れても気づけるように

**人の規律に頼るものは忘れられます** —— 同じ日に 2 件目でした（1 件目は
sparse-checkout の残骸）。そこで毎時の `heartbeat.yml` に `lanes` ジョブを
置き、`scripts/check_stuck_lane.py` で待ち行列の齢を測っています。

- 既定の上限は **90 分**（`STUCK_LANE_LIMIT_MIN`）。重いレーンの job は中央値
  17 分かかるので、数本並べば 1 時間は正常に起こりえます。今回の事故は 9 時間でした
- **取得の失敗を 0 件と読み違えません。** 一覧が取れなければ「確かめられて
  いません」として落ちます（終了コード 2）
- 検知そのものの単体試験（`scripts/check_stuck_lane_test.py`）を同じジョブで
  回します。**確かめる道具が壊れていることが、いちばん高くつきます**

詰まりを見る側が詰まっては意味がないので、`lanes` は必ず軽量ランナーで走ります。

#### 「止まった」と「追いついていない」は別物

**行列の齢だけでは区別できません。** どちらも赤にしますが、**手当てが違います**。

> **健全に混んでいるレーンには、必ず 1 本 `in_progress` が居ます。止まった
> レーンには 0 本です。** 実行中の本数が、この 2 つを分ける唯一の目印です。

実測 2026-10-28:

| | 滞留 | 実行中 | 最古の滞留 | 手当て |
|---|---|---|---|---|
| 止まっていた 9 時間 | 103 本 | **0 本** | 29 時間 | **立て直す**（下記） |
| 立て直した直後 | 88 本 | **3 本** | 24 時間超 | ジョブを移す／台数 |

**立て直した直後も、行列の齢だけ見れば 24 時間を超えたままです。** ランナーは
生きて働いているので、そこで「止まっています」と報告してはいけません（main は
concurrency group を SHA ごとに分けて `cancel-in-progress: false` にしているので、
1 台で直列に消化する設計。**深い行列は正常状態でも起きます**）。

`lanes` は `gh run list --status in_progress` の本数を
`STUCK_LANE_IN_PROGRESS` で渡し、文面を分けます。★**取れなかったときは渡しません**
—— `0` は「止まっている」という断定なので、空を `0` と読むと動いている
ランナーを「止まっている」と報告します。

#### 立て直す

登録トークンは要りません（`.runner` は volume に残っています）:

```bash
docker compose -p edr-ci -f deploy/ci-runner/compose.yml up -d runner
docker logs --tail 5 edr-ci-runner-1      # "Listening for Jobs" を確認
```

**eBPF 用を上げたままなら、メモリが足りません**（下の「メモリの収支」）。
`runner-ebpf` を撤収してから上げること。

#### 止まり方を読む（exit 137）

```bash
docker inspect edr-ci-runner-1 \
  --format 'Exit={{.State.ExitCode}} OOM={{.State.OOMKilled}} Restarts={{.RestartCount}} Finished={{.State.FinishedAt}}'
```

2026-10-28 の実測は `Exit=137 OOM=false Restarts=0`、寿命 93 秒、ジョブは 0 本。
**これは上の手順 2（`stop runner`）の署名です**:

| 観測 | 意味 |
|---|---|
| `Exit=137` | 128+9 ＝ 外から SIGKILL。`stop` の SIGTERM が無視され 10 秒後に昇格 |
| `OOM=false` | **cgroup の OOM ではない。`mem_limit: 3g` には当たっていない** |
| `Restarts=0` | 意図的な停止なので `restart: unless-stopped` は立て直さない |
| ジョブ 0 本 | 取る前に死んだ。`go build` がメモリを食って死ぬ経路ではない |

**だからランナーの上限を上げても直りません。** `OOM=true` なら話が別で、
そのときは上限か同居を見ます。

### ★ 実使用量は `docker stats` で測る。宣言した上限ではない

**実測 (2026-10-28)**: この機械の Docker VM は `MemTotal` **7.24GB** で、
README が前提にしてきた「7.8GB」より**小さい**。さらに **CI スタック以外に
30 個のコンテナ**（別プロジェクト）が同じ VM に居ました。

	CI スタック（runner-ebpf / slow / light / postgres / nats）    1.09GB
	それ以外 30 個（citadel-* / pentest-* / kizashi-* / deploy-*） 1.59GB
	実使用の合計                                                   2.68GB / 7.24GB

**「メモリの収支」節の算数は常駐の宣言値で、同居している他プロジェクトを
数えていません。** 台数を見直すときは実際に読むこと:

```bash
docker info --format 'MemTotal {{.MemTotal}}'
docker stats --no-stream --format '{{.Name}}\t{{.MemUsage}}'
```

★**アイドル時の数字では判断できません。** `Targeted checks`（Go ＋ DB、中央値
17 分）が走っている間を捕まえる必要があります。5 秒おきに 10 分サンプリングして
コンテナごとの最大を取り、**合計ピーク ＋ 足す分 < `MemTotal` × 0.85** を見ること。

## eBPF のビルドを退避させる（`CI_RUNNER_EBPF`）

`agent-ebpf.yml`（LSM 強制版の `edr-agent-linux-amd64-ebpf` を焼いて `downloads/` へ
commit する）は `runs-on: ubuntu-24.04` なので、**予算ブロック中は回せない。**
実測 2026-10-28: dispatch が 2 回とも `runner_id 0`・`steps` 無し・2〜4 秒で死んだ。

退避できるようにしてあるが、**既定は変えていない。** `CI_RUNNER_EBPF` を設定する
までは 1 文字も挙動が変わらない。

**乗せる先は専用のサービス `runner-ebpf`（ラベル `edr-selfhosted-ebpf`）。**
既存の 3 台はどれも向きません（下の「既存のレーンに相乗りさせない」）。

```bash
# 1) ランナー image に eBPF の道具を入れる（これを忘れると全ビルドが落ちる）
docker compose -p edr-ci -f deploy/ci-runner/compose.yml up -d --build

# 2) 重いランナーを止める。7.8GB 機では同時に上げられない（下の「メモリの収支」）
docker compose -p edr-ci -f deploy/ci-runner/compose.yml stop runner

# 3) eBPF 用を上げる。**新しいサービスなので登録トークンが要る**
#    （「ランナーを 1 台足すときも、その 1 台にはトークンが要る」）
export RUNNER_TOKEN="$(gh api -X POST repos/kizashi-labs/kizashi/actions/runners/registration-token --jq .token)"
docker compose -p edr-ci -f deploy/ci-runner/compose.yml --profile ebpf up -d runner-ebpf
unset RUNNER_TOKEN

# 4) label を向ける
gh variable set CI_RUNNER_EBPF --body edr-selfhosted-ebpf
gh variable delete CI_RUNNER_EBPF    # GitHub ホストへ戻す

# 撤収（ビルドが済んだら）。★2 週間以上たって上げ直すときは 3) と同じくトークンを渡す
#   （GitHub が登録を消している。上の「2 週間以上止めたら」）
docker compose -p edr-ci -f deploy/ci-runner/compose.yml --profile ebpf stop runner-ebpf
docker compose -p edr-ci -f deploy/ci-runner/compose.yml start runner
```

`profiles: ["ebpf"]` を付けてあるので、**素の `up -d` では起動しません。**
上げるのは `--profile ebpf` を付けたときだけ。常駐させない理由は収支（下記）。

### ★ メモリの収支（profile で分けている理由）

ホストは 7.8GB。**常駐の合計は 5.75GB**:

	runner 3g ＋ runner-light 768m ＋ runner-slow 768m ＋ postgres 1g ＋ nats 256m

`runner-ebpf` は 2.5g（既定）なので、**常駐させると 8.25GB で足りません。**
だから profile で分け、上げている間は `runner`（3g）を止めます:

	5.75 − 3.0 ＋ 2.5 ＝ 5.25GB

**eBPF のビルドと重いレーンは、この機械では同時に使えません。** profile は、
その事実を運用の手順に落としたものです。このビルドは `workflow_dispatch` と
`agent/` / `proto/` を触る main の push だけなので、常駐させる必要もありません。

`server/internal/envcheck/ci_runner_memory_budget_test.go` が、**常駐の合計が
予算を超える**変更（たとえば `profiles:` を外す、もう 1 台 3g を常駐させる）を
落とします。この節の算数は prose だけでは守れません。

足りなければ環境変数で上げられます（`runner` を止めている分の余裕は 3g まで）:

```bash
EBPF_RUNNER_MEM=3g EBPF_RUNNER_CPUS=4 \
  docker compose -p edr-ci -f deploy/ci-runner/compose.yml --profile ebpf up -d runner-ebpf
```

### ★ 既存のレーンに相乗りさせない

| | なぜ向かないか |
|---|---|
| `edr-selfhosted`（`runner`、3g/4cpu） | サイズは足りるが、**いま飽和している**（実測: 24 時間で 135 件/日 積み残り、最長 230 分待ち）。20 分のジョブを流し込むと滞留が悪化する |
| `edr-selfhosted-light`（768m/2cpu） | 毎時の Heartbeat と 2 秒の Workflow Lint がその後ろに並ぶ。軽量ランナーを作って解消した問題が再発する |
| `edr-selfhosted-slow`（768m/1cpu） | ★**サイズが足りない。** あちらの 768m は「Mutation Harness は純 Python で go test を回さない」という理由で選ばれた値。eBPF のビルドは clang で .bpf.c を 8 本建て、`vmlinux.h` を作り、agent 本体を `go build` する —— 性質が逆 |

**`runner-slow` に向けた場合の落ち方に注意。** `memswap_limit` が `mem_limit` と
同値なのでスワップに逃げられず、**OOM kill** になります。ワークフロー側の
「道具が無ければ `::error::` で名指しして落ちる」仕掛けは効かず、ログは唐突に
途切れます。見分けるには:

```bash
docker inspect edr-ci-runner-ebpf-1 --format '{{.State.OOMKilled}} {{.State.ExitCode}}'
docker events --filter event=oom --since 1h
```

### 道具は image に焼く。ジョブ側では入れられない

GitHub ホストでは `sudo apt-get install` で clang などを入れ、bpftool をソースから
建てている。**このランナーではできない** —— `USER runner`（uid 1001）で動き、
**sudo は入っていない**（入れるとジョブが root を取れる）。だから
`deploy/ci-runner/Dockerfile` に焼いてある:

| 入れるもの | なぜ |
|---|---|
| `clang llvm libbpf-dev libelf-dev zlib1g-dev pkg-config` | `bpf2go` が eBPF を建てるのに使う。`gcc` / `make` / `git` は既存の層 |
| `bpftool`（ソースから） | ランナーのカーネルの BTF を `vmlinux.h` に落とす。apt の `bpftool` はカーネル依存で候補が無い |

`server/internal/envcheck/ebpf_runner_toolchain_test.go` が、**退避できる形なのに
image に道具が無い**状態を落とす。ワークフロー側も、セルフホストで道具が無ければ
`::error::` で名指しして落ちる（黙って進まない）。

### 乗せる先の条件

- **カーネルの BTF が読めること**（`/sys/kernel/btf/vmlinux`）。無ければ `vmlinux.h` を
  作れないので、ワークフローが名指しして落ちる
- BTF の読み出しに `sudo` は要らない（実測: `-r--r--r--`）
- ★**生成される eBPF は、そのランナーのカーネルの BTF に依存する。** GitHub ホスト
  （Azure の新しいカーネル）から別のホストへ移すと、**コードを 1 行も変えずに配る
  eBPF の中身が変わる。** 乗せ替えたら、生成物の差分と実機ロードを確かめること
  （`runs-on` を `ubuntu-latest` にしない理由と同じ。ワークフローの注記）

### 確かめていないこと

**image のビルドは実機でしか確かめられない**（この変更を書いた環境に docker の
デーモンが無かった）。パッケージ名と bpftool の建て方は、ワークフローが
ubuntu-24.04 で使っている実績と同じものを写した。`up -d --build` が最初の実測になる。

★**`runner-ebpf` の 2.5g / 2 CPU も見積もりで、実測していない。** 重いランナーの
3g（`go build ./...` が 7.8GB 機を落とした前例から決めた値）より下、`runner-slow` の
768m より上に置いただけ。**最初の実走が最初の実測**になるので、OOM kill なら
`EBPF_RUNNER_MEM` で上げること（上の「メモリの収支」）。GitHub ホストの
`ubuntu-24.04` は 4 CPU / 16GB なので、所要時間は向こうより延びる見込み。

## 撤収

```bash
docker compose -p edr-ci -f deploy/ci-runner/compose.yml down -v
gh api repos/kizashi-labs/kizashi/actions/runners --jq '.runners[] | "\(.id) \(.name)"'
gh api -X DELETE repos/kizashi-labs/kizashi/actions/runners/<id>
```
