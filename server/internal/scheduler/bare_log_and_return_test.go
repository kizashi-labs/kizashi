package scheduler

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// **ログを書いて戻るだけの箇所に、理由が要ること。**
//
// この package のワーカーには報告する相手がいません。呼び出し側は次の
// 周回です。`fail(ctx, err, …)` はその行き先で、`trackRun` が
// `edr_scheduler_failures_total` と `last_success` に落とすので、
// 「回っているが何もできていない」が外から見えます。
//
// **`slog` を書いて `return` するだけの箇所は、そこへ届きません。**
// 以前は上限（34）で押さえていました。増える方向にだけ落ちる形です。
// **上限は「これ以上増やすな」しか言いません** —— いま在る 34 が
// 届かなくてよいものなのかは、誰も見ていませんでした。
//
// 実測 (2026-08-12): 34 か所を1つずつ読み、**5 か所は本当に「この回は
// 仕事を終えられなかった」でした**:
//
//	backup_scheduler     pg_dump 失敗 / 整合性検証の失敗
//	                     （DB の backups 行には failed が残りますが、
//	                     それを見に行く人がいなければ外からは「回った」だけ）
//	darkweb_scheduler    照合対象を読めなかった / キャッシュを解釈できなかった
//	                     （**「何も出ていない」が正常な画面**なので、
//	                     動いていないことと区別がつきません）
//	api_key_rotator      列の存在確認の error を `_ =` で捨てていて、
//	                     **DB が応答しないだけで「列が無い」**になっていました
//
// もう1つ、`realtime_correlator` のアラート解釈失敗は**回の外**（NATS の
// 購読コールバック）だったので、`metrics.BackgroundFailed` に出しました
// （realtime_correlator は #674 で廃止）。
//
// 残りには理由が要ります。理由の無い新しい箇所は、ここで落ちます。

// **ログを書いて戻ってよい箇所。** 鍵は `ファイル名:関数名` です。
var bareLogAndReturnReasons = map[string]string{
	// ── 運用者が明示的に止めた ─────────────────────────────────
	// 相手（ライセンス管理・記録先）が nil なのは**結線の誤り**で、周回の失敗では
	// ない。回に入る前なので tick.Fail に届ける先が無く、しかも register() の前に
	// 戻るので `edr_scheduler_registered` が 0 のまま残る —— 「結線が外れた」は
	// その指標で分かる（heartbeat.go の register の注記）。
	"seat_usage_sampler.go:Run": "相手が nil＝結線の誤り。回に入る前なので報告先が無く、register 前に戻るので registered=0 で分かる。",
	// **止めたこと自体は DB に残る。** SetAgentRolloutStage(halted, reason) が
	// 理由ごと書き、画面（/admin/agent-update）が停止理由を出す。さらに
	// EDRAgentRolloutHalted が鳴る。この回は仕事を終えている（止めるのが
	// 正しい結果）ので fail ではない。
	// 数える相手（store.AgentStore）が nil なのは**結線の誤り**で、周回の
	// 失敗ではない。回に入る前なので tick.Fail に届ける先が無く、
	// 起動時に 1 行出して戻るのが正しい（以後 Run は呼ばれない）。
	"agent_version_claim_observer.go:Run": "数える相手が nil＝結線の誤り。回に入る前なので報告先が無く、起動時の 1 行で足りる。",
	"rules_input_observer.go:Run":         "測る DB が nil＝結線の誤り。回に入る前なので報告先が無く、起動時の 1 行で足りる。",
	// 版の遅れを測る相手（agents と agent_rollouts）が nil なのも同じ形。
	"agent_version_lag_observer.go:Run": "測る相手が nil＝結線の誤り。回に入る前なので報告先が無く、起動時の 1 行で足りる。",
	// ALERT_AUTO_CLOSE_DAYS=0。規制対応で「未対応のまま保持する」運用が
	// あり得るので、止められること自体が要件。止まっているのは設定どおりで
	// 失敗ではない。起動時に一度だけ出て、以後は静かなのが正しい。
	"stale_alert_closer.go:Run": "ALERT_AUTO_CLOSE_DAYS=0。運用者が止めた状態で、失敗ではない。",
	// incidents 側も同じ形。`INCIDENT_AUTO_CLOSE_DAYS=0` で止められること
	// 自体が要件で、止まっているのは設定どおり。
	"stale_incident_closer.go:Run": "INCIDENT_AUTO_CLOSE_DAYS=0。運用者が止めた状態で、失敗ではない。",
	// telemetry_mode 列が無い環境 (migration 357/365 未適用)。その状態では
	// センサー降格アラート自体が立たないので、閉じるべきものも無い。
	"agent_health_alerter.go:resolveRecoveredSensorAlerts": "telemetry_mode が" +
		"無い環境。降格アラートが立たないので閉じる対象も存在しない。",
	// ── 仕事が無い ───────────────────────────────────────────────────
	"agent_cert_renewer.go:checkAndRenew":     "更新が必要な証明書が0件。仕事が無いだけです。",
	"baseline_rebuilder.go:rebuild":           "アクティブなエージェントが0件。",
	"vulnerability_scanner.go:scan":           "ソフトウェアインベントリが空。照合する対象がありません。",
	"darkweb_scheduler.go:syncRansomwareLive": "監視キーワードが0件。照合する対象がありません。",

	// ── 機能が入っていない・切ってある ───────────────────────────────
	"digest_scheduler.go:Run":                "SMTP／宛先が未設定。",
	"darkweb_scheduler.go:Run":               "DARKWEB_MONITOR_ENABLED=false。",
	"baseline_rebuilder.go:Run":              "agent_behavioral_baselines テーブルが無い（`store.TableIsThere` は確認できなければ「無い」とは答えません）。",
	"dead_agent_cleanup.go:cleanup":          "agents テーブルが無い（確認の失敗は `fail` に出ます）。",
	"mdm_credential_expiry_checker.go:check": "credential_expiry 列が無い（同上）。",

	// ── 重複の抑止（意図した読み飛ばし） ─────────────────────────────
	"agent_health_alerter.go:maybeCreateAlert":          "同じ内容のアラートが既にあるので作りません。",
	"cert_expiry_checker.go:maybeCreateCertAlert":       "同上。",
	"mdm_credential_expiry_checker.go:maybeCreateAlert": "同上。",
	"sigma_sync_scheduler.go:runOnce":                   "前回の同期が実行中。**前回が固まったままなら永久に読み飛ばし続けます** —— それを見張るかは `docs/判断待ちの一覧.md` に置いてあります。",
	"yara_sync_scheduler.go:runOnce":                    "同上。",

	// ── 停止（ctx.Done） ─────────────────────────────────────────────

	// ── 失敗は既に報告済みで、ここはその結果 ─────────────────────────
	//
	// **二重に数えません。** 読めなかったこと自体は `loadNewIOCs` /
	// `huntField` が `fail` に出しています。ここは「だから watermark を
	// 進めない」という判断の記録です。
	"retro_ioc_hunter.go:hunt": "読み切れなかったことは読み出し側が `fail` に出しています。ここはその結果（watermark を進めない）の記録です。",

	// ── まだ仕事が無い ─────────────────────────────────────────
	// cve_catalog が無いのは migration 未適用のときだけで、api の起動時に
	// 適用されるので次の周回では在る。「表が無い」を毎周回 fail に上げると、
	// 初回起動の数十秒がエラーとして残り続ける。
	"cve_catalog_sync.go:sync": "cve_catalog が未作成（migration 未適用）。api 起動時に適用されるので次の周回で解消する。失敗ではない。",
	// 引くべき CVE が 0 件 = 検出済みの CVE をすべて取り込み済み。
	// **これは到達したい状態そのもの**で、失敗ではない。取り込めなかった
	// ぶんは syncNVD の末尾が「次回に持ち越し」として Info で出している。
	"cve_catalog_sync.go:syncNVD": "未取得の CVE が 0 件。取り込み済みという到達したい状態で、失敗ではない。",

	// CPE 照合も同じ形。**「まだ仕事が無い」と「仕事に失敗した」は別**で、
	// 前者を fail に上げると、正常に一巡し終えた環境が毎周回エラーを出す。
	"cpe_sync.go:sync": "NVD_LOOKUP_ENABLED=false（運用者が止めた）/ cpe_matches が未作成（migration 待ち）/ " +
		"照会すべきソフトが 0 件（一巡済み）の 3 つ。どれも失敗ではない。" +
		"照会が途中で失敗した回は sync の中で fail が上がる。",

	// 確かめるべき製品が 0 件 = 全部確認済み。**これは到達したい状態**で、
	// 失敗ではない。照会が途中で失敗した回は syncDictionary の中で fail が上がる。
	"cpe_dictionary.go:syncDictionary": "辞書を確かめるべき製品が 0 件。全件確認済みという到達したい状態で、失敗ではない。",

	// キルスイッチ / 表が未作成 の 2 つ（照会が 0 件の回は、戻らずに判定まで進む）。
	// **どれも「まだ仕事が無い」か「運用者が止めた」**で、失敗ではない。
	// 照会が途中で失敗した回は sync の中で fail が上がる。
	"distro_fix_sync.go:syncDistroFixes": "DISTRO_FIX_CHECK_ENABLED=false（運用者が止めた）/ distro_fix_status が未作成（migration 待ち）の 2 つ。失敗ではない。",

	// その脆弱性は vulnerabilities 表に記録済み（＝初めて見つけたときに通知済み）。
	// **作り直さないための意図的な早期 return** で、仕事をしなかったわけではない
	// （以前は「24 時間以内に同じアラートがある」だったが、毎日作り直していた）。
	"vulnerability_scanner.go:recordVulnerability": "その脆弱性は vulnerabilities 表に記録済み（初回に通知済み）。重複抑止で、失敗ではない。",
}

// 実測 (2026-08-12): 直したあと 29 か所。
const minBareLogAndReturnSites = 20

// **件数も留めます。** 理由の鍵は `ファイル名:関数名` なので、同じ関数に
// もう1つ増やしても鍵は変わりません（`hunt_scheduler` や
// `billing_grace_notifier` のように、1つの関数に2か所あるものがあります）。
// 29 → 30 (#543)。増えた 1 件は resolveRecoveredSensorAlerts で、
// telemetry_mode が無い環境では閉じる対象も無い（理由は一覧に記載）。
// 30 → 31 (#768)。増えた 1 件は notifyCSPM で、通知チャンネルが 0 件
// （同上）。
// 31 → 33 (公開版の取り込み)。増えた 2 件は feed_scheduler と
// threat_feed_importer の Run で、外向き通信のキルスイッチが false の
// ときの早期 return（理由は一覧に記載）。
// 33 → 34。増えた 1 件は stale_alert_closer の Run で、
// ALERT_AUTO_CLOSE_DAYS=0 のときの早期 return（理由は一覧に記載）。
// **止められることが要件**なので、止まっている状態は失敗ではない。
// 35 → 37。増えた 2 件は cve_catalog_sync の sync と syncNVD で、
// どちらも「まだ仕事が無い」ときの早期 return（理由は一覧に記載）。
// 取り込めなかったぶんは syncNVD の末尾が Info で件数を出している。
// 37 → 41。増えた 4 件は CPE 照合の導入ぶん —— cpe_sync.go の sync に 3 か所
// （キルスイッチ / 表が無い / 照会対象が 0 件）と、vulnerability_scanner の
// recordVulnerability の重複抑止。**どれも「まだ仕事が無い」か
// 「意図して何もしない」**で、失敗ではない（理由は一覧に記載）。
//
// catalogEntry と lookupCPEMatch は**ここに入らない**。読めなかったときは
// fail を上げるようにしたので、「ログを書いて戻るだけ」ではなくなった。
// 41 → 42。増えた 1 件は cpe_dictionary.go の syncDictionary で、
// 「確かめるべき製品が 0 件」= 全件確認済みのときの早期 return（理由は一覧に記載）。
// 42 → 45。増えた 3 件は distro_fix_sync.go の sync（キルスイッチ / 表が
// 未作成 / 照会対象 0 件）。すべて「まだ仕事が無い」側（理由は一覧に記載）。
// 44 → 47 (2026-10-08): 3 件増えた。
//
//	agent_version_claim_observer.go:Run     結線の誤り（#1440）
//	agent_rollout_promoter.go:Run           結線の誤り
//	agent_rollout_promoter.go:considerOne   **意図して止めた**ケース。
//	  理由は agent_rollouts に残り、画面と EDRAgentRolloutHalted で届く
//
// 47 → 48 (2026-10-13): 1 件増えた。
//
//	backup_scheduler.go:Run   起動時の 1 周で「前回の成功が間隔内」だった
//	  ときの早期 return。**走らせないことが正しい**（13GB の pg_dump を
//	  再起動のたびに取らない）。この周は数えられていて、省いたことは
//	  Info で残る
//
// **測った結果の失敗（policy / 健全性 / 食い違いが読めない）は fail(ctx, …)
// に繋いであり、ここには入らない。**
//
// 46 → 47 (2026-11-16): seat_usage_sampler.go:Run が 1 件増えた。結線漏れ
// （ライセンス管理・記録先が nil）で戻る分で、回に入る前なので報告先が無く、
// register() の前に戻るので `edr_scheduler_registered` が 0 のまま残る。
// **観測の失敗そのものは fail(ctx, …) に繋いである**（請求の根拠が欠けた回は
// 気づける形で残す必要がある）ので、ここには入らない。
//
// 48 → 46 (2026-11-11): hunt_scheduler.go:runScheduledHunts の 2 件が消えた。
// saved_hunt_queries の有無と scheduled 列の有無を見て黙って戻っていた分で、
// 定期ハントを saved_hunts（migration 550）の検索条件で動かすようにしたので
// 確かめる必要が無くなった。
//
// 47 → 48 (2026-11-16): rules_input_observer.go:Run の「測る DB が nil」。
// agent_version_claim_observer と同じ結線の誤りで、回に入る前なので報告先が無い。
// 48 → 49 (2026-11-16): 1 件増えた。`agent_version_lag_observer.go:Run` の
// 結線の誤り（台帳 P1-23）。既存の `agent_version_claim_observer` と同じ形で、
// 回に入る前なので tick.Fail に届ける先が無い。
// 49 → 50 (2026-12-02): canary_coverage_observer.go:Run が 1 件。相手が nil＝
// 結線の誤りで、既存の 3 つの observer（agent_version_claim / rules_input /
// agent_version_lag）と同じ形。
// 50 → 49 (2026-12-08): network_anomaly_detector.go を消した（台帳 P3-7）。
// 49 → 48 (2026-12-13): agent_rollout_promoter.go:considerOne が戻り値
// （カナリアの版を待ったか）を返すようになり、halted にした後の戻りが
// `return false` になった。止めた事実と理由は従来どおり agent_rollouts に残り、
// 画面と EDRAgentRolloutHalted で届く。版を待つ戻り（`return true`）も
// 素の return ではなく、待ちは edr_agent_rollout_promotion_held と
// EDRAgentRolloutPromotionHeld で届く。
// 48 → 47 (2026-12-24): retro_ioc_hunter.go:hunt の「IOC が 0 件で読み切れない」戻りが、
// 1 ページを照合する huntPage の `return 0, complete` になり、hunt の 1 か所に揃った。
// 47 → 46 (2026-12-26): distro_fix_sync.go の「照会対象 0 件」で戻るのをやめた。
const bareLogAndReturnSiteCount = 31

type bareSite struct {
	file string
	fn   string
	line int
	lvl  string
}

func (s bareSite) key() string { return s.file + ":" + s.fn }

func TestEveryBareLogAndReturnHasAReason(t *testing.T) {
	sites := bareLogAndReturnSites(t, schedulerDir)

	// **0件を検査して緑を返すのがいちばん高くつきます。**
	if len(sites) < minBareLogAndReturnSites {
		t.Fatalf("走査が届いていません: ログを書いて戻るだけの箇所が %d 個しか"+
			"見えません（実測 29、床 %d）", len(sites), minBareLogAndReturnSites)
	}
	t.Logf("ログを書いて戻るだけの箇所: %d / 理由: %d 件",
		len(sites), len(bareLogAndReturnReasons))

	for _, s := range sites {
		if bareSiteNeedsAReason(s, bareLogAndReturnReasons) {
			t.Errorf("%s:%d %s が、ログを書いて戻るだけです（%s）。"+
				"**呼び出し側は次の周回なので、これは誰にも届きません** —— "+
				"この回が仕事を終えられなかったなら `fail(ctx, err, …)` を、"+
				"そうでないなら理由を書いてください",
				s.file, s.line, s.fn, s.lvl)
		}
	}

	if n := len(sites); n != bareLogAndReturnSiteCount {
		// 減った側だけ定数名を出す（理由は answered_with_a_value_test.go の
		// ceilingComplaint）。増えた側に出すと自動昇格の入口になる。
		if n < bareLogAndReturnSiteCount {
			t.Errorf("ログを書いて戻るだけの箇所が %d か所です（留めているのは %d）。"+
				"bareLogAndReturnSiteCount を %d に下げてください —— "+
				"理由の鍵は関数までなので、同じ関数に増えた分は鍵の検査では見えません",
				n, bareLogAndReturnSiteCount, n)
		} else {
			t.Errorf("ログを書いて戻るだけの箇所が %d か所です（留めているのは %d）。"+
				"**増えたなら、それが誰かに届かなくてよいかを読んでください** —— "+
				"理由の鍵は関数までなので、同じ関数に増えた分は鍵の検査では見えません",
				n, bareLogAndReturnSiteCount)
		}
	}

	// **理由の側も、宛先が実在すること。** 直した箇所の理由が残ると、
	// 次に同じ場所が生えたときに黙って通ります。
	for _, key := range staleReasonKeys(bareLogAndReturnReasons, sites) {
		t.Errorf("%s の理由が残っていますが、その箇所はもうありません。"+
			"**消した分は理由からも消してください** —— 残しておくと、"+
			"次に同じ場所が生えたときに黙って通ります", key)
	}
}

// staleReasonKeys — 宛先の消えた理由。
//
// **切り出してあるのは、判定を潰す変異を殺せるようにするためです。**
// いま古い理由は 0 件なので、走査を潰しても挙がる件数は変わりません。
func staleReasonKeys(reasons map[string]string, sites []bareSite) []string {
	seen := map[string]bool{}
	for _, s := range sites {
		seen[s.key()] = true
	}
	var stale []string
	for key := range reasons {
		if !seen[key] {
			stale = append(stale, key)
		}
	}
	sort.Strings(stale)
	return stale
}

func TestTheStaleReasonScanRecognisesTheRealThing(t *testing.T) {
	sites := []bareSite{{file: "a.go", fn: "Live"}}
	got := staleReasonKeys(map[string]string{
		"a.go:Live": "在ります",
		"a.go:Gone": "**もう在りません**",
		"z.go:Gone": "同上",
	}, sites)
	want := "a.go:Gone,z.go:Gone"
	if strings.Join(got, ",") != want {
		t.Errorf("古い理由 = %v, want %s。**宛先の消えた理由を挙げられない"+
			"なら、次に同じ場所が生えたときに黙って通ります**", got, want)
	}
	if len(staleReasonKeys(map[string]string{"a.go:Live": "在ります"}, sites)) != 0 {
		t.Error("**在る宛先の理由を「古い」と言っています。**")
	}
}

// bareSiteNeedsAReason — その箇所が違反か。
//
// **切り出してあるのは、判定を潰す変異を殺せるようにするためです。**
// いま違反は 0 件なので、`if false` に潰しても挙がる件数は変わりません。
func bareSiteNeedsAReason(s bareSite, reasons map[string]string) bool {
	return reasons[s.key()] == ""
}

func TestTheBareLogAndReturnJudgementRecognisesTheRealThing(t *testing.T) {
	reasons := map[string]string{"a.go:Excused": "理由が書いてあります"}
	if !bareSiteNeedsAReason(bareSite{file: "a.go", fn: "NoReason"}, reasons) {
		t.Error("**理由の無い箇所を違反と見ていません。** " +
			"これを潰すと、この検査は何も留めません")
	}
	if bareSiteNeedsAReason(bareSite{file: "a.go", fn: "Excused"}, reasons) {
		t.Error("理由が書いてあるものを違反にしています")
	}
	if !bareSiteNeedsAReason(bareSite{file: "b.go", fn: "Excused"}, reasons) {
		t.Error("**別のファイルの同名関数を、書いてある理由で通しています。**")
	}
}

// bareLogAndReturnSites — `slog.X(…)` の直後が値なしの `return` である箇所。
//
// **正規表現から AST に変えました。** 行を数えるだけでは、どの関数の中か
// が分からず、理由を書く相手を指せません（上限だけなら数えられます）。
func bareLogAndReturnSites(t *testing.T, dir string) []bareSite {
	t.Helper()
	fset := token.NewFileSet()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatalf("走査できません: %v", err)
	}
	sort.Strings(files)

	var out []bareSite
	for _, path := range files {
		base := filepath.Base(path)
		if strings.HasSuffix(base, "_test.go") || base == "heartbeat.go" {
			continue
		}
		src, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatalf("%s を読めません: %v", path, readErr)
		}
		f, parseErr := parser.ParseFile(fset, path, src, 0)
		if parseErr != nil {
			// **黙って飛ばすと、その file は走査から消えます** ——
			// 中に何が書いてあっても 0 件になります。
			t.Fatalf("%s を parse できません: %v", path, parseErr)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			for _, s := range logThenReturn(fn.Body) {
				out = append(out, bareSite{
					file: base,
					fn:   fn.Name.Name,
					line: fset.Position(s.Pos()).Line,
					lvl:  s.Fun.(*ast.SelectorExpr).Sel.Name,
				})
			}
		}
	}
	return out
}

// logThenReturn — その本体の中の「`slog.X(…)` の直後に値なしの `return`」。
//
// **文の並びは `BlockStmt` だけではありません。** `case`（`CaseClause`）と
// `select` の枝（`CommClause`）は自分で文の並びを持ちます —— そこを見ないと、
// `switch` の中の書き捨てが丸ごと外れます。
func logThenReturn(body *ast.BlockStmt) []*ast.CallExpr {
	var out []*ast.CallExpr
	ast.Inspect(body, func(n ast.Node) bool {
		var list []ast.Stmt
		switch v := n.(type) {
		case *ast.BlockStmt:
			list = v.List
		case *ast.CaseClause:
			list = v.Body
		case *ast.CommClause:
			list = v.Body
		default:
			return true
		}
		for i := 0; i+1 < len(list); i++ {
			call := slogCall(list[i])
			if call == nil {
				continue
			}
			ret, ok := list[i+1].(*ast.ReturnStmt)
			if !ok || len(ret.Results) != 0 {
				continue
			}
			out = append(out, call)
		}
		return true
	})
	return out
}

// slogCall — その文が `slog.X(…)` だけか。
func slogCall(s ast.Stmt) *ast.CallExpr {
	es, ok := s.(*ast.ExprStmt)
	if !ok {
		return nil
	}
	call, ok := es.X.(*ast.CallExpr)
	if !ok {
		return nil
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok || pkg.Name != "slog" {
		return nil
	}
	return call
}

// 走査が効くこと。**違反する見本を食わせて確かめます** —— 通っている木の上
// では、判定を潰しても挙がる件数は変わりません。
func TestTheBareLogAndReturnScanRecognisesTheRealThing(t *testing.T) {
	parse := func(src string) *ast.BlockStmt {
		t.Helper()
		f, err := parser.ParseFile(token.NewFileSet(), "x.go",
			"package p\nfunc f() {\n"+src+"\n}\n", 0)
		if err != nil {
			t.Fatalf("見本を解析できません: %v", err)
		}
		return f.Decls[0].(*ast.FuncDecl).Body
	}
	for _, c := range []struct {
		name, src string
		want      int
	}{
		{"ログして戻る", "slog.Warn(\"x\")\nreturn", 1},
		{"ログしてから続ける", "slog.Warn(\"x\")\ng()", 0},
		{"値を返す", "slog.Warn(\"x\")\nreturn nil", 0},
		{"fail してから戻る", "fail(ctx, err, \"x\")\nreturn", 0},
		{"slog 以外", "log.Warn(\"x\")\nreturn", 0},
		{"switch の中", "switch n {\ncase 1:\n\tslog.Warn(\"x\")\n\treturn\n}", 1},
		{"select の枝の中", "select {\ncase <-c:\n\tslog.Warn(\"x\")\n\treturn\n}", 1},
		{"入れ子のブロック", "if n > 0 {\n\tslog.Warn(\"x\")\n\treturn\n}", 1},
		{"2つ", "slog.Warn(\"a\")\nreturn\n", 1},
	} {
		if got := len(logThenReturn(parse(c.src))); got != c.want {
			t.Errorf("%s: %d 件, want %d 件", c.name, got, c.want)
		}
	}
}

// 床の判定が効くこと。
func TestTheBareLogAndReturnFloorNoticesAnEmptyWalk(t *testing.T) {
	if minBareLogAndReturnSites < 1 {
		t.Fatal("床が 0 以下です。**どんな走査も「届いた」と言います**")
	}
}

// 理由の数が、実測とかけ離れていないこと。
func TestTheBareLogAndReturnReasonsCoverTheMeasuredSites(t *testing.T) {
	sites := bareLogAndReturnSites(t, schedulerDir)
	keys := map[string]bool{}
	for _, s := range sites {
		keys[s.key()] = true
	}
	if len(keys) != len(bareLogAndReturnReasons) {
		t.Errorf("箇所の宛先 %d 件に対して理由が %d 件です。"+
			"**数が合わないなら、どちらかが古くなっています**",
			len(keys), len(bareLogAndReturnReasons))
		var missing []string
		for k := range keys {
			if bareLogAndReturnReasons[k] == "" {
				missing = append(missing, k)
			}
		}
		sort.Strings(missing)
		if len(missing) > 0 {
			t.Errorf("理由の無い宛先: %s", strings.Join(missing, ", "))
		}
	}
}
