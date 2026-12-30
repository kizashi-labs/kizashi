package store

import (
	"context"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RLS の方針が、いつのまにか緩まないこと。
//
// テナント分離の最後の砦は PostgreSQL の行レベルセキュリティです。
// いま有効なのは4テーブル（agents / alerts / incidents / users）で、
// **4つとも FORCE 付き**なので所有者ロールでも効きます。
//
// **agents (451) / alerts (453) / incidents (454) はもう抜け道を
// 持ちません。** 残るのは users だけで、そこにはまだこの形があります:
//
//	current_setting('app.tenant_id', true) IS NULL
//	OR current_setting('app.tenant_id', true) = ''
//
// **「テナントが設定されていなければ全テナント可」です。** 意図した
// 抜け道でしたが、**「設定し忘れた接続」と「全テナントを見る権利のある
// 接続」が同じ形**になります。実際に一度漏れました —— APIキー認証が
// `tenant_id` に空文字を置き、鍵1本であらゆるテナントの行に届いていました。
//
// 代わりに置いたのが**名乗り**です（migration 450）。全テナントが要る
// 接続は `store.WithSystemAccess` で `app.tenant_id = 'system'` を張ります。
// 忘れた接続は、抜け道を落とした表では 0 行になります。
//
// 落とすのは 1 表ずつです。**壊れる向きが「静かに 0 行」**なので、
// 4 表を一度に落とすと切り分けられません。順番は、agents（検知
// パイプラインが最も強く依存する）→ alerts（系が絶えず書き込む）→
// incidents（相関エンジンが書く。形は前の 2 つと同じ）→ users
// （**認証がテナントを決める前に引く**ので、単独で見る）としました。
//
// この検査は、いまの姿を写して固定します。テーブルが増えたとき、
// 方針が消えたとき、FORCE が外れたときに落ちます。**抜け道の是非では
// なく、それが黙って広がらないことを見ています。**

// needsSystemClaim は「名乗り (`= 'system'`) が要る表」です。
//
// **抜け道の有無とは別の話です。** 抜け道を落とした表は、名乗りが
// 無ければ背景の仕事（検知・相関・保持削除・集計）がそこで 0 行に
// なります。落とす前の表でも、落とした瞬間に同じことが起きます。
// **どちらの状態でも要るので、4 表すべてで見ます。**
var needsSystemClaim = map[string]bool{
	"agents": true, "alerts": true, "incidents": true, "users": true,
	// endpoint_software は最初から抜け道無しで作りました (462)。名乗りが
	// 消えると、**脆弱性スキャナーが 0 行を読んで「脆弱性なし」と答えます**
	// —— 6 時間ごとに静かに。ここに載せておくと、方針から `= 'system'` を
	// 落とした瞬間に落ちます。
	"endpoint_software": true,
	// 書き手は UpsertBatch のトランザクションの中（endpoint_software と同じ
	// 名乗りの下）。名乗りが消えると差分の元が書かれず、**翌日の差分が
	// 永久に「変化なし」**になります。
	"software_inventory_snapshots": true,
	// 脆弱性スキャナー（背景、6 時間ごと）が書きます。名乗りが消えると
	// **端末が引けず 23502 で落ち続けます**（静かに 0 件ではなく、
	// はっきり落ちる側にしてあります）。
	"vulnerabilities": true,
	// 検知エンジン（api の Sigma の読み込み・detection の RuleEngine・遡り探索）が読みます
	// （568）。名乗りが消えると共有のルールだけが見え、**テナントのルールが黙って評価から
	// 抜けます** —— 起動ログの件数が少し減るだけで、失敗には見えません。
	"rules": true,
}

// rlsTables は RLS を有効にしているテーブルと、その理由です。
var rlsTables = map[string]string{
	"agents":    "端末。隔離などの対応アクションの対象で、テナントを跨ぐと他社の端末を操作できます",
	"alerts":    "検知。生イベントを含み、他社の侵害内容がそのまま読めます",
	"incidents": "インシデント。対応記録と担当者が入ります",
	"users":     "利用者。他社の担当者の氏名とメールが読めます",
	// migration 550 (#1866)。定期ハントが保存したテナントの範囲で数えるために
	// tenant_id を持たせた。
	"saved_hunts": "保存したハント。検索条件と定期実行の結果（一致件数・失敗の理由）が" +
		"入り、他社が何を探しているか・何件当たったかが読めます",
	// migration 582。脅威ハンティングのキャンペーン（139 で作られたまま方針が
	// 無く、ハンドラは作り物を返していた）を動かすときに塞いだ 3 表。
	"hunting_campaigns": "ハンティングのキャンペーン。仮説・追っている戦術と技術・" +
		"担当者・結論が入り、**他社が何を疑って調べているか**がそのまま読めます",
	"hunting_campaign_notes": "キャンペーンの調査メモ。分析者が書いた観察と発見で、" +
		"他社の事案の中身が読めます",
	"hunting_campaign_hunts": "キャンペーンに束ねたハントと、その実行結果（一致件数・" +
		"一致した端末数）。他社のどの検索が何件当たったかが読めます",
	// migration 600。インシデント詳細のエスカレーションのタブにサーバを作ったときに
	// RLS 付きで足した表。
	"incident_escalations": "インシデントのエスカレーション。誰が誰へ、どの緊急度で、" +
		"なぜ上げたかが入り、他社の事案の深刻さと判断の経緯がそのまま読めます",
	// migration 583。カスタムフィールド（画面だけが在り、サーバに経路も表も
	// 無かった）を作ったときに RLS 付きで足した 2 表。
	"custom_field_definitions": "カスタムフィールドの定義。各社がアラートと端末に" +
		"何を記録しているか（担当部署・顧客番号・重要度の社内区分など）が読めます",
	"custom_field_values": "カスタムフィールドの値。アラートと端末ごとに各社が" +
		"書いた社内の情報（部署・所有者・顧客番号など）がそのまま読めます",
	// migration 602 (#2483)。インシデント詳細のタブにサーバを作ったとき
	// （598 #2474・599 #2480）方針なしで入れてしまい、後から塞いだ 2 表。
	"incident_responders": "インシデントの対応者。誰がどの役割でどの事案に" +
		"就いているかが入り、他社の体制と担当者がそのまま読めます",
	"incident_comms": "インシデントの連絡記録。いつ誰に何を伝えたか" +
		"（宛先と概要）が入り、他社の事案の中身と取引先がそのまま読めます",
	// migration 615。134 で作られたまま tenant_id も方針も無かった。
	"compliance_workflows": "コンプライアンスの手順。どの枠組みの監査をどの段取りで誰が" +
		"進めるかが入り、他社の監査の体制が読め、書き換え・削除ができました",
	"compliance_workflow_runs": "手順の実行。担当者・各段階の結果とメモ・期限が入り、" +
		"他社の監査の途中経過がそのまま読めます",
	// #683 (アンインストール保護) が RLS 付きで足した 2 表。
	"uninstall_guards": "アンインストール保護の材料 (PBKDF2 の salt と digest)。" +
		"パスワードそのものではないが、テナントを跨ぐと**他社の端末の" +
		"アンインストール保護を突破する材料**になります",
	"uninstall_attempts": "アンインストールの試行記録。どの端末で誰がいつ" +
		"試したかが入り、他社の運用と端末名がそのまま読めます",
	// #937 で漏れが見つかり、migration 462 で塞いだ表。
	// migration 609。072 で作られたまま tenant_id も方針も無く、利用者が作ったルールが
	// 全テナントのイベントで発火した（技術見直し 2026-12-18 の B10）。
	"custom_alert_rules": "ユーザー定義アラートルール。条件と警報の題名が入り、" +
		"他社のルールを読めば他社が何を見張っているかが分かり、書き換えれば他社の警報を" +
		"止められます。作ったルールは全テナントの端末のイベントで発火していました",
	// migration 613。109 で作られたまま tenant_id も方針も無かった。NULL（持ち主の
	// 分からない行）は既定テナントの接続にだけ見せる。
	"service_accounts": "サービスアカウント。名前・権限・許可 IP と、シークレットの" +
		"ハッシュが入り、他社の分を再発行すれば新しいシークレットを受け取れました",
	// migration 608。122 で作られたまま tenant_id も方針も無く、全テナント共通の
	// ルールをどのテナントの admin でも書き換えられた（台帳 P1-4、(b) テナントごと）。
	"ai_triage_rules": "AI トリアージのルール。条件と処置（自動クローズ・抑止など）が入り、" +
		"他社のルールを書き換えれば他社の警報の判定を変えられます。一覧と集計には" +
		"他社のルール名と発火数が出ていました",
	// migration 614。098 で作られたまま tenant_id も方針も無かった。
	"third_party_vendors": "取引先の一覧。連絡先・リスクの点・メモが入り、他社がどこと" +
		"取引していてどこが弱いと見ているかが読めます。analyst が他社の行を書き換えられました",
	"vendor_assessments": "取引先の評価案件。評価の所見・見つかったリスク・承認の条件が入り、" +
		"他社が使っている製品とその弱点がそのまま読めます",
	// migration 604。035 で作られたまま tenant_id も方針も無かった。
	"soar_configs": "Jira / ServiceNow の起票設定。接続先の URL と API トークンが入り、" +
		"他社の設定を読めば他社のチケット管理に入れます。自動起票は他社のインシデントを" +
		"自社の Jira に（またはその逆に）載せていました",
	// migration 606。102 で作られたまま tenant_id も方針も無かった。
	"patch_deployments": "パッチ配布の計画。どの CVE をどの端末へいつ当てるかが入り、" +
		"他社の未適用の脆弱性と適用の予定がそのまま読めます。即時配布の対象を OS で選ぶと" +
		"全テナントの端末を入れていました",
	"patch_deployment_results": "パッチ配布の端末ごとの結果。他社の端末と適用の状況が読めます",
	// migration 617。144 で tenant_id 列は作られたが、読み書きに使われず NULL のままだった。
	"patch_policies": "パッチを当てる方針。どの深刻度を自動で承認するかと保守の時間枠が入り、" +
		"他社の方針を止めれば他社のパッチ適用を止められます",
	"patch_jobs": "パッチ適用のジョブ。いつ何台に当てて何台失敗したかが読め、他社のジョブを" +
		"承認できました",
	// migration 607。164 で作られたまま tenant_id も方針も無かった。
	"network_topology_nodes": "ネットワークの節。端末名・IP・OS・部署・重要度が入り、" +
		"他社のネットワークの構成と重要な機器の場所がそのまま読めます",
	"network_topology_edges": "節どうしのつながり。どの機器がどこへ何バイト送ったかが入り、" +
		"他社の通信の経路がそのまま読めます",
	"endpoint_software": "端末にインストールされているソフトウェアの一覧。" +
		"他社が何をどの版で使っているかがそのまま読め、**未パッチの版が" +
		"分かるので攻撃側の下見に直接使えます**。016 で作られたまま 027 の" +
		"マルチテナント化から漏れており、463 まで方針がありませんでした",
	// migration 617。260 で作られたまま tenant_id も方針も無かった。
	"endpoint_groups": "端末グループの定義。名前・ルール（端末名・OS・IP 範囲）・適用する" +
		"方針が入り、他社の端末の分け方と命名が読め、書き換え・削除ができました",
	// migration 601。インシデント詳細の事後検証のタブにサーバを作ったときに
	// RLS 付きで足した表。
	"incident_post_mortems": "インシデントの事後検証。根本原因・影響を受けた" +
		"システムと利用者・教訓・対応項目が入り、他社の侵害の原因と弱点がそのまま読めます",
	// migration 616。125 / 131 / 158 で作られたまま tenant_id も方針も無かった。
	"siem_queries": "保存した検索。何をどう探しているかが入り、他社の調査の狙いが読めます",
	"bas_scenarios": "攻撃シミュレーションのシナリオ。他社がどの攻撃を試そうとしているか" +
		"（＝どこに不安があるか）が読め、書き換え・削除ができました",
	"simulation_runs": "攻撃シミュレーションの実行の予定と結果。対象の端末と、検知できた数・" +
		"できなかった数が入ります",
	// 465 で塞いだ 3 表。**この一連でいちばん実害が大きいのは脆弱性の 2 表**
	// —— 「他社がどの CVE に、どの版で晒されているか」は、攻撃側にとって
	// そのまま下見の結果になります。
	"vulnerabilities": "端末ごとの脆弱性。CVE と未修正の版が並ぶので、" +
		"他社の弱点一覧がそのまま読めます",
	"vulnerability_findings": "同じく脆弱性の発見。状態（対応中・受容など）" +
		"まで持つので、**どこが直っていないか**が読めます",
	"software_inventory_diffs": "日次のソフトウェア差分。いつ何が入った・" +
		"消えたという他社の運用の動きが読めます",
	// 466 で塞いだ表（P4-15 / A-1）。tenant_id を足した時点で
	// tenant_policy_ratchet に捕まったので、同じ migration で塞いでいます。
	"mobile_devices": "MDM 管理下のモバイル端末。所有者のメールアドレスと" +
		"部署、端末名、OS 版、jailbreak/root の有無が並びます。**他社の" +
		"従業員名簿と、そのうちどの端末が無防備かの一覧**になります",
	// migration 564（段階 1）。tenant_id が NULL の行は**全テナント共有**の IOC
	// （運用者・脅威フィード）で、方針は「共有 ∪ 自テナント」を見せる。テナント未設定の
	// 接続は共有だけが見える —— permissiveWhenUnset の抜け道とは逆向き。
	"ioc_entries": "テナントが自分の端末向けに足した IOC。**どの値を追っているか**が" +
		"そのまま他社の調査の手の内になり、手入力の説明には事案の中身が書かれます",
	// migration 568（段階 2 の残り）。方針は ioc_entries と同じ「共有 ∪ 自テナント」
	// （NULL は運用者・パック・SigmaHQ の共有のルール）。
	"rules": "テナントの管理者が自分の端末向けに書いた検知ルール。**何をどの条件で" +
		"追っているか、どこを除外しているか**が読め、他社の検知をすり抜ける方法の下見になります",
	// 463 と同じ漏れ。464 で塞ぎました。
	"software_inventory_snapshots": "その日その端末に何が入っていたかを" +
		"中身ごと持つ日次スナップショット。**他社の資産一覧がそのまま読め**、" +
		"差分の元でもあるので、いつ何が入った・消えたという運用の動きまで追えます",
}

// permissiveWhenUnset は「app.tenant_id が未設定なら全行」の抜け道を持つ
// テーブルです。**空にできていないのは事実なので、数ではなく名前で残します。**
//
// **4 表とも落とし終わりました** (451 / 453 / 454 / 455)。
// 新しく抜け道を持つ表が増えたときは、同じ手順を踏んでください:
//
//  1. `two_tenant_failclosed_test.go` の演習で、落とした世界を先に測る
//  2. 木全体を `-count=1` で走らせる（**結果キャッシュに注意** ——
//     DB の状態は go test の入力に入らないので、前の成功が再利用されます）
//  3. 落ちたのが台帳だけなら、台帳を更新して落とす
//  4. `alreadyFailClosed` にその表を足す —— **足し忘れると、演習の
//     後始末が抜け道を復活させます**
//
// 落ちたのは agents で台帳 2 件、alerts と incidents で 1 件ずつ、
// users で 1 件でした。
//
// **users だけは、落とす前に配線が 1 か所足りませんでした。**
// `authMiddleware` の中の 2 本（`FindByKey` と `UserCache.IsActive`）が
// テナントも名乗りも持たないまま users に届いていました。木を走らせても
// 出ません —— 検査の接続主体がスーパーユーザで、RLS を素通りするからです。
// `users_failclosed_auth_test.go` が `SET ROLE edr_app` の側で測ります。
//
// **読みだけ確かめて落とさないでください。** alerts のとき、名乗った接続が
// そもそも書けなくなっていた（`'system'::uuid` が不正）ことが分かりました
// —— #77 で入れた回帰で、migration 452 で直しました。読みの検査だけでは
// 出ません。`system_claim_insert_test.go` が書きの側を持ちます。
var permissiveWhenUnset = map[string]string{
	// **4 表とも落ちました** —— agents (451) / alerts (453) /
	// incidents (454) / users (455)。ここに 4 表の名前はもうありません。
	//
	// **空になったからといって、この一覧を消さないでください。** 消すと、
	// 抜け道を持つ表が新しく増えたときに書く場所が無くなります。
	// `TestRLSPoliciesMatchWhatWeRecorded` は両方向に落ちます ——
	// 一覧に無い表が抜け道を持っていても、一覧に在る表が持たなくなっても。
	//
	// users がいちばん形が違いました。**認証はテナントを決める前に利用者を
	// 引きます**（鶏と卵）。公開の 5 経路は #79 で `sysAccess` を張って
	// ありましたが、`authMiddleware` の内側にあと 2 本残っていました
	// （`FindByKey` と `UserCache.IsActive`）。詳しくは migration 455 に
	// 書いてあります。

	// uninstall_guards / uninstall_attempts は **もう抜け道を持ちません**
	// (migration 446)。379 は agents / alerts と同じ形で作りましたが、
	// この2表には「テナントを決められない経路」が1つもありませんでした:
	//
	//   管理コンソール  JWT のテナント。単一テナント配備では JWT が持たない
	//                   ので tenantScope が既定テナントに落として ctx にも
	//                   載せます（載せていなかったのが抜け道への落ち先でした）
	//   ハートビート    端末は名乗らないが、agents 行がテナントを持つ
	//   試行の通報      同じく agents 行から。引けなければ既定テナントへ
	//
	// **問い合わせが絞っていることは、方針が絞っていることの代わりに
	// なりません。** WHERE を書き忘れた1本、あるいは新しく足した1本が、
	// 抜け道の下では全テナントを返します。
}

// settingIsNull は「app.tenant_id が未設定なら」の項（pg_get_expr の出力）。
var settingIsNull = regexp.MustCompile(`current_setting\('app\.tenant_id'::text, true\)\)? IS NULL`)

func rlsPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping DB integration tests")
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatalf("接続できません: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

type rlsPolicy struct {
	table  string
	forced bool
	qual   string
}

func livePolicies(t *testing.T, pool *pgxpool.Pool) map[string]rlsPolicy {
	t.Helper()
	rows, err := pool.Query(context.Background(), `
		SELECT c.relname, c.relforcerowsecurity,
		       COALESCE(pg_get_expr(p.polqual, p.polrelid), '')
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		LEFT JOIN pg_policy p ON p.polrelid = c.oid
		WHERE n.nspname = 'public' AND c.relrowsecurity`)
	if err != nil {
		t.Fatalf("方針を読めません: %v", err)
	}
	defer rows.Close()

	out := map[string]rlsPolicy{}
	for rows.Next() {
		var p rlsPolicy
		if err := rows.Scan(&p.table, &p.forced, &p.qual); err != nil {
			t.Fatalf("scan: %v", err)
		}
		out[p.table] = p
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}
	return out
}

func TestRLSPoliciesMatchWhatWeRecorded(t *testing.T) {
	pool := rlsPool(t)
	live := livePolicies(t, pool)

	if len(live) == 0 {
		t.Fatal("RLS を有効にしたテーブルが1つも見つかりません。" +
			"この検査は何も見ていません")
	}

	for table, p := range live {
		reason, known := rlsTables[table]
		if !known {
			t.Errorf("%s が RLS を有効にしていますが、一覧にありません。"+
				"なぜテナント分離が要るのかを rlsTables に書いてください", table)
			continue
		}
		_ = reason

		// FORCE が無いと、所有者ロール（アプリはこれで繋ぎます）は
		// **方針を丸ごと素通りします。** 有効にしただけでは効きません。
		if !p.forced {
			t.Errorf("%s は RLS が FORCE ではありません。アプリは所有者ロールで"+
				"繋ぐので、方針は一度も適用されません", table)
		}
		if p.qual == "" {
			t.Errorf("%s は RLS が有効ですが、方針が1つもありません。"+
				"既定は全拒否なので、読めなくなっています", table)
		}

		// 方針がテナントを見ていること。**これを確かめないと、
		// `USING (true)` —— いちばん緩い方針 —— が「抜け道が無くなった」
		// と報告されます。** 変異で実際にそう出ました: 方針を true に
		// 潰したのに、メッセージは「permissiveWhenUnset から消してください」
		// でした。緩めたことと、絞ったことが同じ姿になっていました。
		if !strings.Contains(p.qual, "tenant_id") {
			t.Errorf("%s の方針が tenant_id を見ていません。"+
				"**テナント分離になっていません**:\n  %s", table, p.qual)
			continue
		}

		// 抜け道は「**app.tenant_id が**未設定（NULL か空）なら全行」。行の列が NULL
		// （`tenant_id IS NULL` ＝ ioc_entries の共有行）は抜け道ではないので、
		// current_setting(...) IS NULL の形だけを数える。以前は "IS NULL" の部分一致で、
		// 共有行を見せる方針まで抜け道と読んでいた。
		permissive := settingIsNull.MatchString(p.qual) ||
			strings.Contains(p.qual, "= ''::text")
		_, recorded := permissiveWhenUnset[table]
		if permissive && !recorded {
			t.Errorf("%s の方針は app.tenant_id が未設定なら全行を許します。"+
				"**新しくこの形を足すなら、なぜ要るのかを permissiveWhenUnset に"+
				"書いてください。** 書けないなら、それは抜け道です:\n  %s",
				table, p.qual)
		}
		if !permissive && recorded {
			t.Errorf("%s は抜け道を持たなくなりました。"+
				"permissiveWhenUnset から消してください", table)
		}

		// 抜け道を持つ表は、**名乗りの項も持っていること**（migration 450）。
		//
		// 抜け道を落とすとき、名乗りの項が無い表は**そのまま 0 行**に
		// なります。落とす側と受ける側は別の migration なので、片方だけ
		// 入った状態が実在します。ここが落ちるのは「まだ落とせない」の
		// 合図です。
		if needsSystemClaim[table] && !strings.Contains(p.qual, "'system'") {
			t.Errorf("%s は抜け道を持ちますが、名乗り（`= 'system'`）の項が"+
				"ありません。**この表だけ、抜け道を落とした瞬間に系が"+
				"0 行になります**:\n  %s", table, p.qual)
		}
	}

	for table := range rlsTables {
		if _, ok := live[table]; !ok {
			t.Errorf("%s を RLS 有効として記録していますが、"+
				"実際には有効ではありません。**テナント分離が外れています**", table)
		}
	}
}

// テナント分離が、方針として正しいこと。
//
// **接続しているロールが誰かに左右されないよう、`SET ROLE edr_app` で
// 測ります。** 既定の接続主体（スーパーユーザ edr）は RLS を無条件で
// 素通りするので、そのまま測ると「方針が壊れている」と「ロールが
// 素通りしている」の区別が付きません。migration 325 が用意している
// 本番用の非スーパーユーザ・ロールで、方針そのものを見ます。
func TestRLSSeparatesTenantsUnderTheAppRole(t *testing.T) {
	pool := rlsPool(t)
	ctx := context.Background()

	tenantA, tenantB := makeTenant(t, pool), makeTenant(t, pool)
	agentA, agentB := seedAgentFor(t, pool, tenantA), seedAgentFor(t, pool, tenantB)

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("接続を取れません: %v", err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SET ROLE edr_app`); err != nil {
		t.Skipf("edr_app ロールがありません（migration 325 未適用）: %v", err)
	}
	defer func() { _, _ = conn.Exec(context.Background(), `RESET ROLE`) }()

	if _, err := conn.Exec(ctx,
		`SELECT set_config('app.tenant_id', $1, false)`, tenantA); err != nil {
		t.Fatalf("app.tenant_id を設定できません: %v", err)
	}

	seen := map[string]bool{}
	rows, err := conn.Query(ctx, `SELECT id::text FROM agents WHERE id = ANY($1::uuid[])`,
		[]string{agentA, agentB})
	if err != nil {
		t.Fatalf("読めません: %v", err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatalf("scan: %v", err)
		}
		seen[id] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}

	if !seen[agentA] {
		t.Error("自分のテナントの端末が見えません。分離が強すぎます")
	}
	if seen[agentB] {
		t.Error("他テナントの端末が見えています。**方針が効いていません**")
	}
}

// テナントを設定しない接続が、agents では **0 行**になること。
//
// **これが fail-closed です**（migration 451）。以前ここは「全部見える」を
// 記録していました —— 抜け道が実在することの写しで、「良い」ではなく
// 「いまこうなっている」の記録でした。落としたので、向きが逆になります。
//
// 取り込み・検知・スケジューラは `store.WithSystemAccess` で名乗るように
// なったので、この 0 行に当たりません。**当たるとしたら、それは名乗り
// 忘れです** —— 忘れたら見えない、が新しい既定です。
func TestAnUnsetConnectionSeesNoAgents(t *testing.T) {
	pool := rlsPool(t)
	ctx := context.Background()

	tenantA, tenantB := makeTenant(t, pool), makeTenant(t, pool)
	agentA, agentB := seedAgentFor(t, pool, tenantA), seedAgentFor(t, pool, tenantB)

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("接続を取れません: %v", err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SET ROLE edr_app`); err != nil {
		t.Skipf("edr_app ロールがありません: %v", err)
	}
	defer func() { _, _ = conn.Exec(context.Background(), `RESET ROLE`) }()

	var n int
	if err := conn.QueryRow(ctx,
		`SELECT count(*) FROM agents WHERE id = ANY($1::uuid[])`,
		[]string{agentA, agentB}).Scan(&n); err != nil {
		t.Fatalf("読めません: %v", err)
	}
	if n != 0 {
		t.Errorf("テナントも名乗りも無い接続に agents が %d 件見えています"+
			"（0 件のはず）。**migration 451 の抜け道除去が効いていません** —— "+
			"「設定し忘れ」と「全テナントを見る権利」がまた同じ形です", n)
	}

	// **行が実在することも確かめます。** 種まきが効いていなくても
	// 「0 件だから合格」になってしまうので、名乗った接続から見えることを
	// 見ます —— 何も無い机を見て「散らかっていない」と言わないために。
	if _, err := conn.Exec(ctx,
		`SELECT set_config('app.tenant_id', 'system', false)`); err != nil {
		t.Fatalf("名乗れません: %v", err)
	}
	if err := conn.QueryRow(ctx,
		`SELECT count(*) FROM agents WHERE id = ANY($1::uuid[])`,
		[]string{agentA, agentB}).Scan(&n); err != nil {
		t.Fatalf("読めません: %v", err)
	}
	if n != 2 {
		t.Fatalf("名乗った接続からも %d 件しか見えません（2件のはず）。"+
			"**種まきが効いていないので、この検査は何も測れていません**", n)
	}
}

// 既定の接続主体が RLS を素通りすることを、記録として固定します。
//
// **方針が正しくても、素通りするロールで繋げば一度も適用されません。**
// migration 325 のコメントが書いているとおり、既定は意図的にこの状態です
// （edr_app は NOLOGIN・パスワード未設定で、切替はオペレータの2手順）。
//
// この検査は良し悪しを言いません。**変わったときに気づくため**にあります ——
// 切り替えたのに気づかない、あるいは切り替えたつもりで戻っている、の
// どちらも落とします。
func TestWhetherTheConnectingRoleBypassesRLSIsRecorded(t *testing.T) {
	pool := rlsPool(t)

	// TEST_DATABASE_URL が誰で繋いでいるか。CI とローカルでは所有者
	// （スーパーユーザ）です。本番で APP_DATABASE_URL に切り替えると
	// edr_app になり、ここが false になります。
	const recordedBypass = true

	var super, bypass bool
	if err := pool.QueryRow(context.Background(),
		`SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user`).
		Scan(&super, &bypass); err != nil {
		t.Fatalf("ロールを読めません: %v", err)
	}
	got := super || bypass
	if got != recordedBypass {
		t.Errorf("接続ロールが RLS を素通りするか = %v（記録は %v）。\n"+
			"true→false なら、テナント分離が実効するようになりました ——"+
			"喜ばしいことなので recordedBypass を false にして、"+
			"docs/security/マルチテナント分離ハードニング.md を更新してください。\n"+
			"false→true なら、**分離が外れています。**", got, recordedBypass)
	}
}

func seedAgentFor(t *testing.T, pool *pgxpool.Pool, tenant string) string {
	t.Helper()
	id := uuid.NewString()
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO agents (id, hostname, os_type, status, source, settings, tenant_id)
		 VALUES ($1, $2, 'linux', 'online', 'agent', '{}'::jsonb, $3)`,
		id, "rls-"+id[:8], tenant); err != nil {
		t.Fatalf("エージェントを作れません: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM agents WHERE id = $1`, id)
	})
	return id
}
