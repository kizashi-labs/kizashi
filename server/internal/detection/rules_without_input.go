package detection

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// CurateDB is the slice of *pgxpool.Pool that CurateService and RulesWithoutInput
// need (so a pool satisfies it directly, and tests can fake it).
//
// curate_service.go から移した。curate は公開版に無いが、RulesWithoutInput（ここ）は
// 公開版にもあるので、curate 側に置くと公開版の server がビルドできない。
type CurateDB interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// 有効な Sigma ルールのうち、入力になるイベント種別が窓の中で 1 件も
// 届いていないものを数える（P1-22 項目 1）。
//
// ★**以前は手で叩くコマンド（curate-analyze -inputs）からしか呼ばれて
// いなかった。** 端末側の ETW の見張りは「何も届かない」しか見ない。
// 「届いているのに何も送出しない」形 —— Kernel-File が NPFS を出さず
// pipe_created が 8 か月ゼロだった件 —— はここでしか捕まらないのに、
// 誰も回していなかった。CurateScheduler が定期的に呼び、メトリクスにする。

// RuleWithoutInput は入力が届いていない有効ルール 1 本。
type RuleWithoutInput struct {
	ID, Name, Category string
	Severity           int
	AutoIsolate        bool
}

// Grave は、黙っていると被害が大きいもの（sev 8 以上か自動隔離つき）。
func (r RuleWithoutInput) Grave() bool { return r.Severity >= 8 || r.AutoIsolate }

// InputCoverage は 1 回の測定の結果。
type InputCoverage struct {
	Observed    []string           // 窓の中で観測されたイベント種別
	Total       int                // 有効な sigma ルールの本数
	Unparseable int                // YAML が読めず判定できなかった本数（落とさない）
	Dead        []RuleWithoutInput // 入力が届いていないもの（除外を除く）
	Exempt      []RuleWithoutInput // 入力が来ないのが設計どおりのもの
	FromGapOnly []string           // 集計にはまだ無く、events の補完でだけ見えた種別
}

// categoriesWithoutInputByDesign は、入力が来ないのが設計どおりのカテゴリと理由。
//
// **ここに足すのは「来ないのが正しい」ものだけ。** 「最近たまたま来ない」
// ものを足すと、壊れた入力源を黙らせることになる。
var categoriesWithoutInputByDesign = map[string]string{
	// どちらも改ざん・攻撃が起きたときだけ出る。静かな端末ではゼロが正しい。
	// **「未出荷だから」ではない**: agent-ebpf.yml が `-tags "ebpf prevention"` の
	// -ebpf 版を配っており、RHEL 機で両方のセンサーが起動している（台帳 P1-22、
	// 2026-11-17 実測）。11-03 以降の host_integrity のゼロは、systemd の誤報を
	// 止めた #1721〜#1723 が届いた結果。
	"tamper":         "改ざんを検知したときだけ出る。静かな端末ではゼロが正しい（台帳 P1-22）",
	"host_integrity": "カーネルモジュール・namespace・capability の不審な操作があったときだけ出る。systemd 由来の誤報は #1721〜#1723 で止めた（台帳 P1-22）",
	// ★**1.4.56 から、静かな端末ではゼロが正しくなった（2026-12-08）。**
	//
	// それまで届いていた create_remote_thread は、ほぼすべて「子プロセスの
	// 最初のスレッド」（親が子を立てるたびに出る、注入ではないもの）だった。
	// 1.4.56 がそれを端末で捨て切ったので、検証機 4 台の送出は 12-07 03:00Z を
	// 最後に 0 件になった（30 日で本物の注入は試験の 2 件だけ）。除外しないと、
	// 7 日窓が空いた時点で sev 9 の Process Hollowing を「入力なし」と数え、
	// EDRGraveRulesWithoutInput が常時鳴る。
	//
	// **センサーの死は端末側が見ている。** RemoteThread の ETW セッションは
	// `registerETWLiveness` で、**捨てる前に数えた件数**（remoteThreadETWDelivered）
	// を 30 分見張る。105 日黙ったキーワードの 1 桁誤り（0x2 の形）はこちらで
	// 赤になり、劣化アラートとしてサーバに届く。この前提は
	// rules_without_input_exempt_premise_test.go が agent のソースで確かめる。
	//
	// **見えなくなるのは「届いているのに、門が本物の注入まで捨てる」形だけ。**
	// それは agent の「リモートスレッドの判定実績」（10 分ごとのログ）でしか
	// 分からない。
	"create_remote_thread": "1.4.56 から子プロセスの最初のスレッドを端末で捨てるので、注入が起きたときだけ出る。ETW が何も届けない形は端末側の 30 分の見張り（捨てる前の件数）が劣化アラートにする（台帳 P1-22）",
}

// ErrNoObservedEventTypes は、窓の中で観測された種別が 0 件のとき。
// 「全部届いている」ではなく、events_hourly が読めていない。
var ErrNoObservedEventTypes = errors.New("観測されたイベント種別が 0 件です（events_hourly が読めていない）")

// ErrAggregateStale は、events_hourly の最新の枠が古すぎるとき（連続集計が
// 止まっている）。古い集計で判定すると、**届いている種別を「入力なし」と
// 報告する**ので、判定を出さない。
var ErrAggregateStale = errors.New("events_hourly の最新の枠が古すぎます（連続集計が止まっている）")

// ErrGapEmpty は、集計の後ろの隙間を events から読んで 0 行だったとき。
// 「補えなかった」と「その種別が無い」を混ぜない（events は RLS のビューで、
// 名乗らない接続は 0 行を返す）。端末が 1 台も送っていないときもここに来る。
var ErrGapEmpty = errors.New("集計の後ろの隙間を events から読むと 0 行でした（名乗りが効いていないか、端末が送っていない）")

// maxAggregateLag は、集計の最新の枠の古さの上限。測定の周期（6 時間）の
// 2 倍で、EDRRulesInputCheckStale（13 時間）と揃えてある。
const maxAggregateLag = 12 * time.Hour

// ErrNoEnabledSigmaRules は、有効な sigma ルールが 0 本のとき。
// 「問題なし」ではなく、ルールが読めていない。
var ErrNoEnabledSigmaRules = errors.New("有効な sigma ルールが 0 本です（rules が読めていない）")

// RulesWithoutInput は windowDays 日の窓で測る。
func RulesWithoutInput(ctx context.Context, db CurateDB, windowDays int) (InputCoverage, error) {
	var cov InputCoverage
	if windowDays <= 0 {
		return cov, fmt.Errorf("窓は 1 日以上: %d", windowDays)
	}
	// ★**集計の遅れを先に測る（2026-11-16）。** events_hourly は連続集計で、
	// 実測で約 3 時間遅れていた（最新の枠 08:00、時刻 10:50）。09:57 から届いて
	// いた pipe_created を「入力なし」と数え、発火しえないルールとして警報した。
	// 古すぎれば判定を出さず（①）、最新の枠より後ろは events で補う（②）。
	lagSecs, latest, err := aggregateLag(ctx, db)
	if err != nil {
		return cov, err
	}
	if lagSecs < 0 || time.Duration(lagSecs)*time.Second > maxAggregateLag {
		return cov, fmt.Errorf("%w: 最新の枠 %q（上限 %s）", ErrAggregateStale, latest, maxAggregateLag)
	}

	obsRows, err := db.Query(ctx,
		`SELECT DISTINCT event_type FROM events_hourly
		  WHERE bucket > now() - make_interval(days => $1)`, windowDays)
	if err != nil {
		return cov, fmt.Errorf("観測された種別の取得: %w", err)
	}
	for obsRows.Next() {
		var et string
		if err := obsRows.Scan(&et); err != nil {
			obsRows.Close()
			return cov, fmt.Errorf("観測された種別の読み取り: %w", err)
		}
		if et != "" {
			cov.Observed = append(cov.Observed, et)
		}
	}
	obsRows.Close()
	if err := obsRows.Err(); err != nil {
		return cov, fmt.Errorf("観測された種別の取得: %w", err)
	}
	if len(cov.Observed) == 0 {
		return cov, ErrNoObservedEventTypes
	}
	// ② 最新の枠（の始まり）から今までを events で補う。数時間ぶんなので
	// 時刻の索引に当たる。**0 行なら補えていない**として判定を出さない。
	gap, err := eventTypesSince(ctx, db, lagSecs)
	if err != nil {
		return cov, err
	}
	if len(gap) == 0 {
		return cov, ErrGapEmpty
	}
	seen := map[string]bool{}
	for _, et := range cov.Observed {
		seen[et] = true
	}
	for _, et := range gap {
		if !seen[et] {
			seen[et] = true
			cov.Observed = append(cov.Observed, et)
			cov.FromGapOnly = append(cov.FromGapOnly, et)
		}
	}
	sort.Strings(cov.Observed)
	sort.Strings(cov.FromGapOnly)

	ruleRows, err := db.Query(ctx,
		`SELECT id::text, coalesce(name,''), coalesce(severity,0), coalesce(auto_isolate,false), content
		   FROM rules WHERE enabled AND type='sigma'`)
	if err != nil {
		return cov, fmt.Errorf("有効ルールの取得: %w", err)
	}
	for ruleRows.Next() {
		var r RuleWithoutInput
		var content string
		if err := ruleRows.Scan(&r.ID, &r.Name, &r.Severity, &r.AutoIsolate, &content); err != nil {
			ruleRows.Close()
			return cov, fmt.Errorf("有効ルールの読み取り: %w", err)
		}
		cov.Total++
		// ★`RuleCategory` は使わない。category が無いときに実在しない名前を
		// 返し、常に「入力なし」になる（2026-11-16、Codex の指摘）。
		cat, parsed := RuleLogsourceCategory(content)
		if !parsed {
			cov.Unparseable++
			continue
		}
		if CategoryHasInput(cov.Observed, cat) {
			continue
		}
		r.Category = cat
		if _, byDesign := categoriesWithoutInputByDesign[cat]; byDesign {
			cov.Exempt = append(cov.Exempt, r)
			continue
		}
		cov.Dead = append(cov.Dead, r)
	}
	ruleRows.Close()
	if err := ruleRows.Err(); err != nil {
		return cov, fmt.Errorf("有効ルールの取得: %w", err)
	}
	if cov.Total == 0 {
		return cov, ErrNoEnabledSigmaRules
	}
	bySeverity := func(s []RuleWithoutInput) {
		sort.Slice(s, func(i, j int) bool {
			if s[i].Severity != s[j].Severity {
				return s[i].Severity > s[j].Severity
			}
			return s[i].Name < s[j].Name
		})
	}
	bySeverity(cov.Dead)
	bySeverity(cov.Exempt)
	return cov, nil
}

// ExemptReason は、除外されたカテゴリの理由を返す。
func ExemptReason(category string) string { return categoriesWithoutInputByDesign[category] }

// aggregateLag は、events_hourly の最新の枠の始まりから今までの秒数と、
// その枠（表示用）を返す。枠が 1 つも無ければ -1。
func aggregateLag(ctx context.Context, db CurateDB) (int, string, error) {
	rows, err := db.Query(ctx,
		`SELECT COALESCE(EXTRACT(EPOCH FROM now() - max(bucket))::int, -1),
		        COALESCE(to_char(max(bucket) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI"Z"'), '')
		   FROM events_hourly`)
	if err != nil {
		return 0, "", fmt.Errorf("集計の遅れの取得: %w", err)
	}
	defer rows.Close()
	lag, latest := -1, ""
	if rows.Next() {
		if err := rows.Scan(&lag, &latest); err != nil {
			return 0, "", fmt.Errorf("集計の遅れの読み取り: %w", err)
		}
	}
	return lag, latest, rows.Err()
}

// eventTypesSince は、直近 secs 秒に events に届いた種別を返す。
//
// ★**events は RLS のビュー。** 名乗らない接続（app.tenant_id が空）は 0 行を
// 返す。呼び出し側は store.WithSystemAccess の ctx か、SET した接続を渡すこと。
func eventTypesSince(ctx context.Context, db CurateDB, secs int) ([]string, error) {
	rows, err := db.Query(ctx,
		`SELECT DISTINCT event_type FROM events
		  WHERE time >= now() - make_interval(secs => $1::int)`, secs)
	if err != nil {
		return nil, fmt.Errorf("集計の後ろの隙間の取得: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var et string
		if err := rows.Scan(&et); err != nil {
			return nil, fmt.Errorf("集計の後ろの隙間の読み取り: %w", err)
		}
		if et != "" {
			out = append(out, et)
		}
	}
	return out, rows.Err()
}
