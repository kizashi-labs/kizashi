package store

import (
	"context"
	"fmt"
	"time"

	"github.com/edr-platform/server/internal/agentstatus"
)

// ─── ウォッチドッグの状態（migration 475） ─────────────────────────────
//
// ウォッチドッグの自己更新 (#1079 / #1090) は、据え付けに失敗したことを端末の
// ログにしか残していなかった。**サーバからは「更新に失敗している端末が何台
// あるか」を数えられない** —— #1076 で踏んだ「端末だけが知っている失敗」の型
// そのものである。ここはその報告先。

// WatchdogStatus は端末が報告してくるウォッチドッグの状態。
//
// Version は**空でありうる**。`-X main.version` が効いていない実体が実際に
// 出回っていたので、新旧の判定は SHA256 で行う（そちらは必ず取れる）。
type WatchdogStatus struct {
	Version string
	SHA256  string
	// Error 以下は据え付けに失敗したときだけ入る。空文字なら「失敗の記録なし」
	// で、その端末の記録を消す（直った端末が失敗したままに見えないように）。
	Error       string
	ErrorSHA256 string
	ErrorAt     *time.Time
}

// UpsertWatchdogStatus は 1 端末分の報告を書く。
//
// **失敗の記録は上書き。** 履歴表にしなかったのは、知りたいのが「いま失敗して
// いる端末が何台あるか」だからで、そこに要るのは最新の状態だけである
// （migration 475 のコメント参照）。
func (s *AgentStore) UpsertWatchdogStatus(ctx context.Context, agentID string, st WatchdogStatus) error {
	var errMsg, errSHA any
	var errAt any
	if st.Error != "" {
		errMsg = st.Error
		errSHA = nullIfEmpty(st.ErrorSHA256)
		if st.ErrorAt != nil {
			errAt = *st.ErrorAt
		} else {
			errAt = time.Now().UTC()
		}
	}

	_, err := s.pool.Exec(ctx,
		`UPDATE agents
		    SET watchdog_version             = $2,
		        watchdog_sha256              = $3,
		        watchdog_status_at           = NOW(),
		        watchdog_update_error        = $4,
		        watchdog_update_error_sha256 = $5,
		        watchdog_update_error_at     = $6
		  WHERE id = $1::uuid`,
		agentID, nullIfEmpty(st.Version), nullIfEmpty(st.SHA256), errMsg, errSHA, errAt)
	if err != nil {
		return fmt.Errorf("ウォッチドッグ状態の更新: %w", err)
	}
	return nil
}

// WatchdogUpdateFailure は「更新に失敗している端末」1 件。
type WatchdogUpdateFailure struct {
	AgentID     string     `json:"agent_id"`
	Hostname    string     `json:"hostname"`
	OSType      string     `json:"os_type"`
	Version     string     `json:"watchdog_version,omitempty"`
	SHA256      string     `json:"watchdog_sha256,omitempty"`
	Error       string     `json:"error"`
	ErrorSHA256 string     `json:"error_sha256,omitempty"`
	ErrorAt     *time.Time `json:"error_at,omitempty"`
	// LastSeen は最後に連絡があった時刻。
	//
	// **失敗した直後に連絡が途絶えた端末は、いちばん重い形である。**
	// 自己検査を通ったが監督ループで落ちる実体を据えると、systemd は 5 秒で
	// 見放し、端末にはウォッチドッグもエージェントも残らない（設計メモ §9-C
	// で実測）。外形は「オフラインになった」だけで他と区別がつかないので、
	// 失敗の隣に最後の連絡を置いて見分けられるようにする。
	LastSeen *time.Time `json:"last_seen,omitempty"`
}

// WatchdogSummary は「数えられるようにする」ための集計。
//
// Reporting/Silent を分けてあるのは、**0 件には 2 つの意味がある**から:
// 「失敗していない」と「そもそも報告してこない（自己更新に対応していない
// 古いエージェント）」は別の状態で、後者を成功と読むと**配れていないことが
// 成功に見える**。
type WatchdogSummary struct {
	Total     int                     `json:"total"`
	Reporting int                     `json:"reporting"`
	Silent    int                     `json:"silent"`
	Stale     int                     `json:"stale"`
	Failing   int                     `json:"failing"`
	Failures  []WatchdogUpdateFailure `json:"failures"`
	// Unsupervised は**ウォッチドッグの監督下にない**と報告してきた端末。
	// Failing には数えない —— 据え付けに失敗したのではなく、据える者がいない。
	// エージェントはこの端末では更新を適用しない（適用すると誰も起こし直さず
	// 端末が黙る。2026-09-29 の RHEL 機）ので、**自動更新は永久に入らない**。
	// Reporting の内数。
	Unsupervised       int                     `json:"unsupervised"`
	UnsupervisedAgents []WatchdogUpdateFailure `json:"unsupervised_agents"`
	// PackageManaged は**パッケージ（deb / rpm）で入れたので自己更新しない**と
	// 報告してきた端末（台帳 P1-13）。Failing には数えない —— 失敗ではなく、
	// 更新の経路が apt / yum に移っている。自動更新では入らないので、版を上げる
	// にはパッケージを更新する。Reporting の内数。
	PackageManaged       int                     `json:"package_managed"`
	PackageManagedAgents []WatchdogUpdateFailure `json:"package_managed_agents"`
	// SilentAfterUpdate は**更新を提示した直後に連絡が途絶え、版も変わって
	// いない**端末（migration 509）。外形は「オフライン」と同じだが、原因が
	// 更新にある。ウォッチドッグの居ない修正前のエージェント、入れ替えそのものに
	// 失敗した端末がここに出る（agent_update_offer.go）。
	SilentAfterUpdate       int                 `json:"silent_after_update"`
	SilentAfterUpdateAgents []SilentAfterUpdate `json:"silent_after_update_agents"`
	// UpdateAborted は**エージェント自身の更新が中止され続けている**端末
	// （migration 517）。Failing（ウォッチドッグの据え付けの失敗）とも
	// Unsupervised（据える者がいない）とも別の事実で、端末は動いているが
	// 更新は入らない。2026-10-01 の RHEL 検証端末は 4 日間ここにいたが、
	// 当時は端末のログにしか無かった。Total の内訳ではない。
	UpdateAborted       int                `json:"update_aborted"`
	UpdateAbortedAgents []AgentUpdateAbort `json:"update_aborted_agents"`
	// UnreleasedVersion は**配布していない版を名乗る端末**（手ビルド・版の
	// 入っていないビルド・配布の記録に無い版）。Total の内訳ではない。
	UnreleasedVersion       int                      `json:"unreleased_version"`
	UnreleasedVersionAgents []UnreleasedAgentVersion `json:"unreleased_version_agents"`
	// ReleasedVersions は照合に使った版。**空なら「配布していない版」は判定して
	// いない**（dev / placeholder / unknown だけを数えている）。0 台と区別するために返す。
	ReleasedVersions []string `json:"released_versions"`
	// ReleaseReferenceError は照合先（署名済みマニフェスト）を取れなかった理由。
	// 空でないとき、その版を名乗る端末も「配布していない版」に数えられうる。
	ReleaseReferenceError string `json:"release_reference_error,omitempty"`
}

// UnsupervisedPrefix はエージェントが「監督者なし」を報告するときの書き出し
// （agent/internal/updater の UnsupervisedPrefix と同じ文字列）。据え付けの
// 失敗とはここで見分ける。
const UnsupervisedPrefix = "ウォッチドッグの監督下にありません"

// PackageManagedPrefix はエージェントが「パッケージ管理下なので自己更新しない」を
// 報告するときの書き出し（agent/internal/updater の PackageManagedPrefix と同じ）。
const PackageManagedPrefix = "パッケージ管理下の端末です"

// WatchdogStaleAfter は「もう端末として数えない」無沙汰の長さ。
//
// **Silent から古い登録を外すためにある。** Silent が答えるのは
// 「手で入れ替えれば更新が届くようになる端末は何台か」で、**とうに居ない
// 登録を混ぜるとその数が永久に減らない**（実測: 4 台中 2 台が 5 か月前に
// 最後の連絡がある `0.1.0` の登録で、silent 3 のうち 2 がそれだった）。
//
// 外した分は捨てずに Stale として別に数える。黙って落とすと、
// **数が減ったことが進捗に見える** —— この repo が何度も踏んだ型である。
//
// 7 日なのは、更新確認が 1 時間周期で、1 週間音沙汰が無い端末は
// 「入れ替えに行ける相手」ではないため。連絡が戻れば自動的に Silent へ戻る。
const WatchdogStaleAfter = 7 * 24 * time.Hour

// WatchdogUpdateSummary は集計と、失敗している端末の一覧（最大 limit 件）に、
// エージェント更新の中止と、配布していない版を名乗る端末を加えて返す。
// released は段階配布の記録のほかに「配った」とみなす版（署名済みマニフェストの
// 版・提示している版）。nil なら段階配布の記録だけで照合する。
func (s *AgentStore) WatchdogUpdateSummary(ctx context.Context, limit int, released []string) (*WatchdogSummary, error) {
	sum, err := s.watchdogUpdateSummary(ctx, limit)
	if err != nil {
		return nil, err
	}
	if sum.UpdateAborted, sum.UpdateAbortedAgents, err = s.UpdateAbortedAgents(ctx, limit); err != nil {
		return nil, err
	}
	history, err := s.DistributedAgentVersions(ctx)
	if err != nil {
		return nil, err
	}
	sum.ReleasedVersions = NormalizeReleaseVersions(released, history)
	if sum.UnreleasedVersion, sum.UnreleasedVersionAgents, err =
		s.UnreleasedVersionAgents(ctx, sum.ReleasedVersions, limit); err != nil {
		return nil, err
	}
	return sum, nil
}

func (s *AgentStore) watchdogUpdateSummary(ctx context.Context, limit int) (*WatchdogSummary, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}

	sum := &WatchdogSummary{Failures: []WatchdogUpdateFailure{}, UnsupervisedAgents: []WatchdogUpdateFailure{},
		PackageManagedAgents: []WatchdogUpdateFailure{}}

	// **Silent だけを last_seen で足切りする。**
	//
	// Failing は切らない。据え付けに失敗した端末が**その失敗のせいで**連絡を
	// 絶つ経路が実在するので（§9-C）、無沙汰を理由に落とすと、いちばん重い
	// 失敗がいちばん先に見えなくなる。
	//
	// Total = Reporting + Silent + Stale が常に成り立つ。
	if err := s.pool.QueryRow(ctx, `
		SELECT COUNT(*),
		       COUNT(*) FILTER (WHERE watchdog_status_at IS NOT NULL),
		       COUNT(*) FILTER (WHERE watchdog_status_at IS NULL
		                          AND last_seen IS NOT NULL
		                          AND last_seen > NOW() - $1::interval),
		       COUNT(*) FILTER (WHERE watchdog_status_at IS NULL
		                          AND (last_seen IS NULL
		                               OR last_seen <= NOW() - $1::interval)),
		       COUNT(*) FILTER (WHERE watchdog_update_error IS NOT NULL
		                          AND NOT starts_with(watchdog_update_error, $2)
		                          AND NOT starts_with(watchdog_update_error, $3)),
		       COUNT(*) FILTER (WHERE starts_with(watchdog_update_error, $2)),
		       COUNT(*) FILTER (WHERE starts_with(watchdog_update_error, $3))
		  FROM agents
		 WHERE `+agentstatus.NotGoneSQL, WatchdogStaleAfter.String(), UnsupervisedPrefix, PackageManagedPrefix).
		Scan(&sum.Total, &sum.Reporting, &sum.Silent, &sum.Stale, &sum.Failing, &sum.Unsupervised,
			&sum.PackageManaged); err != nil {
		return nil, fmt.Errorf("ウォッチドッグ状態の集計: %w", err)
	}

	var err error
	// starts_with を使うのは、LIKE だと `\` がエスケープとして読まれるため
	// （migration 460 がそれで 0 行に当たった）。
	if sum.Failures, err = s.watchdogErrorRows(ctx,
		`watchdog_update_error IS NOT NULL AND NOT starts_with(watchdog_update_error, $2)
		 AND NOT starts_with(watchdog_update_error, $3)`, limit); err != nil {
		return nil, fmt.Errorf("失敗している端末の取得: %w", err)
	}
	if sum.UnsupervisedAgents, err = s.watchdogErrorRows(ctx,
		`starts_with(watchdog_update_error, $2) AND $3::text IS NOT NULL`, limit); err != nil {
		return nil, fmt.Errorf("監督者の居ない端末の取得: %w", err)
	}
	if sum.PackageManagedAgents, err = s.watchdogErrorRows(ctx,
		`starts_with(watchdog_update_error, $3) AND $2::text IS NOT NULL`, limit); err != nil {
		return nil, fmt.Errorf("パッケージ管理下の端末の取得: %w", err)
	}
	if sum.SilentAfterUpdate, sum.SilentAfterUpdateAgents, err = s.SilentAfterUpdateAgents(ctx, limit); err != nil {
		return nil, err
	}
	return sum, nil
}

// watchdogErrorRows は where に当たる端末を新しい順に返す。where は $2 で
// UnsupervisedPrefix を、$3 で PackageManagedPrefix を参照する。**どちらも必ず
// 参照すること**（参照しない引数は型が決まらず、PostgreSQL が断る）。
// where には呼び出し側の固定文字列のみを渡すこと。
func (s *AgentStore) watchdogErrorRows(ctx context.Context, where string, limit int) ([]WatchdogUpdateFailure, error) {
	// #nosec G202 -- where は watchdogUpdateSummary に書いた定数だけ
	rows, err := s.pool.Query(ctx, `
		SELECT id::text,
		       COALESCE(hostname, ''),
		       COALESCE(os_type, ''),
		       COALESCE(watchdog_version, ''),
		       COALESCE(watchdog_sha256, ''),
		       watchdog_update_error,
		       COALESCE(watchdog_update_error_sha256, ''),
		       watchdog_update_error_at,
		       last_seen
		  FROM agents
		 WHERE `+where+`
		 ORDER BY watchdog_update_error_at DESC NULLS LAST
		 LIMIT $1`, limit, UnsupervisedPrefix, PackageManagedPrefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []WatchdogUpdateFailure{}
	for rows.Next() {
		var f WatchdogUpdateFailure
		if err := rows.Scan(&f.AgentID, &f.Hostname, &f.OSType, &f.Version, &f.SHA256,
			&f.Error, &f.ErrorSHA256, &f.ErrorAt, &f.LastSeen); err != nil {
			return nil, fmt.Errorf("読み取り: %w", err)
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("走査: %w", err)
	}
	return out, nil
}
