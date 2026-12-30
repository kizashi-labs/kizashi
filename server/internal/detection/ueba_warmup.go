package detection

import (
	"context"
	"strings"
	"time"

	"github.com/edr-platform/server/internal/ml"
	"github.com/edr-platform/server/internal/store"
)

// UEBA プロファイルはメモリ上にしかなく、プロセスが再起動すると消えます。
// 半減期 24h の減衰を入れた後も、デプロイのたびにボードが 0 から積み直しに
// なるのは変わりません（2026-09-09 の反映直後に実際にそうなりました）。
//
// **スナップショット用の表は作りません。** プロファイルは
// enrichAnomalyScore を通ったアラートだけから決まり、その材料
// （agent_id / title / mitre_technique / created_at）はすべて alerts に
// 残っています。派生状態を別の表に二重に持つと、
//
//   - detection は 2 レプリカあり、同じ行を互いに上書きする
//   - 保存形式のずれ（版が違う、列を足し忘れる）が新しい壊れ方を持ち込む
//   - どちらが正なのかが増える（このリポジトリで何度も踏んでいる形）
//
// という問題が付いてきます。alerts から作り直せば正は 1 つのままで、
// 2 つのレプリカは同じ入力から同じ状態に収束します。

// UEBAWarmUpRow は作り直しに使うアラート 1 件です。列はすべて alerts のもの。
type UEBAWarmUpRow struct {
	AgentID   string
	Title     string
	MITRETech string
	CreatedAt time.Time
}

// uebaRiskFeatures はアラート 1 件から UEBA の特徴量を作ります。
//
// **ライブ経路 (enrichAnomalyScore) と作り直し (WarmUpUEBAProfiles) の両方が
// ここを呼びます。** 以前は enrichAnomalyScore の中に直接書いてあり、作り直しを
// 足すなら写す必要がありました。写すと必ず片方だけ直る日が来ます —— このリポジトリ
// では検知ルールでも抑制条件でも同じことが起きています。
func uebaRiskFeatures(mitreTech, title string, ts time.Time) ml.UserBehaviorFeatures {
	hour := ts.Hour()
	tag := strings.ToLower(mitreTech + " " + title)
	feat := ml.UserBehaviorFeatures{
		LoginHour:  hour,
		NewAlerts:  1,
		IsOffHours: hour < 6 || hour >= 22,
		PrivilegeEscal: strings.Contains(tag, "privilege") || strings.Contains(tag, "権限昇格") ||
			strings.Contains(tag, "t1068") || strings.Contains(tag, "t1134") || strings.Contains(tag, "t1548"),
		MassDownload: strings.Contains(tag, "exfil") || strings.Contains(tag, "collection") ||
			strings.Contains(tag, "t1048") || strings.Contains(tag, "大量"),
	}
	if strings.Contains(tag, "brute") || strings.Contains(tag, "t1110") ||
		strings.Contains(tag, "login_failed") || strings.Contains(tag, "ログイン失敗") {
		feat.FailedLogins = 1
	}
	return feat
}

// WarmUpUEBAProfiles replays recent alerts into the scorer so a restarted
// process resumes with the risk it had, instead of starting from zero.
//
// rows は created_at の昇順であること（呼び出し側の SQL が ORDER BY します）。
// 各行はその**アラートの時刻**で足すので、減衰がそのまま効き、再起動前と
// 同じ値に戻ります。返り値は反映した件数。
func WarmUpUEBAProfiles(scorer *ml.UEBAScorer, rows []UEBAWarmUpRow) int {
	if scorer == nil {
		return 0
	}
	n := 0
	for _, r := range rows {
		if r.AgentID == "" || r.CreatedAt.IsZero() {
			continue
		}
		scorer.UpdateProfileAt(r.AgentID, "agent", uebaRiskFeatures(r.MITRETech, r.Title, r.CreatedAt), r.CreatedAt)
		n++
	}
	return n
}

// UEBAWarmUpWindow は作り直しに使う遡り幅です。
//
// 半減期の 3 倍。それより古いアラートの寄与は 2^-3 = 12.5% 以下で、
// 遡る行数だけが増えます。半減期を変えたらここも連動します。
func UEBAWarmUpWindow(halfLife time.Duration) time.Duration {
	if halfLife <= 0 {
		halfLife = ml.DefaultUEBAHalfLife
	}
	return 3 * halfLife
}

// RebuildUEBAScorer は rows（created_at の昇順）から新しい UEBAScorer を作る。
//
// api の /admin/ml/ueba-scores は、要求者のテナントのアラートだけをこれに通して
// 点数を出す。作り方は detection の起動時の作り直し・ライブ経路と同じ関数
// （WarmUpUEBAProfiles → uebaRiskFeatures）なので、detection が付けた点数と
// ずれない。detection は Isolation Forest を学習させないので、ここでも
// 学習させない（させると api だけ点数が変わる）。
func RebuildUEBAScorer(rows []UEBAWarmUpRow, halfLife time.Duration) *ml.UEBAScorer {
	scorer := ml.NewUEBAScorer()
	scorer.SetHalfLife(halfLife)
	WarmUpUEBAProfiles(scorer, rows)
	return scorer
}

// TenantUEBASource は、テナントのアラートを rowsFor で読み、RebuildUEBAScorer で
// 作り直した点数の上位を返す ml.UEBASource を組む。遡る幅は起動時の作り直しと
// 同じ UEBAWarmUpWindow。
func TenantUEBASource(
	rowsFor func(ctx context.Context, tenantID string, since time.Time) ([]store.UEBAAlertRow, error),
	halfLife time.Duration,
) ml.UEBASource {
	return func(ctx context.Context, tenantID string, n int) ([]ml.UserProfile, error) {
		since := time.Now().Add(-UEBAWarmUpWindow(halfLife))
		raw, err := rowsFor(ctx, tenantID, since)
		if err != nil {
			return nil, err
		}
		rows := make([]UEBAWarmUpRow, 0, len(raw))
		for _, r := range raw {
			rows = append(rows, UEBAWarmUpRow{AgentID: r.AgentID, Title: r.Title, MITRETech: r.MITRETech, CreatedAt: r.CreatedAt})
		}
		return RebuildUEBAScorer(rows, halfLife).GetTopRiskyEntities(n), nil
	}
}
