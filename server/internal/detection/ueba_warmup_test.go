package detection

import (
	"math"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/ml"
)

// 作り直しの正しさは「再起動前と同じ値に戻るか」で測る。件数やログでは測れない
// —— 流し込みが 0 件でも「作り直しました alerts=0」は出るし、時刻を取り違えても
// 件数だけは合う。ここでは 2 つのスコアラーを突き合わせる。
//
// 時刻は実時刻からの相対で組む。スコアラーに時計の差し替え口を開けると、
// 本番コードに検査のためだけの入口が残るため。

type warmUpCase struct {
	agentID string
	title   string
	mitre   string
	age     time.Duration // いまから何前のアラートか
}

func (c warmUpCase) row(now time.Time) UEBAWarmUpRow {
	return UEBAWarmUpRow{
		AgentID: c.agentID, Title: c.title, MITRETech: c.mitre,
		CreatedAt: now.Add(-c.age),
	}
}

// 作り直したプロファイルは、落ちずに動き続けた場合と同じスコアになる。
//
// 比較相手はライブ経路と同じ呼び出しを手で書いたもの（enrichAnomalyScore が
// やっているのと同じ「uebaRiskFeatures を作って、そのアラートの時刻で足す」）。
// 作り直し側が entityType を取り違える / 行を落とす / 順序を崩すと外れる。
func TestWarmUpReproducesLiveScore(t *testing.T) {
	now := time.Now()
	cases := []warmUpCase{
		{"agent-1", "権限昇格の疑い", "T1068", 48 * time.Hour},
		{"agent-1", "不審なプロセス", "T1059", 41 * time.Hour},
		{"agent-1", "ログイン失敗の多発", "T1110", 30 * time.Hour},
		{"agent-1", "探索コマンドのバースト", "T1082", 17 * time.Hour},
		{"agent-2", "大量ダウンロード", "T1048", 9 * time.Hour},
	}

	// (a) 落ちずに動き続けた側。
	live := ml.NewUEBAScorer()
	for _, c := range cases {
		r := c.row(now)
		live.UpdateProfileAt(r.AgentID, "agent", uebaRiskFeatures(r.MITRETech, r.Title, r.CreatedAt), r.CreatedAt)
	}

	// (b) 再起動して alerts から作り直した側。
	restarted := ml.NewUEBAScorer()
	rows := make([]UEBAWarmUpRow, 0, len(cases))
	for _, c := range cases {
		rows = append(rows, c.row(now))
	}
	if n := WarmUpUEBAProfiles(restarted, rows); n != len(cases) {
		t.Fatalf("作り直した件数が %d でした（%d 件を期待）", n, len(cases))
	}

	for _, id := range []string{"agent-1", "agent-2"} {
		want := live.GetRiskScore(id)
		got := restarted.GetRiskScore(id)
		if want <= 0 {
			t.Fatalf("%s: 稼働側のスコアが %v で、比較になりません", id, want)
		}
		if math.Abs(got-want) > 0.01 {
			t.Errorf("%s: 作り直し後 %.4f、稼働し続けた場合 %.4f。"+
				"再起動前の値に戻っていません", id, got, want)
		}
	}
}

// 「いま」で足すと、3 日前のアラートが全部いまの出来事になって高く出る。
// 作り直しで一番やりがちな間違い（イベント時刻を捨てる）を縛る。
func TestWarmUpUsesEventTimeNotNow(t *testing.T) {
	now := time.Now()
	rows := make([]UEBAWarmUpRow, 0, 10)
	for i := 0; i < 10; i++ {
		rows = append(rows, UEBAWarmUpRow{
			AgentID: "agent-old", Title: "不審なプロセス", MITRETech: "T1059",
			CreatedAt: now.Add(-72*time.Hour + time.Duration(i)*time.Hour),
		})
	}

	withEventTime := ml.NewUEBAScorer()
	WarmUpUEBAProfiles(withEventTime, rows)

	// 同じ 10 件を「いま」で足した場合。
	asIfNow := ml.NewUEBAScorer()
	for _, r := range rows {
		asIfNow.UpdateProfileAt(r.AgentID, "agent", uebaRiskFeatures(r.MITRETech, r.Title, r.CreatedAt), now)
	}

	old := withEventTime.GetRiskScore("agent-old")
	fresh := asIfNow.GetRiskScore("agent-old")
	if old >= fresh {
		t.Errorf("3 日前のアラートを流し直したスコアが %.2f で、いまの出来事として"+
			"足した %.2f 以上でした。イベント時刻が効いていません", old, fresh)
	}
	// 半減期 24h、3 日前なら 2^-3 前後まで落ちているはず。
	if old > fresh*0.3 {
		t.Errorf("3 日前ぶんが %.2f（いま扱いなら %.2f）で、まだ 30%% 以上残っています",
			old, fresh)
	}
}

// ライブ経路と作り直しが同じ特徴量の作り方を使う。写しができると片方だけ直る日が来る。
func TestFeatureDerivationIsShared(t *testing.T) {
	offHours := time.Date(2026, 9, 9, 3, 0, 0, 0, time.UTC)
	cases := []struct {
		title, mitre string
		check        func(ml.UserBehaviorFeatures) bool
		what         string
	}{
		{"権限昇格の疑い", "T1068", func(f ml.UserBehaviorFeatures) bool { return f.PrivilegeEscal }, "権限昇格"},
		{"大量ダウンロード", "T1048", func(f ml.UserBehaviorFeatures) bool { return f.MassDownload }, "大量ダウンロード"},
		{"ログイン失敗の多発", "T1110", func(f ml.UserBehaviorFeatures) bool { return f.FailedLogins == 1 }, "ログイン失敗"},
		{"何でもない", "T1059", func(f ml.UserBehaviorFeatures) bool { return f.IsOffHours }, "時間外"},
	}
	for _, c := range cases {
		if got := uebaRiskFeatures(c.mitre, c.title, offHours); !c.check(got) {
			t.Errorf("%q / %q から %s を読み取れませんでした: %+v", c.mitre, c.title, c.what, got)
		}
	}
	// 日中は時間外にならない（IsOffHours が常に真だと全件に +20 が乗る）。
	if uebaRiskFeatures("T1059", "何でもない", time.Date(2026, 9, 9, 13, 0, 0, 0, time.UTC)).IsOffHours {
		t.Error("13 時が時間外と判定されました")
	}
}

// 遡り幅は半減期に連動する。片方だけ変えると温め直しが足りない/多すぎる。
func TestWarmUpWindowFollowsHalfLife(t *testing.T) {
	if got := UEBAWarmUpWindow(24 * time.Hour); got != 72*time.Hour {
		t.Errorf("半減期 24h の遡り幅が %v でした（72h を期待）", got)
	}
	if got := UEBAWarmUpWindow(6 * time.Hour); got != 18*time.Hour {
		t.Errorf("半減期 6h の遡り幅が %v でした（18h を期待）", got)
	}
	// 0 は既定にフォールバックする（呼び出し側が未設定でも遡り幅が 0 に
	// ならない = 黙って温め直しをやめない）。
	if got := UEBAWarmUpWindow(0); got != 3*ml.DefaultUEBAHalfLife {
		t.Errorf("半減期 0 の遡り幅が %v でした", got)
	}
}

// 壊れた行で落ちない。agent_id が空 / 時刻がゼロの行は飛ばす。
func TestWarmUpSkipsUnusableRows(t *testing.T) {
	s := ml.NewUEBAScorer()
	n := WarmUpUEBAProfiles(s, []UEBAWarmUpRow{
		{AgentID: "", Title: "x", CreatedAt: time.Now()},
		{AgentID: "a", Title: "x"}, // CreatedAt ゼロ
	})
	if n != 0 {
		t.Errorf("使えない行を %d 件反映しました", n)
	}
	if WarmUpUEBAProfiles(nil, []UEBAWarmUpRow{{AgentID: "a", CreatedAt: time.Now()}}) != 0 {
		t.Error("scorer が nil でも件数を返しました")
	}
}
