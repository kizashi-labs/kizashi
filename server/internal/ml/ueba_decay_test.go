package ml

import (
	"math"
	"testing"
	"time"
)

// UEBA の行動リスクは「いま異常か」を表すはずだが、以前は累積カウンタで、
// 一度上がった端末は二度と下がらなかった。実測（検証EC2, 2026-09-09）では
// 3,000 件アラートが出た Linux 端末が上限に張り付き、静かになっても赤いまま
// だった。件数が 20 を超えた時点で下限 20 点が固定されるため、構造上下がらない。
//
// ここで縛るのは 3 つ:
//   1. 時間が経てばスコアは下がる（半減期どおりに）
//   2. 止まった端末は読むだけで下がる（新しいイベントが来なくても）
//   3. 一過性の加点（権限昇格など）が永久に残らない

// テスト用に時計を差し替えたスコアラー。
func newTestScorer(halfLife time.Duration) (*UEBAScorer, func(time.Duration)) {
	s := NewUEBAScorer()
	s.SetHalfLife(halfLife)
	base := time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC)
	cur := base
	s.now = func() time.Time { return cur }
	return s, func(d time.Duration) { cur = cur.Add(d) }
}

// 1. 半減期ぶん経てば、累積由来の持ち点はおよそ半分になる。
func TestRiskDecaysByHalfLife(t *testing.T) {
	s, advance := newTestScorer(24 * time.Hour)

	// 累積側だけを動かす（一過性の加点が混ざると半減の確認がぼやける）。
	for i := 0; i < 10; i++ {
		s.UpdateProfile("agent-1", "agent", UserBehaviorFeatures{LoginHour: 12, NewAlerts: 1})
	}
	before := s.GetRiskScore("agent-1")
	if before <= 0 {
		t.Fatalf("初期スコアが %v でした。累積が効いていません", before)
	}

	advance(24 * time.Hour)
	after := s.GetRiskScore("agent-1")

	want := before / 2
	if math.Abs(after-want) > 0.51 {
		t.Errorf("半減期 24h 経過後のスコアが %.2f でした（%.2f 前後を期待。減衰前 %.2f）。"+
			"累積カウンタのままだと %.2f のまま動きません", after, want, before, before)
	}
	if after >= before {
		t.Errorf("時間が経ってもスコアが下がっていません: %.2f → %.2f", before, after)
	}
}

// 2. 止まった端末は、読むだけで下がる。
//
// 以前は GetRiskScore が最後に計算した値をそのまま返していたので、更新が
// 来なくなった端末は最後のスコアのまま固まった。行動ベースライン画面で
// 「2 か月前に止まった端末が赤いまま」だったのと同じ形。
func TestSilentEntityDecaysOnRead(t *testing.T) {
	s, advance := newTestScorer(24 * time.Hour)
	s.UpdateProfile("agent-quiet", "agent", UserBehaviorFeatures{
		LoginHour: 3, NewAlerts: 5, IsOffHours: true, PrivilegeEscal: true,
	})
	before := s.GetRiskScore("agent-quiet")

	// 一切更新せず 7 日放置。
	advance(7 * 24 * time.Hour)
	after := s.GetRiskScore("agent-quiet")

	if after >= before {
		t.Fatalf("7 日沈黙しても %.2f → %.2f と下がりませんでした。"+
			"止まった端末が赤いまま残ります", before, after)
	}
	// 2^-7 ≒ 0.8% まで落ちるはず。
	if after > before*0.05 {
		t.Errorf("7 日後のスコアが %.2f（元 %.2f）で、まだ 5%% 以上残っています", after, before)
	}
}

// 3. 一過性の加点は残らない。
//
// 権限昇格 1 回の +25 は「そのイベント」の話であって、その端末が永久に
// +25 であるという意味ではない。以前は computeRiskScore の結果を丸ごと
// RiskScore に畳み込んでいたので、次の更新まで加点が居座った。
func TestEventBonusDoesNotPersist(t *testing.T) {
	s, advance := newTestScorer(1 * time.Hour)

	// 権限昇格つきの 1 件。
	s.UpdateProfile("agent-2", "agent", UserBehaviorFeatures{
		LoginHour: 12, NewAlerts: 1, PrivilegeEscal: true,
	})
	withBonus := s.GetRiskScore("agent-2")

	// 半減期 10 個ぶん（2^-10 ≒ 0.1%）進める。
	advance(10 * time.Hour)
	faded := s.GetRiskScore("agent-2")

	if faded > withBonus*0.01 {
		t.Errorf("権限昇格の加点が %.2f → %.2f としか落ちていません。"+
			"一度の昇格が永久に残ります", withBonus, faded)
	}
}

// 継続して騒いでいる端末は高いまま。減衰を入れたせいで「本当に異常な端末まで
// 下がる」ことがないのを確かめる（減衰の入れすぎは検知の取りこぼしになる）。
func TestSustainedActivityStaysHigh(t *testing.T) {
	s, advance := newTestScorer(24 * time.Hour)

	// 1 時間おきに 30 時間、鳴り続ける。
	for i := 0; i < 30; i++ {
		s.UpdateProfile("agent-loud", "agent", UserBehaviorFeatures{
			LoginHour: 12, NewAlerts: 1, FailedLogins: 1,
		})
		advance(1 * time.Hour)
	}
	got := s.GetRiskScore("agent-loud")
	if got < 40 {
		t.Errorf("鳴り続けている端末のスコアが %.2f でした。減衰が強すぎて"+
			"本当に異常な端末まで沈みます", got)
	}
}

// 上限 100 と下限 0 は保つ。
func TestRiskScoreStaysInRange(t *testing.T) {
	s, advance := newTestScorer(24 * time.Hour)
	for i := 0; i < 500; i++ {
		s.UpdateProfile("agent-3", "agent", UserBehaviorFeatures{
			LoginHour: 2, NewAlerts: 9, FailedLogins: 9, DataTransferGB: 50,
			IsOffHours: true, IsNewLocation: true, PrivilegeEscal: true, MassDownload: true,
		})
	}
	if got := s.GetRiskScore("agent-3"); got > 100 {
		t.Errorf("スコアが %v で 100 を超えました", got)
	}
	advance(365 * 24 * time.Hour)
	if got := s.GetRiskScore("agent-3"); got < 0 {
		t.Errorf("スコアが %v で負になりました", got)
	}
}

// 一覧（管理画面の ML 分析）も「いま」の値を出す。保持している構造体を
// そのまま返すと、GetRiskScore だけ直しても画面は古い値のままになる。
func TestTopRiskyEntitiesAreDecayed(t *testing.T) {
	s, advance := newTestScorer(24 * time.Hour)
	for i := 0; i < 10; i++ {
		s.UpdateProfile("agent-4", "agent", UserBehaviorFeatures{LoginHour: 12, NewAlerts: 1})
	}
	advance(72 * time.Hour)

	top := s.GetTopRiskyEntities(5)
	if len(top) != 1 {
		t.Fatalf("エントリ数が %d でした", len(top))
	}
	live := s.GetRiskScore("agent-4")
	if math.Abs(top[0].RiskScore-live) > 0.01 {
		t.Errorf("一覧のスコア %.4f が GetRiskScore の %.4f と違います。"+
			"画面と判定で別の値を見ています", top[0].RiskScore, live)
	}
	// 実効件数も減衰後の値であること（整数の生カウントが漏れていない）。
	if top[0].AlertCount >= 10 {
		t.Errorf("実効件数が %.2f でした。72h 経っているのに生の 10 件のままです",
			top[0].AlertCount)
	}
}

// 既定の半減期を固定する。変えるときはボードの窓（7日）との関係を
// DefaultUEBAHalfLife のコメントで確かめること。
func TestDefaultHalfLife(t *testing.T) {
	if DefaultUEBAHalfLife != 24*time.Hour {
		t.Fatalf("既定の半減期が %v になりました。ボードの 7 日窓との関係を"+
			"DefaultUEBAHalfLife のコメントで確かめてください", DefaultUEBAHalfLife)
	}
	if got := NewUEBAScorer().HalfLife(); got != DefaultUEBAHalfLife {
		t.Errorf("NewUEBAScorer の半減期が %v でした", got)
	}
}
