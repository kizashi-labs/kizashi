package scheduler

import (
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
)

// 2026-11-16 に検証 EC2 で実測した配布の履歴（started_at の降順）。
//
//	1.4.45  canary  09:36:15Z
//	1.4.44  all     04:20:00Z
//	1.4.43  all     11-11 09:33:53Z
//	1.4.42  all     11-10 17:17:49Z
func liveRollouts20261116() []store.AgentRollout {
	t := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			panic(err)
		}
		return v
	}
	return []store.AgentRollout{
		{Version: "1.4.45", Stage: "canary", StartedAt: t("2026-11-16T09:36:15Z")},
		{Version: "1.4.44", Stage: "all", StartedAt: t("2026-11-16T04:20:00Z")},
		{Version: "1.4.43", Stage: "all", StartedAt: t("2026-11-11T09:33:53Z")},
		{Version: "1.4.42", Stage: "all", StartedAt: t("2026-11-10T17:17:49Z")},
	}
}

// ★**合成ではなく、現場で起きた形をそのまま固定する。**
// 端末 3 台が 1.4.44 を一度も受け取らずに 2 版遅れになっていた。
func TestComputeVersionLagAgainstLiveSnapshot(t *testing.T) {
	now, _ := time.Parse(time.RFC3339, "2026-11-16T13:20:00Z")
	agents := []store.AgentVersionRow{
		{Hostname: "WIN-ENDPOINT-01", Version: "1.4.45"},
		{Hostname: "WIN-ENDPOINT-02", Version: "1.4.43"},
		{Hostname: "ip-10-0-0-11", Version: "1.4.43"},
		{Hostname: "ip-10-0-0-10", Version: "1.4.43"},
	}
	got := ComputeVersionLag(liveRollouts20261116(), agents, "1.4.45", now)

	if got.BehindMax != 2 {
		t.Errorf("BehindMax = %d, want 2（1.4.43 は 1.4.45 から 2 版遅れ）", got.BehindMax)
	}
	if got.Unknown != 0 {
		t.Errorf("Unknown = %d, want 0", got.Unknown)
	}
	if got.Judged != 4 {
		t.Errorf("Judged = %d, want 4", got.Judged)
	}
	if !got.OfferedKnown {
		t.Error("OfferedKnown = false（1.4.45 は履歴にあります）")
	}
	if got.NewerThanOffered != 0 {
		t.Errorf("NewerThanOffered = %d, want 0", got.NewerThanOffered)
	}
	// 1.4.43 が「いま配っている版」でなくなったのは 1.4.44 の開始（04:20Z）。
	// 13:20Z との差は 9 時間。
	if want := 9 * 3600.0; got.BehindSeconds != want {
		t.Errorf("BehindSeconds = %.0f, want %.0f（04:20Z から 13:20Z まで）",
			got.BehindSeconds, want)
	}
}

// 1 版遅れは正常（カナリアを浸している間はそうなる）。鳴らす側が 2 以上で
// 判定するので、ここでは 1 が出ることだけを固定する。
func TestComputeVersionLagOneBehindIsNormal(t *testing.T) {
	now, _ := time.Parse(time.RFC3339, "2026-11-16T10:00:00Z")
	agents := []store.AgentVersionRow{{Hostname: "h", Version: "1.4.44"}}
	got := ComputeVersionLag(liveRollouts20261116(), agents, "1.4.45", now)
	if got.BehindMax != 1 {
		t.Errorf("BehindMax = %d, want 1", got.BehindMax)
	}
}

// ★履歴に無い版を 0 版遅れにしない。
func TestComputeVersionLagUnknownVersionIsNotCurrent(t *testing.T) {
	now := time.Now()
	agents := []store.AgentVersionRow{
		{Hostname: "manual", Version: "0.1.0"},  // 手で入れた版
		{Hostname: "ancient", Version: "1.0.0"}, // 履歴より古い
		{Hostname: "ok", Version: "1.4.45"},     // いまの版
	}
	got := ComputeVersionLag(liveRollouts20261116(), agents, "1.4.45", now)
	if got.Unknown != 2 {
		t.Errorf("Unknown = %d, want 2（履歴に無い 2 台）", got.Unknown)
	}
	if got.BehindMax != 0 {
		t.Errorf("BehindMax = %d, want 0（判定できた 1 台は最新）", got.BehindMax)
	}
	if got.Judged != 1 {
		t.Errorf("Judged = %d, want 1", got.Judged)
	}
}

// 履歴や端末が空のとき、0 を「遅れ無し」として返すが、呼ぶ側は履歴 0 件を
// 別に扱う（observe が fail へ回す）。ここでは落ちないことだけを固定する。
func TestComputeVersionLagEmptyInputs(t *testing.T) {
	now := time.Now()
	if got := ComputeVersionLag(nil, nil, "1.4.45", now); got.BehindMax != 0 || got.Unknown != 0 {
		t.Errorf("空の入力で %+v", got)
	}
	if got := ComputeVersionLag(liveRollouts20261116(), nil, "1.4.45", now); got.Judged != 0 {
		t.Errorf("端末が空なのに Judged=%d", got.Judged)
	}
}

// 同じ版が履歴に 2 回あっても、最も新しい位置で数える。
func TestComputeVersionLagDuplicateVersionUsesNewest(t *testing.T) {
	t0, _ := time.Parse(time.RFC3339, "2026-11-16T09:00:00Z")
	hist := []store.AgentRollout{
		{Version: "1.4.45", StartedAt: t0.Add(2 * time.Hour)},
		{Version: "1.4.44", StartedAt: t0.Add(time.Hour)},
		{Version: "1.4.44", StartedAt: t0}, // 作り直しなどで 2 行ある場合
	}
	got := ComputeVersionLag(hist, []store.AgentVersionRow{{Version: "1.4.44"}}, "1.4.45", t0.Add(3*time.Hour))
	if got.BehindMax != 1 {
		t.Errorf("BehindMax = %d, want 1（新しい位置で数える）", got.BehindMax)
	}
}

// ★★**巻き戻したときに逆さまにならないこと（Codex の指摘で入れた）。**
//
// `EnsureAgentRollout` は既にある行を触らないので、1.4.45 から 1.4.44 へ
// 巻き戻しても `started_at` が最新の行は 1.4.45 のまま残る。履歴の先頭を
// 「いま」とすると、巻き戻し先を動かしている端末が「遅れ」に、捨てた版の
// ままの端末が「最新」になる —— どちらも逆である。
func TestComputeVersionLagAfterRollbackAnchorsOnOffered(t *testing.T) {
	now, _ := time.Parse(time.RFC3339, "2026-11-16T20:00:00Z")
	agents := []store.AgentVersionRow{
		{Hostname: "rolled-back", Version: "1.4.44"}, // 巻き戻し先。これが「いま」
		{Hostname: "still-new", Version: "1.4.45"},   // 捨てた版のまま
		{Hostname: "old", Version: "1.4.43"},         // 本当に 1 版遅れ
	}
	got := ComputeVersionLag(liveRollouts20261116(), agents, "1.4.44", now)

	if !got.OfferedKnown {
		t.Fatal("OfferedKnown = false（1.4.44 は履歴にあります）")
	}
	if got.BehindMax != 1 {
		t.Errorf("BehindMax = %d, want 1（1.4.43 だけが遅れ）", got.BehindMax)
	}
	if got.NewerThanOffered != 1 {
		t.Errorf("NewerThanOffered = %d, want 1（1.4.45 のまま 1 台）", got.NewerThanOffered)
	}
	if got.Judged != 3 {
		t.Errorf("Judged = %d, want 3", got.Judged)
	}
}

// 案内している版が履歴に無いときは、どの位置を「いま」とするかが決まらない。
// **0 を返さず OfferedKnown=false** で、呼ぶ側に据え置かせる。
func TestComputeVersionLagOfferedNotInHistory(t *testing.T) {
	now := time.Now()
	agents := []store.AgentVersionRow{{Version: "1.4.43"}}
	got := ComputeVersionLag(liveRollouts20261116(), agents, "9.9.9", now)
	if got.OfferedKnown {
		t.Error("OfferedKnown = true（9.9.9 は履歴にありません）")
	}
	if got.BehindMax != 0 || got.Judged != 0 {
		t.Errorf("判定しているように見えます: %+v", got)
	}
}

// 案内する版が空のときも同じ（AGENT_LATEST_VERSION も VERSION も無い）。
func TestComputeVersionLagEmptyOffered(t *testing.T) {
	got := ComputeVersionLag(liveRollouts20261116(), []store.AgentVersionRow{{Version: "1.4.43"}}, "", time.Now())
	if got.OfferedKnown {
		t.Error("OfferedKnown = true（案内する版が空です）")
	}
}
