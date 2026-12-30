package rulefanout

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
)

type fakeVersion struct{ v string }

func (f *fakeVersion) PublishedVersion() string { return f.v }

type fakeLister struct {
	rows   []*store.AgentRow
	total  int
	err    error
	filter store.AgentFilter
	calls  int
}

func (f *fakeLister) ListAgents(_ context.Context, flt store.AgentFilter) ([]*store.AgentRow, int, error) {
	f.calls++
	f.filter = flt
	if f.err != nil {
		return nil, 0, f.err
	}
	rows := f.rows
	if flt.Limit > 0 && len(rows) > flt.Limit {
		rows = rows[:flt.Limit]
	}
	total := f.total
	if total == 0 {
		total = len(f.rows)
	}
	return rows, total, nil
}

type fakeAnnouncer struct {
	sent   []string
	failOn map[string]bool
}

func (f *fakeAnnouncer) EnqueueRulesAvailable(agentID, version string) error {
	if f.failOn[agentID] {
		return errors.New("publish failed")
	}
	f.sent = append(f.sent, agentID+"@"+version)
	return nil
}

func agents(n int) []*store.AgentRow {
	out := make([]*store.AgentRow, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, &store.AgentRow{ID: fmt.Sprintf("a%d", i)})
	}
	return out
}

func newWatcher(v string, rows []*store.AgentRow) (*Watcher, *fakeVersion, *fakeLister, *fakeAnnouncer) {
	ver := &fakeVersion{v: v}
	lst := &fakeLister{rows: rows}
	ann := &fakeAnnouncer{failOn: map[string]bool{}}
	return &Watcher{Version: ver, Agents: lst, Announce: ann}, ver, lst, ann
}

// **配布が無いときに告げない。** 空を「版が変わった」と扱うと、
// 端末は取りに来て 404/503 を受ける。
func TestNothingPublishedIsNotAnnounced(t *testing.T) {
	w, _, lst, ann := newWatcher("", agents(3))
	sent, v := w.Tick(context.Background())
	if sent != 0 || v != "" {
		t.Fatalf("**配布が無いのに告げました**: sent=%d version=%q", sent, v)
	}
	if lst.calls != 0 {
		t.Fatalf("配布が無いのに端末を数えました（%d 回）", lst.calls)
	}
	if len(ann.sent) != 0 {
		t.Fatalf("配布が無いのに押しました: %v", ann.sent)
	}
}

// **公開中に配れなくなったら、空を告げない。**
//
// これが上の検査と別に要る: 初回は announced も "" なので「同じ版だから
// 押さない」の方が先に効いてしまい、**空を弾く判定を外しても緑のまま**に
// なる（実際そうだった）。版を 1 つ告げたあとに配れなくなる筋でだけ、
// 空を弾く判定が単独で効く。
func TestAVanishedBundleIsNotAnnouncedAsEmpty(t *testing.T) {
	w, ver, _, ann := newWatcher("v1", agents(3))
	if sent, _ := w.Tick(context.Background()); sent != 3 {
		t.Fatalf("前提が崩れています: %d", sent)
	}

	ver.v = "" // 署名が通らなくなった／置き場が消えた
	sent, v := w.Tick(context.Background())
	if sent != 0 || v != "" {
		t.Fatalf("**配れなくなったのに告げました**: sent=%d version=%q", sent, v)
	}
	for _, s := range ann.sent {
		if s == "a0@" {
			t.Fatal("**空の版を押しました。** 端末は空を「いまの版」として覚えます")
		}
	}
	if len(ann.sent) != 3 {
		t.Fatalf("押した回数が増えています: %v", ann.sent)
	}
}

// **同じ版を毎周回押さない。**
func TestTheSameVersionIsAnnouncedOnce(t *testing.T) {
	w, ver, _, ann := newWatcher("v1", agents(3))
	if sent, _ := w.Tick(context.Background()); sent != 3 {
		t.Fatalf("1 周目で 3 台に押せていません: %d", sent)
	}
	if sent, v := w.Tick(context.Background()); sent != 0 || v != "" {
		t.Fatalf("**同じ版をもう一度押しました。** 周回ごとに全台へ押し続けます: sent=%d", sent)
	}

	ver.v = "v2"
	if sent, v := w.Tick(context.Background()); sent != 3 || v != "v2" {
		t.Fatalf("版が変わったのに押していません: sent=%d version=%q", sent, v)
	}
	if len(ann.sent) != 6 {
		t.Fatalf("押した回数が合いません: %v", ann.sent)
	}
}

// **繋がっている端末だけに押す。** 落ちている端末はハートビートが拾う。
func TestOnlyOnlineAgentsAreAnnouncedTo(t *testing.T) {
	w, _, lst, _ := newWatcher("v1", agents(2))
	w.Tick(context.Background())
	if lst.filter.Status != "online" {
		t.Fatalf("**オンラインで絞っていません**（status=%q）。落ちている端末へ押しても捨てられるだけです",
			lst.filter.Status)
	}
}

// **1 回のファンアウトに上限があること。**
func TestFanOutIsBounded(t *testing.T) {
	w, _, lst, ann := newWatcher("v1", agents(50))
	w.MaxAgents = 10
	sent, _ := w.Tick(context.Background())
	if sent != 10 {
		t.Fatalf("**上限が効いていません**: %d 台に押しました（上限 10）", sent)
	}
	if lst.filter.Limit != 10 {
		t.Fatalf("問い合わせ側にも上限が渡っていません: %d", lst.filter.Limit)
	}
	if len(ann.sent) != 10 {
		t.Fatalf("押した回数が合いません: %d", len(ann.sent))
	}
}

// 上限が未設定でも、無制限にはしないこと。
func TestAnUnsetLimitStillHasACeiling(t *testing.T) {
	w, _, lst, _ := newWatcher("v1", agents(2))
	w.Tick(context.Background())
	if lst.filter.Limit <= 0 {
		t.Fatalf("**上限 0 で問い合わせています。** 端末数は運用者次第で、"+
			"1 回の公開で全台ぶんの publish が直列に走ります: %d", lst.filter.Limit)
	}
}

// **1 台の失敗で残りを止めない。**
func TestOneFailureDoesNotStopTheRest(t *testing.T) {
	w, _, _, ann := newWatcher("v1", agents(4))
	ann.failOn["a1"] = true
	sent, _ := w.Tick(context.Background())
	if sent != 3 {
		t.Fatalf("**1 台の失敗で止まりました**: %d 台にしか押していません", sent)
	}
}

// **一覧が引けなかったら「告知済み」にしない。** 次の周回でやり直す。
func TestAListingFailureIsRetriedNextTick(t *testing.T) {
	w, _, lst, ann := newWatcher("v1", agents(3))
	lst.err = errors.New("db down")
	if sent, v := w.Tick(context.Background()); sent != 0 || v != "" {
		t.Fatalf("失敗したのに告げたことになっています: sent=%d version=%q", sent, v)
	}

	lst.err = nil
	if sent, _ := w.Tick(context.Background()); sent != 3 {
		t.Fatalf("**一度失敗した版が二度と告げられません**: %d 台", sent)
	}
	if len(ann.sent) != 3 {
		t.Fatalf("押した回数が合いません: %v", ann.sent)
	}
}

// 結線されていないときに走り出さないこと（panic しない）。
func TestRunRefusesToStartUnwired(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	(&Watcher{}).Run(ctx) // 返ってくること自体が確認
}

// 時計を進められる追いつきの試験用。
func newClockedWatcher(v string, rows []*store.AgentRow) (*Watcher, *fakeVersion, *fakeLister, *fakeAnnouncer, *time.Time) {
	w, ver, lst, ann := newWatcher(v, rows)
	now := time.Date(2026, 12, 11, 3, 0, 0, 0, time.UTC)
	w.now = func() time.Time { return now }
	return w, ver, lst, ann, &now
}

// **告知の後に繋がった端末にも、いまの版を告げる。**
//
// 端末の定期確認は、告知なしで受け取った一式がいまの物より古く作られていると
// 断る（ErrNotNewer）。だから運用者が控えから古い一式へ戻したとき、戻した時点で
// 落ちていた端末は、告知を受けない限り次の公開まで戻らない（台帳 P4-21、
// 2026-12-11 に noop の一式を実機で流して気づいた）。
func TestAnAgentThatComesOnlineLaterIsToldTheCurrentVersion(t *testing.T) {
	w, _, lst, ann, now := newClockedWatcher("v-old", agents(2))
	if sent, _ := w.Tick(context.Background()); sent != 2 {
		t.Fatalf("1 周目で 2 台に押せていません: %d", sent)
	}

	// a2 が繋がってくる。
	lst.rows = agents(3)
	*now = now.Add(defaultCatchUpEvery)
	sent, v := w.Tick(context.Background())
	if sent != 1 || v != "v-old" {
		t.Fatalf("**後から繋がった端末に告げていません**: sent=%d version=%q（送った物 %v）。"+
			"控えから古い一式へ戻したとき、この端末は次の公開まで戻りません", sent, v, ann.sent)
	}
	if last := ann.sent[len(ann.sent)-1]; last != "a2@v-old" {
		t.Fatalf("告げた相手が違います: %q", last)
	}

	// 既に告げた端末へは押し直さない。
	*now = now.Add(defaultCatchUpEvery)
	if sent, _ := w.Tick(context.Background()); sent != 0 {
		t.Fatalf("**告げた端末へ毎回押し直しています**: %d 台（%v）", sent, ann.sent)
	}
}

// 追いつきは間隔を置く（15 秒ごとに全台の一覧を引かない）。
func TestCatchUpIsThrottled(t *testing.T) {
	w, _, lst, _, now := newClockedWatcher("v1", agents(2))
	w.Tick(context.Background())
	calls := lst.calls
	*now = now.Add(defaultCatchUpEvery / 2)
	w.Tick(context.Background())
	if lst.calls != calls {
		t.Fatalf("**間隔の内側で一覧を引きました**（%d → %d 回）", calls, lst.calls)
	}
}

// **落ちて繋がり直した端末にも告げ直す。** 落ちている間に告知を
// 取りこぼしたかもしれない。
func TestAnAgentThatReconnectsIsToldAgain(t *testing.T) {
	w, _, lst, ann, now := newClockedWatcher("v1", agents(2))
	w.Tick(context.Background())

	lst.rows = agents(1) // a1 が落ちる
	*now = now.Add(defaultCatchUpEvery)
	w.Tick(context.Background())

	lst.rows = agents(2) // a1 が戻る
	*now = now.Add(defaultCatchUpEvery)
	if sent, _ := w.Tick(context.Background()); sent != 1 {
		t.Fatalf("**繋がり直した端末に告げていません**: %d 台（%v）", sent, ann.sent)
	}
}

// **押せなかった端末は、次の追いつきで告げ直す。**
func TestAFailedPushIsRetriedByCatchUp(t *testing.T) {
	w, _, _, ann, now := newClockedWatcher("v1", agents(3))
	ann.failOn["a1"] = true
	if sent, _ := w.Tick(context.Background()); sent != 2 {
		t.Fatalf("1 周目: %d", sent)
	}
	ann.failOn["a1"] = false
	*now = now.Add(defaultCatchUpEvery)
	if sent, _ := w.Tick(context.Background()); sent != 1 {
		t.Fatalf("**押せなかった端末を告げ直していません**: %d（%v）", sent, ann.sent)
	}
}

// 上限であふれた回は、一覧に無い端末を「落ちた」と見なさない。
func TestAgentsBeyondTheLimitAreNotForgotten(t *testing.T) {
	w, _, lst, ann, now := newClockedWatcher("v1", agents(3))
	w.Tick(context.Background())
	before := len(ann.sent)

	w.MaxAgents = 2
	lst.total = 3
	*now = now.Add(defaultCatchUpEvery)
	w.Tick(context.Background())
	w.MaxAgents = 0
	*now = now.Add(defaultCatchUpEvery)
	w.Tick(context.Background())
	if len(ann.sent) != before {
		t.Fatalf("**上限であふれた端末を落ちたと見なし、告げ直しました**: %v", ann.sent[before:])
	}
}
