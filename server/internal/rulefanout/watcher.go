// Package rulefanout announces a newly published rule bundle to endpoints.
//
// 設計は docs/design/ルール配布設計.md 3-3-1。配布の経路は 2 本あり、
// **どちらか一方では足りない**:
//
//   - **公開時のファンアウト（ここ）** —— 速い。EventStream の双方向
//     ストリームで押すので、公開からほぼ即時に伝わる
//   - **ハートビートでの版の照合** —— 取りこぼしの受け皿。切断中だった
//     端末や、命令を落とした端末はこちらで追いつく（30 秒ごと）
//
// ファンアウトだけだと、積んだときに居なかった端末が永久に古いままに
// なります（台帳 issue_isolate_not_delivered と同じ形）。
//
// **`apply_policy` に相乗りしません。** 設計の初稿はそうする想定でしたが、
// 実測すると 2 つの理由で使えません:
//
//  1. エージェントは `policy_id` が空でない物だけを apply_policy と
//     見なす（agent/internal/transport/grpc_client.go）。ルールの告知に
//     policy_id は無いので、**落ちる**
//  2. 仮に届いても `applyServerPolicy` は `enabled_modules` が空だと
//     network/DNS の監視を false にする。**全台の監視を切ることになる**
package rulefanout

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/edr-platform/server/internal/store"
	"github.com/edr-platform/server/internal/tick"
)

// defaultInterval is how often the published bundle is re-read.
//
// 読むのは stat 2 回（AgentRulesHandler がファイルの指紋で持つ）なので
// 安いが、短くしても**端末が気づく速さは変わらない** —— 押した瞬間に
// 届くので、ここは「公開に気づくまで」の遅れだけ。
const defaultInterval = 15 * time.Second

// defaultMaxAgents bounds one fan-out.
//
// **上限を置く。** 端末数は運用者次第で、1 回の公開で全台ぶんの publish が
// 直列に走ります。上限に当たった分はハートビート（30 秒）が拾うので、
// **届かなくなるのではなく遅れるだけ**です。
const defaultMaxAgents = 5000

// defaultCatchUpEvery is how often endpoints that came online after the
// announcement are told the current version.
//
// **告知の後に繋がった端末にも告げる**（台帳 P4-21、2026-12-11）。端末の
// 定期確認（agent の rulebundle.Client.Poll）は、告知なしで受け取った一式が
// いまの物より古く作られていると巻き戻しとして断ります（ErrNotNewer）。
// これは正しい用心ですが、**運用者が控えから古い一式へ戻したとき**
// （noop の一式を外す、壊れた公開を戻す）、戻した時点でオフラインだった
// 端末は定期確認でしか拾えず、次の公開まで戻らない。告知を受けた端末は
// 古い一式でも受け取る（サーバが名指しした版なので）ので、繋がってきた
// 端末に告知を届ければ塞がる。
//
// 一覧を引くのは 1 分に 1 回。版が変わったときの即時の告知は従来どおり。
const defaultCatchUpEvery = time.Minute

// VersionSource reports the rule-bundle version currently being distributed.
//
// **配れない物の版は空を返す**実装であること（AgentRulesHandler）。
// 配れない版を告げると、端末は取りに来て 503 を受け、次の告知でまた
// 同じ版を告げられて永久に取りに来続けます。
type VersionSource interface {
	PublishedVersion() string
}

// AgentLister lists the endpoints to announce to.
type AgentLister interface {
	ListAgents(ctx context.Context, f store.AgentFilter) ([]*store.AgentRow, int, error)
}

// Announcer pushes the "a new rule bundle is available" command.
type Announcer interface {
	EnqueueRulesAvailable(agentID, version string) error
}

// Watcher announces a new bundle version when one appears.
type Watcher struct {
	Version   VersionSource
	Agents    AgentLister
	Announce  Announcer
	Interval  time.Duration
	MaxAgents int

	// CatchUpEvery is how often endpoints not yet told the current version
	// are looked for (0 = defaultCatchUpEvery).
	CatchUpEvery time.Duration

	// now is the clock (tests replace it).
	now func() time.Time

	// announced is the last version this process fanned out.
	//
	// **永続化しません。** api を再起動すると、いまの版をもう一度
	// 告げます。告知は「この版がある」という冪等な知らせで、既に
	// 持っている端末は何もしないので、害はありません。永続化すると
	// 「記録はあるが実際には誰にも届いていない」状態を作れてしまい、
	// そちらの方が危険です。
	announced string

	// told holds the endpoints told about `announced` that were still online
	// at the last look. **送れなかった端末と、その後に落ちた端末は入れない** ——
	// 次の追いつきで告げ直す。
	told        map[string]bool
	lastCatchUp time.Time
}

func (w *Watcher) clock() time.Time {
	if w.now != nil {
		return w.now()
	}
	return time.Now()
}

// Run polls until ctx is done.
func (w *Watcher) Run(ctx context.Context) {
	if w.Version == nil || w.Agents == nil || w.Announce == nil {
		slog.Warn("ルール配布のファンアウトは結線されていません（公開しても端末への告知は行われません。ハートビートの定期確認だけが働きます）")
		return
	}
	interval := w.Interval
	if interval <= 0 {
		interval = defaultInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			// **回ったことを残す。** 包まないと、動いているのか一度も
			// 動いていないのかが外から区別できません（internal/tick）。
			tick.Run(ctx, "rule_bundle_fanout", func(ctx context.Context) {
				w.Tick(ctx)
			})
		}
	}
}

// Tick announces once if the published version changed. It reports how many
// endpoints were told, and the version that was announced ("" when none).
func (w *Watcher) Tick(ctx context.Context) (int, string) {
	version := w.Version.PublishedVersion()
	if version == "" {
		// 配れる物が無い。**空を「版が変わった」と扱わない。**
		return 0, ""
	}
	limit := w.MaxAgents
	if limit <= 0 {
		limit = defaultMaxAgents
	}
	if version == w.announced {
		return w.catchUp(ctx, version, limit)
	}
	// 押せるのは繋がっている端末だけ。落ちている端末はハートビートが拾う。
	agents, total, err := w.Agents.ListAgents(ctx, store.AgentFilter{
		Status: "online",
		Limit:  limit,
	})
	if err != nil {
		// **告知済みにしない。** 次の周回でやり直す。
		// この回は仕事を終えられていないので Warn ではなく Fail。
		tick.Fail(ctx, err, "ルール配布のファンアウト: 端末一覧を取得できませんでした（次の周回で再試行します）",
			"version", version)
		return 0, ""
	}

	told := make(map[string]bool, len(agents))
	sent, failed := 0, 0
	var lastErr error
	for _, a := range agents {
		if a == nil {
			continue
		}
		if err := w.Announce.EnqueueRulesAvailable(a.ID, version); err != nil {
			// 1 台の失敗で残りを止めない。**ただし黙って捨てない** ——
			// まとめてこの回の失敗として下で報告する。追いつきで告げ直す。
			failed++
			lastErr = err
			continue
		}
		told[a.ID] = true
		sent++
	}
	w.told = told
	w.lastCatchUp = w.clock()

	// **送れた台数に関係なく告知済みにする。** ここで記録しないと、
	// 毎周回ぜんぶに押し直すことになります。落ちた端末も、上限で
	// あふれた端末も、ハートビート（30 秒）が拾います。
	w.announced = version
	slog.Info("ルール配布のファンアウト: 新しい版を告げました",
		"version", version, "送信", sent, "失敗", failed,
		"対象", len(agents), "オンライン総数", total, "上限", limit)
	if failed > 0 {
		// 押せなかった端末がある＝この回は全員に告げられていない。
		// ハートビートが拾うので致命ではないが、**黙って捨てない**。
		tick.Fail(ctx, fmt.Errorf("%d 台へ押せませんでした（最後の誤り: %w）", failed, lastErr),
			"ルール配布のファンアウト: 一部の端末へ告げられませんでした（ハートビートで追いつきます）",
			"version", version, "失敗", failed, "送信", sent)
	}
	if total > len(agents) {
		slog.Warn("ルール配布のファンアウト: 上限を超えた端末があります（ハートビートで追いつきます）",
			"上限", limit, "オンライン総数", total)
	}
	return sent, version
}

// catchUp tells endpoints that are online now but were not told `version`
// (they connected after the announcement, or the push to them failed).
// It reports how many were told, and the version ("" when none).
func (w *Watcher) catchUp(ctx context.Context, version string, limit int) (int, string) {
	every := w.CatchUpEvery
	if every <= 0 {
		every = defaultCatchUpEvery
	}
	now := w.clock()
	if now.Sub(w.lastCatchUp) < every {
		return 0, ""
	}
	agents, total, err := w.Agents.ListAgents(ctx, store.AgentFilter{
		Status: "online",
		Limit:  limit,
	})
	if err != nil {
		// 次の周回でやり直す（lastCatchUp を進めない）。
		tick.Fail(ctx, err, "ルール配布の追いつき: 端末一覧を取得できませんでした（次の周回で再試行します）",
			"version", version)
		return 0, ""
	}
	w.lastCatchUp = now

	online := make(map[string]bool, len(agents))
	sent := 0
	// 押せなかった error は集めて、ループの後にまとめて 1 回報告する
	// （1 台ごとに出すと、NATS が落ちた瞬間に端末数ぶんがログを埋める）。
	var failures []error
	for _, a := range agents {
		if a == nil {
			continue
		}
		online[a.ID] = true
		if w.told[a.ID] {
			continue
		}
		if err := w.Announce.EnqueueRulesAvailable(a.ID, version); err != nil {
			// 「告げた」に入れない ＝ 次の追いつきで告げ直す。
			failures = append(failures, fmt.Errorf("%s: %w", a.ID, err))
			continue
		}
		w.told[a.ID] = true
		sent++
	}
	// **落ちた端末を「告げた」から外す。** 繋がり直したときに告げ直すため
	// （落ちている間に告知を取りこぼしたかもしれない）。上限であふれた
	// 回は、一覧に無い＝落ちた、と言えないので外さない。
	if total <= len(agents) {
		for id := range w.told {
			if !online[id] {
				delete(w.told, id)
			}
		}
	}
	if sent > 0 {
		slog.Info("ルール配布の追いつき: 告知の後に繋がった端末へ告げました",
			"version", version, "送信", sent, "失敗", len(failures))
	}
	if failed := len(failures); failed > 0 {
		tick.Fail(ctx, fmt.Errorf("%d 台へ押せませんでした（最後の誤り: %w）", failed, failures[failed-1]),
			"ルール配布の追いつき: 一部の端末へ告げられませんでした（次の追いつきで再試行します）",
			"version", version, "失敗", failed, "送信", sent)
	}
	if sent == 0 {
		return 0, ""
	}
	return sent, version
}
