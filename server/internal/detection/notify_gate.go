package detection

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/edr-platform/server/internal/dedup"
	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/notification"
	"github.com/edr-platform/server/internal/store"
	"github.com/edr-platform/server/internal/tick"
)

// notifyGate は「重複排除がまとめるはずのアラート」を、通知の段階で先に
// まとめる。
//
// ## なぜ要るのか
//
// 重複排除（internal/dedup）は 2 分おきに `alerts` を後からまとめます。
// 通知は INSERT の直後に出るので、**まとめられる前の全件が送られていました。**
//
// 2026-10-01 03:53〜03:55Z（検証EC2, agent 41c5c5cd）の実測:
//
//	エージェント再起動 4 回 × 組み込み / DB ルール（"(DB)" 付き）の 2 本
//	  → alerts 8 行。dedup が 7 行を d540082d に統合（merged_into, resolved）
//	  → **notification_history には Slack 送信が 8 件**
//
// 同じチャンネルには 7 日で 832 通（1 日約 120 通）が届いており、生き残った
// critical の d540082d は 5 日間 open・未割り当てのままでした。この件は手で
// 入れた開発版が原因で攻撃ではなかったが、**本物の改ざんでも同じ埋もれ方を
// します。**
//
// ## 何をまとめるか
//
// 群の切り方は dedup の 2 つのパスに揃えてあります（窓の幅も dedup の定数を
// そのまま読む）。どれか 1 つの鍵が生きている群に当たれば、同じ群です。
//
//	title     lower(title), severity, source, agent   dedup.TitleWindow     (deduplicate)
//	technique mitre_technique, agent                  dedup.TechniqueWindow (deduplicateByTechnique)
//	twin      lower(title から " (DB)" を除いたもの), agent  dedup.TechniqueWindow
//	event     event_ids, source, agent                dedup.SameEventWindow (deduplicateBySameEvent)
//
// 3 つ目は dedup に無い鍵です。組み込みと DB ルールは同じイベントに同じ題で
// 鳴り、題の違いは "(DB)" だけ（sigma_builtins.go の T1562.001 の注記）。
// MITRE タグがあれば technique パスで統合されますが、**タグの無いルールでは
// dedup も統合できない**ので、通知だけは 1 通にしておきます。
//
// ## 送るもの・送らないもの
//
//   - **群の最初の 1 件は必ずその場で送ります。** critical の初回を待たせない。
//   - 後続は送らず数え、**群の窓が閉じたとき**（最初の通知から最長
//     dedup.TitleWindow、確かめるのは notifySummaryInterval ごと）に
//     「同じアラートがさらに N 件」の続報 1 通に畳みます。数は捨てません ——
//     改ざんが 12 秒に 3 回なのか 1 回なのかは、知らせるべき違いです
//     （foldsRepeats の注記）。
//
// ## 続報を 5 分ごとではなく、窓が閉じたときに出す理由
//
// 実データ（検証EC2, 2026-09-28〜10-04 UTC, SOCチーム Slack 901 通）を
// cmd/notify-replay で再生した結果:
//
//	続報 5 分ごと        852 通（-5.4%）   畳んだ 334 件に続報 285 通
//	窓が閉じたとき 1 通   725 通（-19.5%）  1 日あたり 128.7 → 103.6
//
// 繰り返しの多くは数十分おきのまばらな形で、5 分ごとだと畳んだ 1 件を
// 1 通に置き換えるだけでした。代わりに続報は最長で窓の長さだけ遅れますが、
// **初回はどちらでも即時**です。
//   - **後続でも、群でまだ送っていない高い重大度なら、その場で送ります。**
//     チャンネルの MinSeverity 次第では、初回の低い方がどこにも届いて
//     いないことがあるからです。
//   - エージェントの無いアラートは間引きません。鍵にテナントが入らないので、
//     別テナントの同名アラートを畳んでしまう恐れがあります。
//
// ## 限界
//
// 状態はプロセスのメモリにあります。api が複数レプリカのとき、同じ端末の
// 繰り返しが別のレプリカに配られると、それぞれが初回として送ります（上限は
// レプリカ数）。組み込みと DB ルールの双子は同じイベントの評価から出るので、
// 必ず同じレプリカで畳めます。再起動で未送の続報は消えます（アラートは
// `alerts` に残る）。
type notifyGate struct {
	mu   sync.Mutex
	now  func() time.Time
	keys map[string]*notifyGateKey
	// groups は続報を待つ群。鍵が全部切れても、数えた分を送るまでは残す。
	groups map[*notifyGroup]struct{}
	// summaryAtClose は続報を出す時機。false なら drain のたび（5 分ごと）、
	// true なら群の鍵が全部切れたとき（最初の通知から最長 dedup.TitleWindow）に
	// 1 通だけ。見積もり（ReplayNotifyGate）で両方を比べるためにある。
	summaryAtClose bool
}

type notifyGateKey struct {
	group   *notifyGroup
	expires time.Time
}

// notifyGroup は 1 回送った通知と、その後に畳んだ数。
type notifyGroup struct {
	// anchorID は続報のリンク先。dedup の technique パスが残すのと同じく、
	// 送った中で重大度が最も高く、最も早いもの。
	anchorID string
	title    string
	hostname string
	ruleName string
	// sentSeverity は群でその場で送った最高の重大度。これ以下の後続を畳む。
	sentSeverity int
	// registered はこの群が一度でも持った鍵。切れた鍵を後続が張り直さない
	// ための印（drain が切れた鍵を消したあとも残す）。
	registered map[string]struct{}

	pending         int
	pendingEvents   map[string]struct{}
	pendingSeverity int
	pendingLastID   string
	pendingFirstAt  time.Time
	pendingLastAt   time.Time
}

// notifyFolded は続報 1 通分。
type notifyFolded struct {
	AnchorID string
	Title    string
	Hostname string
	RuleName string
	Severity int
	Count    int
	// Events は畳んだアラートが指していた別個のイベントの数。双子（組み込み
	// と DB ルール）は同じイベントを指すので、ここでは 1 回に数えます。
	// 0 はイベント ID を持たないアラートだけだったことを表します。
	Events  int
	LastID  string
	FirstAt time.Time
	LastAt  time.Time

	group *notifyGroup
}

// newPipelineNotifyGate は本番の AlertPipeline が持つ gate。続報は群の窓が
// 閉じたときに出す（理由は notifyGate の注記）。
func newPipelineNotifyGate() *notifyGate {
	g := newNotifyGate(nil)
	g.summaryAtClose = true
	return g
}

func newNotifyGate(now func() time.Time) *notifyGate {
	if now == nil {
		now = time.Now
	}
	return &notifyGate{
		now:    now,
		keys:   make(map[string]*notifyGateKey),
		groups: make(map[*notifyGroup]struct{}),
	}
}

// dbRuleTitleSuffix は DB ルールの題に付く印（sigma_builtins.go の T1562.001 の注記）。
const dbRuleTitleSuffix = " (db)"

// notifyGateKeys は 1 件のアラートが属する群の鍵と、それぞれの窓。
//
// 式は dedup の GROUP BY と同じにしてあります。**ここを変えるなら dedup も
// 見ること** —— 片方だけ動くと「統合されたのに通知は別々」に戻ります。
func notifyGateKeys(p insertAlertParams) map[string]time.Duration {
	agent := p.AgentID
	title := strings.ToLower(strings.TrimSpace(p.Title))
	keys := map[string]time.Duration{
		// deduplicate: GROUP BY lower(title), severity, source, agent_id
		"title|" + title + "|" + strconv.Itoa(p.Severity) + "|" + p.Source + "|" + agent: dedup.TitleWindow,
		// 双子: 組み込みと DB ルールが同じイベントに同じ題で鳴る
		"twin|" + strings.TrimSuffix(title, dbRuleTitleSuffix) + "|" + agent: dedup.TechniqueWindow,
	}
	// deduplicateByTechnique: mitre_technique IS NOT NULL AND <> ''
	if p.MITRETech != "" {
		keys["tech|"+p.MITRETech+"|"+agent] = dedup.TechniqueWindow
	}
	// deduplicateBySameEvent: GROUP BY agent_id, event_ids, source
	//
	// 1 つのイベントに複数のルールが当たると、ルールの本数ぶん通知が出ていた
	// （Windows の WmiPrvSE → powershell で 5 ルール・5 通。2026-10-21）。
	// 重大度が上がる後続はこれまでどおりその場で送る（admitGroup）。
	if len(p.EventIDs) > 0 {
		ids := append([]string(nil), p.EventIDs...)
		sort.Strings(ids)
		keys["event|"+strings.Join(ids, ",")+"|"+p.Source+"|"+agent] = dedup.SameEventWindow
	}
	return keys
}

// admit は、このアラートをその場で送るかを決める。false なら続報に畳んだ。
func (g *notifyGate) admit(alertID string, p insertAlertParams) bool {
	send, _ := g.admitGroup(alertID, p)
	return send
}

// admitGroup は admit と同じ判断をして、入った群も返す（見積もりの再生用）。
// エージェントの無いアラートは群に入らないので nil。
func (g *notifyGate) admitGroup(alertID string, p insertAlertParams) (bool, *notifyGroup) {
	if p.AgentID == "" {
		return true, nil
	}
	now := g.now()
	keys := notifyGateKeys(p)

	g.mu.Lock()
	defer g.mu.Unlock()

	// 生きている鍵が指す群を探す。鍵の順序で結果が変わらないよう、
	// 名前順に見る（2 つの群に跨るのは窓の境目だけで、どちらでも正しい）。
	names := make([]string, 0, len(keys))
	for k := range keys {
		names = append(names, k)
	}
	sort.Strings(names)
	var grp *notifyGroup
	for _, k := range names {
		if e, ok := g.keys[k]; ok && now.Before(e.expires) {
			grp = e.group
			break
		}
	}

	send := false
	switch {
	case grp == nil:
		grp = &notifyGroup{
			anchorID: alertID, title: p.Title, hostname: p.Hostname, ruleName: p.RuleName,
			sentSeverity: p.Severity, registered: make(map[string]struct{}),
		}
		g.groups[grp] = struct{}{}
		send = true
	case p.Severity > grp.sentSeverity:
		// まだ送っていない高い重大度。初回として扱う。
		grp.sentSeverity = p.Severity
		grp.anchorID, grp.title, grp.ruleName = alertID, p.Title, p.RuleName
		send = true
	default:
		if grp.pending == 0 {
			grp.pendingFirstAt = now
			grp.pendingEvents = make(map[string]struct{})
		}
		grp.pending++
		for _, id := range p.EventIDs {
			grp.pendingEvents[id] = struct{}{}
		}
		if p.Severity > grp.pendingSeverity {
			grp.pendingSeverity = p.Severity
		}
		grp.pendingLastID = alertID
		grp.pendingLastAt = now
	}

	// この件の鍵も群に足す（"(DB)" 側の題の繰り返しを、同じ群で受けるため）。
	//
	// **群が一度持った鍵は張り直さない。** 後続のたびに期限を延ばすと、
	// 繰り返し続けるアラートの群が窓を越えて生き続け、dedup がもう別の群に
	// している繰り返しまで「2 件目」として畳みます。
	for k, w := range keys {
		if _, ok := grp.registered[k]; ok {
			continue
		}
		if e, ok := g.keys[k]; ok && now.Before(e.expires) {
			continue
		}
		g.keys[k] = &notifyGateKey{group: grp, expires: now.Add(w)}
		grp.registered[k] = struct{}{}
	}
	return send, grp
}

// drain は畳んだ数を続報として取り出し、切れた鍵と用の済んだ群を捨てる。
func (g *notifyGate) drain() []notifyFolded {
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()

	live := make(map[*notifyGroup]struct{})
	for k, e := range g.keys {
		if !now.Before(e.expires) {
			delete(g.keys, k)
			continue
		}
		live[e.group] = struct{}{}
	}

	var out []notifyFolded
	for grp := range g.groups {
		_, open := live[grp]
		if grp.pending == 0 || (g.summaryAtClose && open) {
			continue
		}
		out = append(out, notifyFolded{
			AnchorID: grp.anchorID, Title: grp.title, Hostname: grp.hostname, RuleName: grp.ruleName,
			Severity: grp.pendingSeverity, Count: grp.pending, Events: len(grp.pendingEvents),
			LastID: grp.pendingLastID, FirstAt: grp.pendingFirstAt, LastAt: grp.pendingLastAt,
			group: grp,
		})
		grp.pending, grp.pendingSeverity, grp.pendingEvents = 0, 0, nil
	}

	// 鍵の切れた群は、数えた分を上で出し終えてから捨てる。
	for grp := range g.groups {
		if _, ok := live[grp]; !ok {
			delete(g.groups, grp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FirstAt.Before(out[j].FirstAt) })
	return out
}

// notifyFoldedPrefix は続報の件名の頭。notification_history の subject で
// 続報を見分ける（通知履歴の統計が数える）。
const notifyFoldedPrefix = store.NotificationSummaryPrefix

// notification は続報 1 通の中身。
func (f notifyFolded) notification() *notification.AlertNotification {
	events := ""
	if f.Events > 0 {
		events = fmt.Sprintf("（別イベント %d 回）", f.Events)
	}
	return &notification.AlertNotification{
		AlertID:  f.AnchorID,
		Title:    fmt.Sprintf("%s%s — 同じアラートがさらに %d 件", notifyFoldedPrefix, f.Title, f.Count),
		Severity: f.Severity,
		Status:   "open",
		Hostname: f.Hostname,
		RuleName: f.RuleName,
		Summary: fmt.Sprintf(
			"最初の通知のあと、同じアラートが %d 件%s %s〜%s に発生しました。"+
				"重複排除で 1 件にまとめられます。最新のアラート: %s",
			f.Count, events,
			f.FirstAt.UTC().Format("15:04:05Z"), f.LastAt.UTC().Format("15:04:05Z"), f.LastID),
		CreatedAt: f.LastAt,
	}
}

// notifySummaryInterval は、閉じた群の続報を確かめて送る間隔。
const notifySummaryInterval = 5 * time.Minute

const notifySummaryWorker = "alert_notify_summary"

// runNotifySummaries は、閉じた群の畳んだ数を続報として送る。
func (p *AlertPipeline) runNotifySummaries(ctx context.Context) {
	if p.notifyGate == nil {
		return
	}
	tick.Register(notifySummaryWorker, notifySummaryInterval)
	ticker := time.NewTicker(notifySummaryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tick.Run(ctx, notifySummaryWorker, p.flushNotifySummaries)
		}
	}
}

func (p *AlertPipeline) flushNotifySummaries(ctx context.Context) {
	for _, f := range p.notifyGate.drain() {
		if p.notifier == nil {
			continue
		}
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		r := p.notifier.Notify(sctx, f.notification())
		cancel()
		if r.Eligible > 0 && r.Sent == 0 {
			tick.Fail(ctx, fmt.Errorf("%d 件すべて失敗", r.Failed),
				"続報を送れませんでした。畳んだ数は alerts の dedup_count に残ります",
				"anchor", f.AnchorID, "count", f.Count)
		}
		slog.Info("alert_pipeline: 重複アラートの続報を送りました",
			"anchor", f.AnchorID, "count", f.Count, "events", f.Events)
	}
}

// foldNotification は insertAlert の後で、送るか畳むかを決める。
// 畳んだら数える（edr_notifications_folded_total）。
func (p *AlertPipeline) foldNotification(alertID string, params insertAlertParams) bool {
	if p.notifyGate == nil {
		return false
	}
	if p.notifyGate.admit(alertID, params) {
		return false
	}
	metrics.NotifsFolded.Add(1)
	return true
}
