package updater

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/edr-platform/agent/internal/agentauth"
	"github.com/edr-platform/agent/internal/wdupdate"
)

// ─── ウォッチドッグの状態をサーバへ報告する ───────────────────────────
//
// **ウォッチドッグは自分で報告できない。** gRPC も HTTP も持たない薄い監督者で、
// 据え付けに失敗したことは `.watchdog-update-failed` に書いて終わる
// （所見をスプールに書いてエージェントに送らせているのと同じ事情）。
//
// これまではエージェントがそれを拾って ERROR ログに出すだけだった。つまり
// **サーバからは「更新に失敗している端末が何台あるか」を数えられない** ——
// #1076 で踏んだ「端末だけが知っている失敗」の型を、規模を小さくして
// 作り直していた。ここがその報告経路。
//
// ★ 送るのは失敗のときだけではない。**「報告してこない」と「失敗していない」を
// 区別する**ために、正常時も送る。前者を成功と読むと、配れていないことが
// 成功に見える（サーバ側は silent として別に数える）。

// WatchdogReport は 1 回分の報告。
type WatchdogReport struct {
	Version     string `json:"version,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	Error       string `json:"error,omitempty"`
	ErrorSHA256 string `json:"error_sha256,omitempty"`
	ErrorAt     string `json:"error_at,omitempty"`
}

// watchdogFailureRecord は cmd/watchdog が書く失敗記録の形。
type watchdogFailureRecord struct {
	SHA256 string `json:"sha256"`
	Reason string `json:"reason"`
	At     string `json:"at"`
}

// ReadWatchdogFailure は据え付けの失敗記録を読む。無ければ (nil, nil)。
func ReadWatchdogFailure(dataDir string) (*WatchdogReport, error) {
	b, err := os.ReadFile(wdupdate.FailedPath(dataDir)) // #nosec G304 -- dataDir 内の固定名
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec watchdogFailureRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		// **中身が読めなくても「失敗が起きた」ことは事実。** 記録そのものを
		// 落とすと、据えられていないことが誰にも見えなくなる。
		//
		// ★ **報告と error の両方を返す。** ここで error の位置に nil を置くと、
		// 呼び出し側からは「ちゃんと読めた失敗」と区別がつかない —— 解釈できて
		// いないという事実まで一緒に消える。報告は落とさず、読めなかったことも
		// 伝える。
		return &WatchdogReport{Error: "ウォッチドッグ更新の失敗記録を解釈できません: " + string(b)},
			fmt.Errorf("失敗記録を解釈できません: %w", err)
	}
	return &WatchdogReport{
		Error:       rec.Reason,
		ErrorSHA256: rec.SHA256,
		ErrorAt:     rec.At,
	}, nil
}

// ReportWatchdogStatus は端末のウォッチドッグの状態をサーバへ送る。
//
// watchdogPath が空（＝据える実装を持たないウォッチドッグに監督されている、
// または自己更新を有効にしていない OS）のときは何もしない。**報告できることと
// 更新できることを揃えておく** —— 更新できない端末から「異常なし」を送ると、
// 対応済みの端末と見分けがつかなくなる。
func (u *Updater) ReportWatchdogStatus(ctx context.Context, watchdogPath, version string, failure *WatchdogReport) error {
	if watchdogPath == "" {
		return nil
	}

	rep := WatchdogReport{Version: version}
	if digest, err := wdupdate.FileSHA256(watchdogPath); err == nil {
		rep.SHA256 = digest
	}
	if failure != nil {
		rep.Error = failure.Error
		rep.ErrorSHA256 = failure.ErrorSHA256
		rep.ErrorAt = failure.ErrorAt
	}

	return u.postWatchdogReport(ctx, rep)
}

// postWatchdogReport は 1 回分の報告を watchdog-status へ送る。
func (u *Updater) postWatchdogReport(ctx context.Context, rep WatchdogReport) error {
	return u.postAgentReport(ctx, "/watchdog-status", rep)
}

// postAgentReport は端末から /api/v1/agents/<id><suffix> へ報告を送る。
func (u *Updater) postAgentReport(ctx context.Context, suffix string, rep any) error {
	body, err := json.Marshal(rep)
	if err != nil {
		return fmt.Errorf("報告を組み立てられません: %w", err)
	}

	url := fmt.Sprintf("%s/api/v1/agents/%s%s", u.serverURL, u.agentID, suffix)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("リクエストを作れません: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	agentauth.Apply(req)

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("送信できません: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("サーバが %d を返しました", resp.StatusCode)
	}
	return nil
}

// ClearWatchdogFailure は失敗記録を片付ける。
//
// **送れたときだけ呼ぶこと。** 送る前に消すと、サーバが受け取れなかった失敗が
// どこにも残らない —— それはこの経路が塞ごうとしている穴そのものである。
func ClearWatchdogFailure(dataDir string) {
	_ = os.Remove(wdupdate.FailedPath(dataDir))
}

// ReportUnsupervised は「ウォッチドッグの監督下にないので、エージェントの更新を
// 適用しない」ことをサーバへ送る。
//
// ## なぜ要るか
//
// 監督されていないエージェントが更新を適用すると、入れ替える者も起こし直す者も
// いないまま正常終了する（2026-09-29、RHEL 機で約 3 時間テレメトリが途絶えた）。
// そこで適用を止めた（cmd/agent/agentupdate.go）が、**止めたことが端末の中に
// しか無いと、今度は「更新が永久に入らない端末」が外から見えなくなる。**
//
// 送り先はウォッチドッグの状態と同じ口（agents.watchdog_update_error）にする。
// 意味が合っているから —— この端末では「ウォッチドッグが更新を据えられない」
// ことが常に成り立っている。新しい列を足すと RLS 台帳まで連鎖で動くので、
// 1 端末 1 行の事実はここに載せる。
//
// **更新が提示されていないときも送る**（heldVersion が空）。監督されていない
// 端末は、次のリリースが出た瞬間に止まる端末である。出てから数えるのでは遅い。
// 版もダイジェストも空で送るのは、そこに入れるウォッチドッグが無いため。
func (u *Updater) ReportUnsupervised(ctx context.Context, reason, heldVersion string) error {
	return u.postWatchdogReport(ctx, WatchdogReport{
		Error:   UnsupervisedMessage(reason, heldVersion),
		ErrorAt: time.Now().UTC().Format(time.RFC3339),
	})
}

// UnsupervisedPrefix はサーバ側で「監督者なし」を他の据え付け失敗と見分けるための
// 固定の書き出し。文言を変えるときはサーバ側の集計（store.UnsupervisedPrefix）と
// 揃えること。
const UnsupervisedPrefix = "ウォッチドッグの監督下にありません"

// UnsupervisedMessage はサーバとログに出す文言を組み立てる。
func UnsupervisedMessage(reason, heldVersion string) string {
	msg := UnsupervisedPrefix + "。エージェントの自動更新は適用されません"
	if heldVersion != "" {
		msg += fmt.Sprintf("（版 %s の適用を保留中）", heldVersion)
	}
	if reason != "" {
		msg += ": " + reason
	}
	return msg
}
