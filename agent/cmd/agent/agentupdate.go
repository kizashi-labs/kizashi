package main

// agentupdate.go — エージェント自身の更新を適用するかどうかを決める。
//
// ## 監督されていなければ適用しない
//
// 適用は「新しいバイナリと `.update-pending` を置いて正常終了し、**ウォッチドッグが
// 入れ替えて起こし直す**」形である（internal/updater の Apply）。ウォッチドッグが
// いなければ、置いたバイナリは誰にも据えられず、終了したプロセスは誰にも
// 起こされない。
//
// 2026-09-29 に RHEL 機 LINUX-ENDPOINT-01 で実測。管理画面のインストーラで
// agent だけが入っていた端末（edr-agent.service、`Restart=on-failure`）が 1.4.20 を
// 受け取り、`.update-pending` を書いて**終了コード 0 で終わった**。systemd は
// 起こし直さず（NRestarts=0、inactive (dead)）、**約 3 時間テレメトリが届かな
// かった**。サーバから見えたのは「オフライン」だけである。
//
// `Restart=always` の unit（#1286 以降）でも直らない。入れ替える者がいないので
// 旧版のまま起き直し、30 秒後にまた適用して終了する —— 試行の上限 (3 回) に
// 当たるまでテレメトリの穴を開け続け、その後も旧版のまま止まる。
// **どちらにしても更新は入らない。** 失うものは無いので、適用しない。
//
// ## 自分で入れ替える（(b) 案）を採らなかった理由
//
// 走っている自分の実行ファイルを書き換えることになり、壊れたときに巻き戻す者が
// 残らない（ウォッチドッグの試用期間とロールバックがそのためにある）。加えて
// 整合性の基準 (agent.sha256) の更新、SELinux のラベル（dataDir から rename した
// 実体は etc_t のままで、systemd から実行できなくなりうる）、ファイルシステムの
// 違い (#1076 の EXDEV) を、ウォッチドッグと二重に実装することになる。
// 監督されていない端末はウォッチドッグを入れる側で直す。

import (
	"context"
	"log/slog"

	"github.com/edr-platform/agent/internal/supervision"
	"github.com/edr-platform/agent/internal/updater"
)

// agentUpdater は applyAgentUpdate が使う updater.Updater の口。テストで差し替える。
type agentUpdater interface {
	Check(ctx context.Context) (*updater.UpdateInfo, error)
	Apply(ctx context.Context, info *updater.UpdateInfo) error
	ReportUnsupervised(ctx context.Context, reason, heldVersion string) error
	ReportPackageManaged(ctx context.Context, kind, heldVersion string) error
	ReportUpdateAbort(ctx context.Context, kind string, abortErr error, target string) error
	ReportUpdateNotAborted(ctx context.Context) error
}

// updateAbortState は「サーバに更新の中止が残っているかもしれない」を覚える。
//
// ## なぜ要るか
//
// 2026-10-01、RHEL 検証端末が手ビルド（版 0.1.0）に差し替えられ、毎時の更新が
// 「更新を中止しました: … を 3 回試しましたが…」で止まり続けた。**4 日間、
// サーバ側の誰も気づかなかった**（SSM で端末を直接読んで見つかった）。中止は
// 端末の ERROR ログにしか出ていなかった。
//
// 中止したら毎回送る。直ったら（最新と言われたら）一度だけ「中止していない」を
// 送って記録を消す。起動直後は「残っているかもしれない」から始める —— 前の
// プロセスが送った中止は、更新に成功して起き直した後もサーバに残っている。
// 健全な端末が送るのは起動ごとに 1 回だけになる。
type updateAbortState struct{ mayBeStale bool }

func newUpdateAbortState() *updateAbortState { return &updateAbortState{mayBeStale: true} }

// packageManaged は updater.PackageManaged。テストで差し替える。
//
// **パッケージ（deb / rpm）で入れた端末は自己更新しない**（台帳 P1-13）。
// そのサービスは User=edr・ProtectSystem=strict で、ウォッチドッグが本体を
// 入れ替える /usr/local/bin に書けず、入れ替えは毎回 read-only file system で
// 落ちて旧版のまま動き続けた（2026-12-07、systemd コンテナで実測）。
// 更新はパッケージ管理（apt / yum）に任せ、ここでは据えずに理由を報告する。
var packageManaged = updater.PackageManaged

// applyAgentUpdate は 1 回分の更新確認を行い、**適用して停止に入るべきとき
// だけ** true を返す。停止（cancel）は呼び出し側が行う。
//
// 監督の判定は毎回やり直す。ウォッチドッグは走っている間にも居なくなりうる
// （殺された・落ちた）ので、起動時の 1 回では足りない。
func applyAgentUpdate(ctx context.Context, u agentUpdater, aborts *updateAbortState, detect func() supervision.Result, label string) bool {
	sup := detect()

	info, err := u.Check(ctx)
	if err != nil {
		slog.Warn("[updater] バージョンチェックに失敗しました", "label", label, "error", err)
		// 更新を確かめられなくても、監督されていないことは報告できる。
		reportIfUnsupervised(ctx, u, sup, "")
		return false
	}

	// パッケージ管理下なら、監督の有無に関わらず据えない（入れ替える先に
	// 書けない）。提示が無くても報告する —— 次のリリースで届かない端末を、
	// 出る前に数えられるように（監督者なしと同じ考え方）。
	if pkg, kind := packageManaged(); pkg {
		held := ""
		if info != nil {
			held = info.Version
			slog.Info("[updater] パッケージ管理下の端末のため、自動更新は行いません。"+
				"apt / yum でパッケージを更新してください",
				"label", label, "version", info.Version, "package", kind)
		}
		if err := u.ReportPackageManaged(ctx, kind, held); err != nil {
			slog.Debug("[updater] パッケージ管理下であることを報告できませんでした", "error", err)
		}
		// apt / yum で最新になったなら、以前の自己更新で残した中止の記録を消させる。
		// ここで戻ると下の clearUpdateAbort に届かず、更新できた端末が画面で
		// 「更新中止」のまま残る（Codex の指摘、#2262）。
		if info == nil {
			clearUpdateAbort(ctx, u, aborts)
		}
		return false
	}

	if sup.State == supervision.Unsupervised {
		held := ""
		if info != nil {
			held = info.Version
			slog.Warn("[updater] ウォッチドッグの監督下にないため、更新を適用しません。"+
				"適用すると入れ替える者も起こし直す者もいないまま停止します。"+
				"ウォッチドッグ付きのインストーラで入れ直してください",
				"label", label, "version", info.Version,
				"reason", sup.Reason, "parent_pid", sup.ParentPID, "parent", sup.ParentName)
		}
		reportIfUnsupervised(ctx, u, sup, held)
		return false
	}

	if info == nil {
		// 最新と言われた。前に中止を送っていれば、ここで消させる。
		clearUpdateAbort(ctx, u, aborts)
		return false
	}
	if sup.State == supervision.Unknown {
		// 分からないことを理由に更新を止めない（従来どおり）。
		slog.Info("[updater] 監督者の有無を判定できません。従来どおり適用します", "reason", sup.Reason)
	}

	slog.Info("[updater] 新バージョンが利用可能です", "label", label, "version", info.Version)
	if err := u.Apply(ctx, info); err != nil {
		slog.Error("[updater] アップデートの適用に失敗しました", "error", err)
		// **中止はサーバへ届ける。** 回線やディスクの一時的な失敗は次の周期で
		// 通りうるので送らない。中止は同じ条件のままでは何度試しても通らず、
		// 端末のログにしか無いと 4 日でも誰も気づかない。
		if kind, ok := updater.AbortKindOf(err); ok {
			aborts.mayBeStale = true
			if rerr := u.ReportUpdateAbort(ctx, kind, err, info.Version); rerr != nil {
				slog.Warn("[updater] 更新の中止をサーバへ報告できませんでした", "kind", kind, "error", rerr)
			}
		}
		return false
	}
	return true
}

func clearUpdateAbort(ctx context.Context, u agentUpdater, aborts *updateAbortState) {
	if !aborts.mayBeStale {
		return
	}
	if err := u.ReportUpdateNotAborted(ctx); err != nil {
		// 消せなかったら次の周期でまた試す。古いサーバ（この口が無い）でも
		// 毎時 1 回の 404 で済む。
		slog.Debug("[updater] 更新の中止が解消したことを報告できませんでした", "error", err)
		return
	}
	aborts.mayBeStale = false
}

func reportIfUnsupervised(ctx context.Context, u agentUpdater, sup supervision.Result, held string) {
	if sup.State != supervision.Unsupervised {
		return
	}
	if err := u.ReportUnsupervised(ctx, sup.Reason, held); err != nil {
		slog.Warn("[updater] 監督者が居ないことをサーバへ報告できませんでした", "error", err)
	}
}
