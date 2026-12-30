package updater

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ─── 更新の中止をサーバへ届ける ───────────────────────────────────────
//
// ## なぜ要るか
//
// 2026-10-01 03:53Z、RHEL 検証端末（agent 11111111-…）の実行ファイルが手ビルド
// （`-X main.Version=dev-e4d7052`、起動ログ上は既定値の 0.1.0）に差し替えられた。
// 版が 0.1.0 なので update-check は毎時 1.4.21 を提示し、そのたびに Apply が
//
//	更新を中止しました: … を 3 回試しましたが、再起動後も中身が変わっていません
//
// で止まった。**これが 4 日続き、サーバもコンソールも誰も気づかなかった。**
// 見つかったのは SSM で端末のログを直接読んだからである。
//
// 中止は「この端末には更新が入らない」という事実で、ERROR ログに出すだけでは
// #1076・#1094 で踏んだ「端末だけが知っている失敗」の型そのものになる。
// ここで中止を種類つきの値にし、サーバへ送れるようにする。
//
// ## 文言は変えない
//
// 端末のログと docs の手順は「更新を中止しました」で引いている。種類は値の
// 側に持たせ、Error() の文言はこれまでと 1 文字も変えない。

// 中止の種類。サーバ側（store.AgentUpdateAbortKinds）と画面の文言はこの値で引く。
// 足すときは 3 か所を揃えること。
const (
	// AbortAttemptsExhausted は同じ実体の適用を上限まで試したが、再起動後も
	// 中身が変わっていない（入れ替えが失敗している）。
	AbortAttemptsExhausted = "attempts_exhausted"
	// AbortUnverifiable は署名済みマニフェストを取得・検証できない。
	AbortUnverifiable = "unverifiable"
	// AbortVersionMismatch はサーバが広告した版と署名済みマニフェストの版が違う。
	AbortVersionMismatch = "version_mismatch"
	// AbortNoVariant は署名済みマニフェストに自分の OS/arch/variant 向けの agent が無い。
	AbortNoVariant = "no_variant"
	// AbortDigestMismatch は落としたバイナリがマニフェストのダイジェストと違う。
	AbortDigestMismatch = "digest_mismatch"
	// AbortSizeMismatch は落としたバイナリがマニフェストの大きさと違う。
	AbortSizeMismatch = "size_mismatch"
	// AbortDowngrade は許可の無い版の降格（downgrade.go）。
	AbortDowngrade = "downgrade"
)

// AbortError は「更新を中止しました」系の失敗。一時的な失敗（回線・ディスク）と
// 違い、**同じ条件のまま次の周期に試しても通らない**ものだけをこれにする。
type AbortError struct {
	Kind string
	msg  string
	err  error
}

func (e *AbortError) Error() string { return e.msg }
func (e *AbortError) Unwrap() error { return e.err }

// abortf は Kind 付きの中止を作る。%w を含めば元の失敗も辿れる。
func abortf(kind, format string, args ...any) error {
	wrapped := fmt.Errorf(format, args...)
	return &AbortError{Kind: kind, msg: wrapped.Error(), err: errors.Unwrap(wrapped)}
}

// AbortKindOf は err が更新の中止なら、その種類を返す。
func AbortKindOf(err error) (string, bool) {
	var ae *AbortError
	if errors.As(err, &ae) {
		return ae.Kind, true
	}
	var de *ErrDowngradeRefused
	if errors.As(err, &de) {
		return AbortDowngrade, true
	}
	return "", false
}

// AgentUpdateReport はエージェント自身の更新の状態 1 回分。
//
// Aborted が false の報告は「中止は解消した」を意味し、サーバ側の記録を消す。
type AgentUpdateReport struct {
	Aborted bool   `json:"aborted"`
	Kind    string `json:"kind,omitempty"`
	Error   string `json:"error,omitempty"`
	// TargetVersion は提示された版、CurrentVersion は自分が名乗っている版。
	// 4 日続いた件は CurrentVersion が 0.1.0 だった —— 並べて見えることが要る。
	TargetVersion  string `json:"target_version,omitempty"`
	CurrentVersion string `json:"current_version,omitempty"`
	At             string `json:"at,omitempty"`
}

// AgentUpdateStatusPath は報告先。watchdog-status と同じハンドラ・同じ認証
// （AgentRESTAuth）で受ける。
//
// **watchdog-status の本文に相乗りさせなかった理由:** あの口は本文全体で
// ウォッチドッグの列を上書きする（版・ダイジェスト・失敗）。この報告を
// 知らない古いサーバに相乗りの本文が届くと、ウォッチドッグの状態が空で
// 上書きされ、**直前に届けた据え付けの失敗が消える**。別の口なら古いサーバは
// 404 を返すだけで、何も壊れない。
const AgentUpdateStatusPath = "/update-status"

// ReportUpdateAbort は更新の中止をサーバへ送る。
func (u *Updater) ReportUpdateAbort(ctx context.Context, kind string, abortErr error, target string) error {
	return u.postAgentUpdateReport(ctx, AgentUpdateReport{
		Aborted:        true,
		Kind:           kind,
		Error:          abortErr.Error(),
		TargetVersion:  target,
		CurrentVersion: u.currentVersion,
		At:             time.Now().UTC().Format(time.RFC3339),
	})
}

// ReportUpdateNotAborted は「いまは中止していない」をサーバへ送り、前に送った
// 中止の記録を消させる。
func (u *Updater) ReportUpdateNotAborted(ctx context.Context) error {
	return u.postAgentUpdateReport(ctx, AgentUpdateReport{
		Aborted:        false,
		CurrentVersion: u.currentVersion,
		At:             time.Now().UTC().Format(time.RFC3339),
	})
}

func (u *Updater) postAgentUpdateReport(ctx context.Context, rep AgentUpdateReport) error {
	return u.postAgentReport(ctx, AgentUpdateStatusPath, rep)
}
