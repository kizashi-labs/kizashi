package handlers

// 通知のテスト送信の型。notification_prefs_handler.go から切り出した。
// cmd/api/main.go が NoncoreDeps.EmailNotifier に渡すので、公開版（Kizashi。
// 通知設定の画面を同梱しない）でも型だけは要る（2026-12-18）。

import "context"

// TestSender is what NotificationPrefsHandler needs from the email notifier.
//
// インタフェースで受けるのは、**送信の実体を持ち込まないため**。
// handlers が internal/notification を直接抱えると、通知側の変更が
// ハンドラの再コンパイルを呼ぶ。
type TestSender interface {
	SendTest(ctx context.Context, to string) error
	SMTPConfigured() bool
}
