package main

import (
	"os"
	"regexp"
	"testing"
)

// ★**失効の読み直しが起動されていること。**
//
// `auth.TokenBlocklist` の挙動の検査（`internal/auth`）は `resyncOnce` を直接
// 呼んで確かめている。**ここで `StartResync` を呼ばなくなっても、そちらは
// 緑のまま**で、本番では次の 3 つがまた効かなくなる:
//
//	他の replica でのログアウト            最長 24 時間
//	セッション管理の画面からの失効          次の再起動まで
//	管理者の強制ログアウト                  次の再起動まで
//
// 起動時の読み込み（LoadRevoked）だけが残っている状態が、直す前の姿である。
func TestTokenBlocklistResyncIsStarted(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("main.go を読めません: %v", err)
	}
	src := string(b)

	// 前提: blocklist をここで作っていること。作る場所が移ったなら、この検査も移す。
	if !regexp.MustCompile(`tokenBlocklist\s*:=\s*auth\.NewTokenBlocklist\(`).MatchString(src) {
		t.Fatal("premise broken: main.go で TokenBlocklist を作っていません。" +
			"作る場所が移ったなら、この検査も一緒に移すこと")
	}
	if !regexp.MustCompile(`tokenBlocklist\.StartResync\(ctx\)`).MatchString(src) {
		t.Fatal("tokenBlocklist.StartResync(ctx) が呼ばれていません。" +
			"**他の replica・セッション管理・管理者の強制ログアウトの失効が届きません**")
	}
	// セッション管理のハンドラに blocklist を渡していること（渡さないと、
	// そのプロセスでも読み直しまで効かない）。
	if regexp.MustCompile(`NewSessionHandler\(pool,\s*nil\)`).MatchString(src) {
		t.Error("NewSessionHandler に blocklist ではなく nil を渡しています")
	}
}
