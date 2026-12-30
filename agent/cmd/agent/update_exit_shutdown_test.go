package main

import (
	"os"
	"strings"
	"testing"
)

// 更新のための終了が、通常の停止経路を通ること。
//
// **os.Exit は defer も後続も飛ばします。** この main の末尾には
//
//	waitPlatformShutdown(10 * time.Second)
//
// があり、そこのコメントが理由を書いています ——「プロセスより長生きした ETW
// セッションは OS に登録されたまま残り、**次の起動を静かに壊す**」。
//
// 更新はその「次の起動」を数秒後に必ず行う経路です。**更新の終了だけが、
// いちばん悪い順序でセッションを残していました。**
//
// 検証端末で実測 (2026-09-01)。更新のたびに
//
//	スワップ完了 → 起動 0.6 秒後に 0xc0000005 → ロールバック
//	→ 30 秒後にまた更新 → 起動直後に exit status 2 → ロールバック
//	→ 3 回目でようやく成功
//
// を繰り返していました。終了コードが毎回違うのは、決定的なバグではなく残存
// セッションとの競合だからです。**その間サーバには新しい版として見えます**
// —— 落ちては巻き戻る端末が「更新済み」に見えました。
func TestUpdateExitGoesThroughGracefulShutdown(t *testing.T) {
	src := readMainSource(t)

	i := strings.Index(src, "アップデートを適用しました。ウォッチドッグによる再起動を待機します")
	if i < 0 {
		t.Fatal("更新の適用箇所が見つかりません。走査が届いていません")
	}
	// この行から関数の終わりまでを見ます。
	tail := src[i:]
	if end := strings.Index(tail, "\n\tgo func() {"); end > 0 {
		tail = tail[:end]
	}

	if !strings.Contains(tail, "cancel()") {
		t.Error("更新の終了が cancel() を呼んでいません。" +
			"**os.Exit で抜けると waitPlatformShutdown が走らず、ETW セッションが残ります** —— " +
			"直後に起動する新しいエージェントが、それに当たって落ちます")
	}
}

// 停止が終わらないときの上限が置かれていること。
//
// **セッションが残るより「更新が二度と入らない」方が重い**ので、保険は要ります。
func TestUpdateExitHasAGraceLimit(t *testing.T) {
	src := readMainSource(t)
	if !strings.Contains(src, "updateShutdownGrace") {
		t.Error("更新の停止に上限がありません。" +
			"停止が終わらないと、更新が永久に適用されません")
	}
}

// 通常の停止経路に waitPlatformShutdown が残っていること。
//
// 更新側を直しても、こちらが消えれば同じことになります。
func TestGracefulShutdownStillWaitsForPlatform(t *testing.T) {
	src := readMainSource(t)
	if !strings.Contains(src, "waitPlatformShutdown(") {
		t.Error("通常の停止経路が waitPlatformShutdown を呼んでいません。" +
			"**ETW セッションがプロセスより長生きし、次の起動を静かに壊します**")
	}
}

func readMainSource(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("main.go を読めません: %v", err)
	}
	return string(b)
}
