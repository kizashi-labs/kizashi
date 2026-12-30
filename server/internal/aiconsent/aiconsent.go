// Package aiconsent は「いま、この配備のデータを外部の AI API（Anthropic・
// OpenAI）へ送ってよいか」を 1 か所で答える。
//
// ★**顧客向けの文書がこれを約束している。** DPA（docs/legal/データ処理契約.md
// 添付書類B）・プライバシーポリシー §5.1・EULA は「AI 機能の外部送信は管理者の
// 明示的な同意が前提で、同意が無ければ一切送らない」と書く。個人情報保護法 §28
// （外国にある第三者への提供）に関わる。
//
// HTTP の経路は以前から middleware.RequireAIOptIn で止まっていたが、**背景で
// 動く経路はどれも同意を見ていなかった**（2026-12-14 にコードを読んで確認）:
//
//	investigation   深刻度 7 以上のアラートを NATS 経由で自動調査（OpenAI／Anthropic）
//	ai_triage       5 分ごとに未分析アラートを解析し、誤検知を自動で閉じる
//	detection_ai    検知エンジン（別プロセス）の Claude エージェント
//
// どれも起動条件は API キーの有無だけで、キーを置いた配備は同意なしに送っていた。
//
// 送る関数は、HTTP 要求を組み立てる前に Check を呼ぶ。外部の AI へ送る箇所が
// 増えたら赤になる検査は gate_test.go にある（ホスト名を含むファイルは Check を
// 呼んでいなければならない）。
package aiconsent

import (
	"context"
	"errors"

	"github.com/edr-platform/server/internal/metrics"
)

// Gate は同意があれば true を返す。読めなかったら false（送らない側）に倒すこと。
//
// 実装は ForPool(pool).Allowed（db.go）。別プロセス（detection）でも同じ値を
// 読めるよう、キャッシュではなく DB を短い間隔で読み直す。
type Gate func(ctx context.Context) bool

// ErrNotConsented は同意が無いので送らなかったことを表す。呼び手は
// errors.Is で見分け、失敗（BackgroundFailed）として数えないこと —— 既に
// edr_ai_external_withheld_total に数えてある。
var ErrNotConsented = errors.New("AI 外部送信の同意がありません（/admin/license の「AI 外部送信」）。外部の AI API へは送っていません")

// 経路の名前。指標のラベルに入るので、ここに無い値は使わない。
const (
	PathInvestigation = "investigation"
	PathAITriage      = "ai_triage"
	PathDetectionAI   = "detection_ai"
	PathAIAssist      = "ai_assist"
	PathAIChat        = "ai_chat"
)

// Check は同意があれば nil を返す。無ければ数えてから ErrNotConsented を返す。
//
// ★**gate が nil なら送らない。** 結線を忘れた経路が「同意あり」として送り出す
// のを防ぐため（以前の背景経路はまさに、同意を渡されていないまま送っていた）。
func Check(ctx context.Context, gate Gate, path string) error {
	if Allowed(ctx, gate, path) {
		return nil
	}
	return ErrNotConsented
}

// Allowed は Check と同じ判定・同じ数え方で、答えを真偽値で返す。
//
// **送る前に「この回は何もしない」と決めるだけの呼び手**（定期処理の入口）向け。
// 同意が無いのは失敗ではなく正当な運用で、数えるのはここ（
// edr_ai_external_withheld_total）が済ませるので、呼び手に渡す error が無い。
// error で受けて捨てると、tick の走査ゲートが「黙って捨てた error」と読む
// （2026-12-16、ai_triage_scheduler の runOnce がそれで赤になった）。
// 送る所そのものは Check を使うこと（TestEveryExternalAISenderChecksConsent）。
func Allowed(ctx context.Context, gate Gate, path string) bool {
	if gate != nil && gate(ctx) {
		return true
	}
	metrics.AIExternalWithheld.WithLabelValues(path).Inc()
	return false
}
