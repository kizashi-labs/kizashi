package main

import (
	"log/slog"

	"github.com/edr-platform/agent/internal/enrollment"
)

// handleBackgroundEnrollment は、起動時に失敗して裏でやり直した初回登録が
// 終わったときの後始末。設定を書き換えた（ConfigChanged）なら restart を呼び、
// 呼んだかどうかを返す。
//
// **書き換えたら再起動する。** 動いている gRPC クライアントは起動時の ID と
// 設定で作られており、ID が変わった・client_cert を新しく書いた、を後から
// 取り込めない。そのまま走らせると、古い ID で名乗り続けて証明書の CN と
// 食い違い、サーバは PermissionDenied を返し続ける（mTLS 構成では端末が
// 無期限に沈黙する）。再起動すれば新しい設定で起き上がる。
//
// restart は更新経路と同じく「root ctx の cancel ＋ 上限付きの強制終了」
// （main.go の restartForNewConfig）で、通常の停止経路を通して終わり、
// ウォッチドッグが起こし直す（ウォッチドッグは終了コードに依らず再起動する）。
// ウォッチドッグから見ると更新以外の自発的な終了なので、1 回だけエージェント
// 停止の記録が残る。登録直後の 1 回に限られるので許容している。
func handleBackgroundEnrollment(r enrollment.Result, restart func()) bool {
	switch {
	case r.Outcome == enrollment.NoToken:
		// ctx が終わった、またはトークンが消された
		return false
	case r.ConfigChanged:
		slog.Warn("初回登録に成功し agent.toml を書き換えました。新しい設定で起き直すため再起動します",
			"agent_id", r.AgentID, "id_changed", r.IDChanged)
		restart()
		return true
	default:
		slog.Info("初回登録に成功しました（再試行）", "agent_id", r.AgentID)
		return false
	}
}
