package middleware

import (
	"context"
	"errors"
)

// statusClientClosedRequest は「応答を返す前に、相手が接続を切った」の記録用の番号。
// HTTP の標準には無いので nginx の慣習に合わせる。応答としては返さない。
const statusClientClosedRequest = 499

// recordedStatus は、指標とログに残す状態を返す。
//
// 画面を移動すると、読み込み中の要求はブラウザが切る。DB の問い合わせも一緒に
// 取り消されるので、ハンドラは 500 を書く。それを 5xx のまま数えると、画面を
// 移動しただけで EDRHighAPIErrorRate（5%）の値が上がる（実測 2026-12-24）。
//
// ★clientCtx は c.Next() の**前**に取った文脈を渡すこと。内側で期限付きに差し替え
// られた文脈は、後始末の cancel() で必ず Canceled になり、本物の失敗まで隠れる。
//
// 期限切れ（DeadlineExceeded）はサーバの都合なので 5xx のまま。api が固まって相手が
// 諦めた場合もここでは 499 になるが、応答時間には入るので EDRAPIHighLatency で分かる。
func recordedStatus(clientCtx context.Context, written int) int {
	if written >= 500 && errors.Is(clientCtx.Err(), context.Canceled) {
		return statusClientClosedRequest
	}
	return written
}
