package transport

import (
	"context"

	"google.golang.org/grpc/metadata"
)

// appendHeartbeatMD はハートビートのメタデータを 1 つ足す。値が印字可能な
// ASCII だけなら `key`、それ以外を含むなら `key-bin` で送る。
//
// ★**gRPC のメタデータ値は印字可能な ASCII しか通らない。** grpc-go は
// それ以外を含む値を送信前に拒否し、**RPC ごと失敗させる。** Windows の
// `x-telemetry-detail` は日本語（`memscan=failed(開けなかったプロセス …)`）を
// 含むので、gRPC のハートビートが毎回失敗して REST に落ちていた。REST は
// メトリクスを受け取らず、移行モードでは身元も捨てるので、`cpu_usage` が
// 古い 100% のまま残りヘルス警告が毎時鳴った（2026-10-21、Windows 2 台）。
//
// `-bin` は任意のバイト列を運べる（gRPC が base64 で包む）。サーバは
// `key-bin` を優先して読む（server/internal/ingestion/heartbeat_md.go）。
// 古いサーバは `-bin` を読まないので説明文が抜けるが、ハートビートは通る。
func appendHeartbeatMD(ctx context.Context, key, val string) context.Context {
	if val == "" {
		return ctx
	}
	if !printableASCII(val) {
		key += "-bin"
	}
	return metadata.AppendToOutgoingContext(ctx, key, val)
}

// printableASCII は grpc-go がメタデータ値に許す範囲（0x20–0x7E）か。
func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
