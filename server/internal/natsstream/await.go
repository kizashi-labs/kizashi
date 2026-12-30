package natsstream

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// StreamLookup is the slice of jetstream.JetStream that Await needs.
type StreamLookup interface {
	Stream(ctx context.Context, name string) (jetstream.Stream, error)
}

// Await は Definitions のストリームが全部そろうまで待つ。作りも変えもしない。
//
// **ストリームを作り・変えるのは api だけ**（deploy/nats/auth.conf）。ingestion と
// detection の資格からは $JS.API.STREAM.CREATE／UPDATE を外した —— ストリームを
// 作れる資格は、RePublish を付けて commands.> の deny を迂回できるから
// （2026-12-18 の見直し A1。手元の 3 台クラスタで実際に中継まで届いた）。
//
// every ごとに問い合わせ、ctx が切れたらそのときまだ無いストリームを並べて返す。
func Await(ctx context.Context, nc *nats.Conn, every time.Duration) error {
	js, err := jetstream.New(nc)
	if err != nil {
		return fmt.Errorf("JetStream コンテキストの取得に失敗しました: %w", err)
	}
	return awaitStreams(ctx, js, every)
}

func awaitStreams(ctx context.Context, js StreamLookup, every time.Duration) error {
	logged := false
	for {
		var missing []string
		var lastErr error
		for _, d := range Definitions {
			if _, err := js.Stream(ctx, d.Name); err != nil {
				missing = append(missing, d.Name)
				lastErr = err
			}
		}
		if len(missing) == 0 {
			slog.Info("NATSストリームがそろっていることを確かめました（作成は api が行う）")
			return nil
		}
		if !logged {
			slog.Warn("NATSストリームがまだありません。api が作るのを待ちます",
				"missing", missing, "error", lastErr)
			logged = true
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("NATSストリーム %v がそろいませんでした（api が起動して natsstream.Ensure を流したか）: %w",
				missing, lastErr)
		case <-time.After(every):
		}
	}
}
