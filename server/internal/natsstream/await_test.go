package natsstream

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
)

type fakeLookup struct {
	// readyAfter 回目の問い合わせ以降、全ストリームが在ることにする（0 なら最後まで無い）
	readyAfter int64
	calls      atomic.Int64
}

func (f *fakeLookup) Stream(ctx context.Context, name string) (jetstream.Stream, error) {
	n := f.calls.Add(1)
	if f.readyAfter > 0 && n >= f.readyAfter {
		return nil, nil
	}
	return nil, jetstream.ErrStreamNotFound
}

func TestAwaitStreams_WaitsUntilAllExist(t *testing.T) {
	// 1 巡目（3 本）は無く、2 巡目から在る
	f := &fakeLookup{readyAfter: int64(len(Definitions)) + 1}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := awaitStreams(ctx, f, 10*time.Millisecond); err != nil {
		t.Fatalf("そろったのにエラー: %v", err)
	}
	if f.calls.Load() < int64(len(Definitions))*2 {
		t.Fatalf("待たずに返りました（問い合わせ %d 回）", f.calls.Load())
	}
}

func TestAwaitStreams_GivesUpWithMissingNames(t *testing.T) {
	f := &fakeLookup{}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	err := awaitStreams(ctx, f, 10*time.Millisecond)
	if err == nil {
		t.Fatal("そろっていないのに nil を返しました")
	}
	for _, d := range Definitions {
		if !strings.Contains(err.Error(), d.Name) {
			t.Errorf("エラーに %s が出ていません: %v", d.Name, err)
		}
	}
}
