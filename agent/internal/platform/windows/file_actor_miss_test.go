//go:build windows

package windows

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// 最初の外れは必ず標本になり、以後は時間で間引かれること。
func TestTheFirstMissIsAlwaysSampledThenThrottledByTime(t *testing.T) {
	saved := lastMissSampleAt.Load()
	lastMissSampleAt.Store(0)
	t.Cleanup(func() { lastMissSampleAt.Store(saved) })

	t0 := time.Unix(1_800_000_000, 0)
	if !shouldSampleMissAt(t0) {
		t.Fatal("**最初の外れを標本にしていません。** 標本が出ないことと、" +
			"外れていないことが同じ顔になります")
	}
	if shouldSampleMissAt(t0.Add(time.Second)) {
		t.Error("1 秒後にまた出しています（間引きが効いていません）")
	}
	if !shouldSampleMissAt(t0.Add(fileActorMissSampleEvery + time.Second)) {
		t.Error("間隔が過ぎても出していません。**以後ずっと沈黙します**")
	}
}

// ★★**控えが空でも、外れの標本は実際に 1 行出ること。**
//
// これが最初の版（#1258）を落とせなかった検査の穴。あの版は間引きの判定と
// 鍵の選び方を別々に見ていて、**ログが実際に出るか**を見ていなかった。
// そして「控えが空なら出さない」という門で、起動直後の 1 件目を握り潰していた。
// 実測では 1.4.16 の 1 時間半で標本が 0 行だった。
//
// 判定の関数ではなく、**takeFileActor を通して出力そのもの**を見る。
func TestAMissIsLoggedEvenWhenNothingIsHeld(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	savedAt := lastMissSampleAt.Load()
	lastMissSampleAt.Store(0)
	t.Cleanup(func() { lastMissSampleAt.Store(savedAt) })

	fileActorMu.Lock()
	savedActors, savedRoots := fileActors, fileActorRoots
	fileActors = map[string]fileActorEntry{} // ★空の棚
	fileActorRoots = nil
	fileActorMu.Unlock()
	t.Cleanup(func() {
		fileActorMu.Lock()
		fileActors, fileActorRoots = savedActors, savedRoots
		fileActorMu.Unlock()
	})

	if _, pid := takeFileActor(`C:\Users\test\nothing-held.txt`); pid != 0 {
		t.Fatalf("空の棚から pid=%d が返りました", pid)
	}

	out := buf.String()
	if !strings.Contains(out, `"lookup_key"`) {
		t.Fatalf("**空の棚で外れたのに標本が出ていません。** これが #1258 の欠陥です。\n出力: %q", out)
	}
	if !strings.Contains(out, `"held":0`) {
		t.Errorf("控えが空であること（held=0）が出ていません。**空であること自体が答え**です。\n出力: %q", out)
	}
	if !strings.Contains(out, `"nt_converted"`) {
		t.Errorf("DOS→NT 変換が効いたかを出していません。\n出力: %q", out)
	}
}

// 控えの標本が「新しい順」であること。
func TestTheMissSampleShowsTheNewestKeys(t *testing.T) {
	fileActorMu.Lock()
	saved := fileActors
	fileActors = map[string]fileActorEntry{}
	now := time.Now()
	fileActors[`\device\harddiskvolume2\old`] = fileActorEntry{pid: 1, at: now.Add(-3 * time.Second)}
	fileActors[`\device\harddiskvolume2\mid`] = fileActorEntry{pid: 2, at: now.Add(-2 * time.Second)}
	fileActors[`\device\harddiskvolume2\new`] = fileActorEntry{pid: 3, at: now.Add(-1 * time.Second)}
	got := newestActorKeys(2)
	fileActors = saved
	fileActorMu.Unlock()

	if len(got) != 2 {
		t.Fatalf("%d 件返りました（2 件を期待）: %v", len(got), got)
	}
	if got[0] != `\device\harddiskvolume2\new` || got[1] != `\device\harddiskvolume2\mid` {
		t.Errorf("新しい順になっていません: %v", got)
	}
}

// 記録側の鍵と引き当て側の鍵が、同じ文字列になること。
func TestRecordedAndLookupKeysHaveTheSameShape(t *testing.T) {
	const dos = `C:\Users\test\sample.txt`
	nt := dosPathToNT(dos)
	if nt == dos {
		t.Skip("このホストでは C: の NT パスを引けません")
	}

	fileActorMu.Lock()
	saved, savedRoots := fileActors, fileActorRoots
	fileActors = map[string]fileActorEntry{}
	fileActorRoots = nil
	fileActorMu.Unlock()
	t.Cleanup(func() {
		fileActorMu.Lock()
		fileActors, fileActorRoots = saved, savedRoots
		fileActorMu.Unlock()
	})

	recordFileActor(nt, 4242)

	fileActorMu.Lock()
	keys := newestActorKeys(1)
	fileActorMu.Unlock()
	if len(keys) != 1 {
		t.Fatalf("控えられていません: %v", keys)
	}
	if lookup := lookupKeyFor(dos); keys[0] != lookup {
		t.Fatalf("**控えの鍵と引く鍵が違います**\n  控え: %s\n  引き: %s", keys[0], lookup)
	}
	if _, pid := takeFileActor(dos); pid != 4242 {
		t.Errorf("引き当てられませんでした（pid=%d）", pid)
	}
}
