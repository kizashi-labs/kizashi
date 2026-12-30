//go:build windows

package windows

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer は別 goroutine（time.AfterFunc）から書かれるログを受ける。
// bytes.Buffer をそのまま渡すと、検査が読む瞬間と書き込みが競合する。
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// 検査のための共通の下ごしらえ: 空の棚・監視ルート無し・標本が必ず出る状態・
// 短い確認時間・ログの受け皿。すべて元に戻す。
func setupLateCheck(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	savedAt := lastMissSampleAt.Load()
	lastMissSampleAt.Store(0)
	t.Cleanup(func() { lastMissSampleAt.Store(savedAt) })

	savedWait := fileActorLateCheck
	fileActorLateCheck = 80 * time.Millisecond
	t.Cleanup(func() { fileActorLateCheck = savedWait })

	fileActorMu.Lock()
	savedActors, savedRoots := fileActors, fileActorRoots
	fileActors = map[string]fileActorEntry{}
	fileActorRoots = nil
	fileActorMu.Unlock()
	t.Cleanup(func() {
		fileActorMu.Lock()
		fileActors, fileActorRoots = savedActors, savedRoots
		fileActorMu.Unlock()
	})
	return buf
}

// lateLineFor は、鍵 key についての「あとから控えられたか」の行を返す。
//
// ★★**鍵で絞るのが要る。** `slog.SetDefault` はグローバルなので、**前の検査が
// 仕掛けた `time.AfterFunc` の照会が、いまの検査の受け皿に書く。** この機では
// `waited_ms=80` の照会が **1,066ms 後**に発火する程度に止まるので、
// 受け皿を作り直しても他の検査の行が混ざる。受け皿の中身をまるごと見ていると、
// それを自分の答えとして読む。
//
// 鍵は JSON で `\device\…` → `\\device\\…` にエスケープされて出るので、
// **生のパスでは当たらない。** `json.Marshal` で同じ形にしてから探す。
func lateLineFor(buf *syncBuffer, key string) (string, bool) {
	q, err := json.Marshal(key)
	if err != nil {
		return "", false
	}
	want := `"lookup_key":` + string(q)
	for _, line := range strings.Split(buf.String(), "\n") {
		if strings.Contains(line, `"recorded_later"`) && strings.Contains(line, want) {
			return line, true
		}
	}
	return "", false
}

// 鍵 key についての確認の行が出るまで待つ（出なければ失敗）。
//
// ★上限は「起きるはずのことが起きていない」を指す**緩い番人**であって、
// 所要時間を測るものではない。だから広く取る。
func waitForLateLine(t *testing.T, buf *syncBuffer, key string) string {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		if line, ok := lateLineFor(buf, key); ok {
			return line
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("**あとから控えられたかの確認が、鍵 %q について出ていません。** "+
		"標本だけ出して確認を出さないと、競合か購読漏れかを区別できません。\n出力: %q",
		key, buf.String())
	return ""
}

// ★**外したあとで控えが来たら、recorded_later=true と遅れが出ること。**
//
// これが「競合」の目印。RDCW の通知が ETW の CREATE より先に届けば、
// 引き当ての時点では棚に無く、少しあとで入る。
//
// ★★**「控えを置くのが照会より先」を時計で作らない。** 以前はここで 20ms
// 眠って「控えが遅れて届いた」ことにし、`fileActorLateCheck` を 80ms に縮めて
// 照会を待っていた。照会が発火するのは**控えを置く行とは無関係に** 80ms 後
// なので、機械が止まれば控えより先に鳴る —— 実測 (2026-11-10〜11、この機) で
// `waited_ms=80` の照会が **1,066ms 後**に発火し、`recorded_later=false` /
// `lag_ms=0` で落ちた。待ち時間を延ばすのは「この機がどれだけ止まるか」を
// 閾値にすることなので、代わりに**順序をこの goroutine の実行順で作る**
// （照会は `logRecordedAfter` を自分で呼ぶ）。
//
// **照会が時間で発火すること自体**は、下の `…NotRecordedLater` が見ている
// （控えを置かない側なので、そもそも競合しない）。
func TestALateRecordIsReportedAsRecordedLater(t *testing.T) {
	const dos = `C:\Users\test\late-arrival.txt`
	nt := dosPathToNT(dos)
	if nt == dos {
		t.Skip("このホストでは C: の NT パスを引けません")
	}
	buf := setupLateCheck(t)

	// 照会を時間で発火させない。1 時間にしておけば `takeFileActor` が仕掛ける
	// タイマーはこの検査の中では鳴らず、鍵 key の行は自分が呼んだ 1 本だけになる。
	// **`waited` は延ばす前の値を使う** —— 固定したいのは本番が名乗る計器の形で、
	// 「1 時間待った」はこの検査が発火を止めるために入れた都合である。
	waited := fileActorLateCheck
	fileActorLateCheck = time.Hour

	// 外した時刻。**5ms 前**にしておくのは `lag_ms` が 0 に丸まらないため
	// （遅れは眠って作るのではなく、外した時刻の方で作る）。
	missAt := time.Now().Add(-5 * time.Millisecond)
	if _, pid := takeFileActor(dos); pid != 0 {
		t.Fatalf("空の棚から pid=%d が返りました", pid)
	}
	// ETW の控えが遅れて届いた。
	recordFileActor(nt, 7777)
	// 照会。**控えを置いたあとで**呼ぶので、順序は時計に依らない。
	key := lookupKeyFor(dos)
	logRecordedAfter(key, missAt, waited)

	out := waitForLateLine(t, buf, key)
	if want := `"waited_ms":80`; !strings.Contains(out, want) {
		t.Errorf("計器が待ち時間を %s と名乗っていません（延ばした側の値を"+
			"読んでいませんか）。\n出力: %q", want, out)
	}
	if !strings.Contains(out, `"recorded_later":true`) {
		t.Errorf("**遅れて控えが来たのに recorded_later=true になっていません。** "+
			"競合を見逃します。\n出力: %q", out)
	}
	if strings.Contains(out, `"lag_ms":0,`) {
		t.Errorf("遅れが 0 になっています（控えの時刻を見ていません）。\n出力: %q", out)
	}
}

// ★**控えが来なければ、recorded_later=false が出ること。**
//
// これが「ETW がその作成を見ていない」の目印。true しか出ない実装だと、
// 購読漏れを競合と取り違える。
//
// ★★**いまこの 1 本だけが、照会の配線を見ている。** `noteFileActorMiss` の
// `time.AfterFunc(fileActorLateCheck, …)` を丸ごと消しても、上の
// `…RecordedLater` は `logRecordedAfter` を直接呼ぶので緑のままである。
// ここは `takeFileActor` 経由なので、配線を通る唯一の経路。
//
// **だから、ここを同じやり方（照会を直接呼ぶ形）で決定的にしてはならない。**
// やるなら**先に配線の見張りを別に立てること** —— でないと、本番の
// 「時間が来たら照会する」が誰にも検査されなくなる。この 1 本は控えを
// 置かない側なので、そもそも控えと照会が競合せず、時計に頼っても安定する。
func TestAMissingRecordIsReportedAsNotRecordedLater(t *testing.T) {
	const dos = `C:\Users\test\never-recorded.txt`
	if dosPathToNT(dos) == dos {
		t.Skip("このホストでは C: の NT パスを引けません")
	}
	buf := setupLateCheck(t)

	takeFileActor(dos)

	out := waitForLateLine(t, buf, lookupKeyFor(dos))
	if !strings.Contains(out, `"recorded_later":false`) {
		t.Errorf("控えが来ていないのに recorded_later=false になっていません。\n出力: %q", out)
	}
}

// 外す前からあった控えは「あとから来た」に数えないこと。
//
// それがあったなら、そもそも外れていない。数えると、同じパスへの古い控えを
// 競合と取り違える。
func TestRecordedAfterIgnoresEarlierRecords(t *testing.T) {
	fileActorMu.Lock()
	saved := fileActors
	fileActors = map[string]fileActorEntry{}
	since := time.Now()
	fileActors[`\device\harddiskvolume1\before`] = fileActorEntry{pid: 1, at: since.Add(-time.Second)}
	fileActors[`\device\harddiskvolume1\after`] = fileActorEntry{pid: 2, at: since.Add(300 * time.Millisecond)}
	fileActorMu.Unlock()
	t.Cleanup(func() {
		fileActorMu.Lock()
		fileActors = saved
		fileActorMu.Unlock()
	})

	if later, _ := recordedAfter(`\device\harddiskvolume1\before`, since); later {
		t.Error("外す前からあった控えを「あとから来た」に数えています")
	}
	later, lag := recordedAfter(`\device\harddiskvolume1\after`, since)
	if !later || lag != 300*time.Millisecond {
		t.Errorf("あとから来た控えを正しく読めていません: later=%v lag=%v", later, lag)
	}
	if later, _ := recordedAfter(`\device\harddiskvolume1\none`, since); later {
		t.Error("存在しない鍵を「あとから来た」に数えています")
	}
}
