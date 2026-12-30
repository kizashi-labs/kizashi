package notification

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// **チャンネル一覧の読み出しで、error を捨てないこと。**
//
// `ListChannels` の呼び出しは 4 か所あり、**3 か所が `_` で error を
// 捨てていました**（2026-09-06 実測）。1 か所（`cmd/api` の再読み込み）
// だけが正しく処理しており、先例はありました。
//
// ## なぜ危険か
//
// 読み出しが失敗すると、空一覧がそのまま `LoadChannels` に渡ります。
// **空一覧は「チャンネルが未設定」とまったく同じ姿**です:
//
//	設定済みだが読めなかった   → 送信先 0 件 → 通知が一切出ない
//	本当に未設定               → 送信先 0 件 → 通知が一切出ない
//
// 画面にもログにも差が出ません。**設定したのに通知が来ない**という、
// いちばん気づきにくい壊れ方をします。
//
// 再読み込み側は `return` して**古い一覧を保ちます**。空で上書きすると、
// 以後すべての通知が「送信先がありません」で落ち続けるためです。
//
// ## この検査が見ているもの
//
// `cmd/` の中で `ListChannels` の戻り値の error を `_` で捨てている行。
// 実際の原因ではありませんでした（今回の「0 件」は severity が下限に
// 届かないという正しい挙動でした）が、**同じ症状を作りうる経路**です。

const channelsScanRoot = "../../cmd"

// discardedListChannels — その行が `ListChannels` の error を捨てているか。
//
// **切り出してあるのは、判定を潰す変異を殺せるようにするためです。**
func discardedListChannels(line string) bool {
	if !strings.Contains(line, "ListChannels(") {
		return false
	}
	// `x, _ :=` / `x, _ =` の形。`err` で受けていれば違反ではない。
	return regexp.MustCompile(`,\s*_\s*:?=`).MatchString(line)
}

func scanDiscardedChannelLoads(t *testing.T) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(channelsScanRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel := strings.TrimPrefix(filepath.ToSlash(path), filepath.ToSlash(channelsScanRoot)+"/")
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		src, readErr := os.ReadFile(path)
		if readErr != nil {
			// **黙って飛ばすと、その file は走査から消えます。**
			t.Fatalf("%s を読めません: %v", rel, readErr)
		}
		for _, ln := range srcscan.CodeLines(src) {
			if discardedListChannels(ln.Text) {
				out = append(out, rel+":"+itoa(ln.No))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("走査が途中で終わりました: %v", err)
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// 走査が届いていることの正の対照。**「違反 0 件」と「何も読んでいない」は
// 同じ形をしています。** 実測 (2026-09-06): 呼び出しは 4 か所。
const minChannelLoadSites = 3

func TestChannelLoadErrorsAreNeverDiscarded(t *testing.T) {
	// 正の対照: `ListChannels(` の呼び出し自体が見えていること。
	calls := 0
	_ = filepath.WalkDir(channelsScanRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") ||
			strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, _ := os.ReadFile(path)
		calls += strings.Count(string(src), "ListChannels(")
		return nil
	})
	if calls < minChannelLoadSites {
		t.Errorf("`ListChannels(` の呼び出しを %d しか見つけられていません（下限 %d）。"+
			"**違反が 0 件なのではなく、走査が届いていない可能性があります**",
			calls, minChannelLoadSites)
	}

	for _, site := range scanDiscardedChannelLoads(t) {
		t.Errorf("%s が `ListChannels` の error を捨てています。"+
			"**読めなかったときの空一覧は「チャンネルが未設定」と同じ姿になり、"+
			"設定済みなのに通知が一切出ない状態を、ログにも画面にも出さずに作ります**",
			site)
	}
}

// **判定を合成入力で見ます。** 木がいま緑でも、判定が働くことは
// ここで確かめられます。
func TestTheDiscardJudgementRecognisesTheRealThing(t *testing.T) {
	// 実際に 3 か所あった形。
	if !discardedListChannels("\tchannels, _ := store.NewNotificationStore(db).ListChannels(ctx)") {
		t.Error("**本物を違反と見ていません。** これを潰すと、この検査は何も留めません")
	}
	if !discardedListChannels("\t\t\tchs, _ = notifStore.ListChannels(ctx)") {
		t.Error("`=` の形を見落としています")
	}
	// 直したあとの形。
	if discardedListChannels("\tchannels, chErr := notifStore.ListChannels(ctx)") {
		t.Error("error を受けている行を違反にしています")
	}
	if discardedListChannels("\t\t\tchs, err := store.NewNotificationStore(db).ListChannels(ctx)") {
		t.Error("`err` で受けている行を違反にしています")
	}
	// 無関係な行。
	if discardedListChannels("\tfoo, _ := bar.ListAgents(ctx)") {
		t.Error("`ListChannels` 以外を違反にしています")
	}
}
