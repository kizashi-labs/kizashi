package agentcontract

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// **カーネルの単調時刻を、エポックからの時刻として使わないこと。**
//
// eBPF の `bpf_ktime_get_ns()` は**起動からの**ナノ秒を返します
// （CLOCK_MONOTONIC）。これをそのまま `time.Unix(0, ns)` に渡すと、
// 全イベントが `1970-01-01 + 稼働時間` になります。
//
// 検証EC2 の実測 (2026-09-04): Linux の `image_load` が全部そうなって
// おり、12,015 件溜まっていました。**壊れ方が見えにくい:**
//
//	「直近24時間」で数えると存在しない   → 画面にも検知にも出ない
//	相関の時間窓にも入らない             → 相関検知が動かない
//	retention は毎日きちんと落としている → ログ上は何も問題が無い
//
// 最後の点がとくに厄介でした。TimescaleDB は 1970 のチャンクを毎日
// 落としていたのに、**落とした 8 分後に作り直されていた**（チャンク
// 作成時刻 04:46 / retention 実行 04:38）。「retention が成功している
// のに古い行が残っている」という、原因の見えない形になります。
//
// **同じ誤りは2回書かれました。** `ebpf_loader.go` (ProcessEvent) で
// 先に見つかって直され、そのときコメントまで書かれていたのに、
// `library_loader.go` は取り残されていました。実測で、`platform/linux`
// の Timestamp 代入 10 箇所のうち 9 箇所は `time.Now()` で、1 箇所だけが
// 違いました。**この検査は、その 1 箇所が戻らないように置いてあります。**

// 走査の根は `agentRoot`（`answered_with_a_value_test.go` が定義）。
// **`internal/` だけにすると `cmd/` が範囲から外れます。**

// `time.Unix(0, ...TimestampNs...)` の形。**変数名は問いません** ——
// `raw.TimestampNs` でも `e.timestamp_ns` を写した別名でも当たるように、
// 「Unix(0, ...) の中に ns 由来の名前がある」で見ます。
var epochFromNs = regexp.MustCompile(`time\.Unix\(\s*0\s*,[^)]*(?i:timestampns|timestamp_ns|ktime)[^)]*\)`)

// bootTimeUsedAsEpoch — その行が違反か。
//
// **切り出してあるのは、判定を潰す変異を殺せるようにするためです。**
func bootTimeUsedAsEpoch(line string) bool {
	// コメントで説明している行は違反ではありません（この誤りは、直した
	// 経緯として必ず本文に書かれます）。
	if t := strings.TrimSpace(line); strings.HasPrefix(t, "//") {
		return false
	}
	return epochFromNs.MatchString(line)
}

type nsScan struct {
	offenders []string
	files     int
	// 正の対照。`platform/linux` に Timestamp 代入があること自体を数えます。
	timestampAssignments int
}

func scanForBootTimeAsEpoch(t *testing.T) nsScan {
	t.Helper()
	var out nsScan
	err := filepath.WalkDir(agentRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel := strings.TrimPrefix(filepath.ToSlash(path), filepath.ToSlash(agentRoot)+"/")
		if d.IsDir() {
			if rel == "vendor" {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		// bpf2go の生成物は構造体定義だけで、時刻の解釈をしません。
		if strings.Contains(rel, "_bpfe") {
			return nil
		}
		src, readErr := os.ReadFile(path)
		if readErr != nil {
			// **黙って飛ばすと、その file は走査から消えます。**
			t.Fatalf("%s を読めません: %v", rel, readErr)
		}
		out.files++
		for i, line := range strings.Split(string(src), "\n") {
			if strings.Contains(line, "Timestamp:") {
				out.timestampAssignments++
			}
			if bootTimeUsedAsEpoch(line) {
				out.offenders = append(out.offenders,
					rel+":"+itoa(i+1)+" "+strings.TrimSpace(line))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("走査が途中で終わりました: %v", err)
	}
	sort.Strings(out.offenders)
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

func TestBootTimeIsNeverUsedAsEpoch(t *testing.T) {
	s := scanForBootTimeAsEpoch(t)

	for _, o := range s.offenders {
		t.Errorf("%s\n  **`bpf_ktime_get_ns()` は起動からのナノ秒です。**"+
			"エポックとして解釈すると `1970-01-01 + 稼働時間` になり、"+
			"時間窓の問い合わせにも相関にも現れません —— 画面にも検知にも"+
			"出ないまま溜まります。受信時刻（`time.Now()`）を使うか、"+
			"起動時刻を足してください", o)
	}

	// **「違反 0 件」と「何も読んでいない」は同じ形をしています。**
	// 実測 (2026-09-04): 走査 file 400 以上 / Timestamp 代入 40 以上。
	if s.files < 100 {
		t.Errorf("走査した file が %d 個です。**違反が無いのではなく、"+
			"読んでいないだけかもしれません**", s.files)
	}
	if s.timestampAssignments < 10 {
		t.Errorf("`Timestamp:` の代入が %d 箇所しか見つかりません。"+
			"**走査が届いていない可能性があります**", s.timestampAssignments)
	}
	t.Logf("走査: %d file / `Timestamp:` の代入 %d 箇所 / 違反 %d 件",
		s.files, s.timestampAssignments, len(s.offenders))
}

// **判定を合成入力で見ます。** 木がいま緑でも、判定が働くことは
// ここで確かめられます。
func TestTheBootTimeJudgementRecognisesTheRealThing(t *testing.T) {
	// 実際に検証EC2 を壊していた行そのもの。
	if !bootTimeUsedAsEpoch("\t\t\tTimestamp:       time.Unix(0, int64(raw.TimestampNs)),") {
		t.Error("**本物を違反と見ていません。** これを潰すと、この検査は何も留めません")
	}
	// 直したあとの形。
	if bootTimeUsedAsEpoch("\t\t\tTimestamp:       time.Now(),") {
		t.Error("`time.Now()` を違反にしています")
	}
	// エポックからの ns を持つ値は正しい用法（単調時刻ではない）。
	if bootTimeUsedAsEpoch("\t\tt := time.Unix(0, int64(hdr.WallClockNs))") {
		t.Error("単調時刻ではない ns を違反にしています")
	}
	// 経緯を説明したコメントは違反ではありません。
	if bootTimeUsedAsEpoch("\t\t\t// This used to be time.Unix(0, TimestampNs), which stamped 1970.") {
		t.Error("**コメントを違反にしています。** 直した経緯を書けなくなります")
	}
}
