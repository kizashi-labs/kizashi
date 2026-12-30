package agentdist

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/edr-platform/server/internal/metrics"
	dto "github.com/prometheus/client_model/go"
)

// fakeSink は記録先の代わりです。**呼ばれた内容をそのまま持ちます** ——
// 件数だけ数えると、「記録した」と「正しい値を記録した」が区別できません。
type fakeSink struct {
	last     map[string]string
	lastErr  error
	recorded []Change
	recErr   error
	loads    int
}

func (f *fakeSink) LastDigests(context.Context) (map[string]string, error) {
	f.loads++
	return f.last, f.lastErr
}

func (f *fakeSink) RecordChange(_ context.Context, file, from, to string) error {
	f.recorded = append(f.recorded, Change{File: file, From: from, To: to})
	return f.recErr
}

// ★ この検査が、2026-09-24 に起きたことそのものです。
//
// 配布物 1 件が差し替えられ、**サイドカーと release.json も一緒に更新され、
// 版も据え置き**でした。CheckManifest から見るとすべて整合しており、
// `Deliverable()` は 1 のままです（正しい判定です）。それでも
// **入れ替わったこと自体は残らなければいけません。**
func TestASameVersionSwapIsRecordedEvenThoughEverythingStaysConsistent(t *testing.T) {
	d := t.TempDir()

	// 1 周目: 正規の配布物。
	writeConsistentDir(t, d, "1.4.14", "LEGIT-BUILD")
	before := CheckManifest(d, "1.4.14")
	if !before.Deliverable() {
		t.Fatalf("前提が壊れています。整合しているのに配れない判定です: %s", before.Reason())
	}

	sink := &fakeSink{}
	tr := NewContentTracker(sink)
	if got := tr.Apply(context.Background(), before.ContentHashes); len(got) == 0 {
		t.Fatal("初回観測が記録されていません。**再起動後に前回値が引けなくなります**")
	}
	for _, c := range sink.recorded {
		if !c.FirstSeen() {
			t.Errorf("1 周目は初回観測のはずです: %+v", c)
		}
	}

	// 2 周目: 版は据え置きのまま中身だけ差し替え、マニフェストも署名も作り直す。
	sink.recorded = nil
	writeConsistentDir(t, d, "1.4.14", "SWAPPED-BUILD")
	after := CheckManifest(d, "1.4.14")
	if !after.Deliverable() {
		t.Fatalf("差し替え後も整合しているはずです: %s", after.Reason())
	}
	if after.ManifestVersion != before.ManifestVersion {
		t.Fatalf("版が動いてしまっています。この検査は据え置きを見ます: %q → %q",
			before.ManifestVersion, after.ManifestVersion)
	}

	changes := tr.Apply(context.Background(), after.ContentHashes)
	if len(changes) == 0 {
		t.Fatal("**版据え置きの差し替えが記録されていません。これがこの PR の対象です**")
	}

	var sawBinary bool
	for _, c := range changes {
		if c.File != "edr-agent-linux-amd64" {
			continue
		}
		sawBinary = true
		if c.FirstSeen() || c.Removed() {
			t.Errorf("入れ替わりとして記録されていません: %+v", c)
		}
		if c.From == c.To {
			t.Errorf("旧値と新値が同じです: %+v", c)
		}
	}
	if !sawBinary {
		t.Errorf("差し替えた配布物が記録に出ていません: %+v", changes)
	}
	// ★**release.json と .sig はここには出ません。**
	//
	// 測る元の `ManifestState.ContentHashes` は**マニフェストに載った配布物
	// だけ**を持ちます。広げれば再署名も遷移として見えますが、正規の再署名が
	// 毎回「中身が入れ替わりました」として contentWatch に出てしまうので、
	// あちらは意図して配布物に絞っています。
	//
	// つまり**「署名だけが差し替わった」はこの記録では拾えません。**
	// そこは署名者の記録（releasegen --by）とホスト側の監査
	// （deploy/auditd/edr-dist.rules）の分担です。
	for _, c := range changes {
		if c.File == "release.json" || c.File == "release.json.sig" {
			t.Errorf("配布物以外が混れています: %+v", c)
		}
	}
	if len(sink.recorded) != len(changes) {
		t.Errorf("記録先に渡った件数が合いません: %d 件 vs %d 件",
			len(sink.recorded), len(changes))
	}
}

// 変化が無い周期では何も記録しないこと。**5 分ごとに同じ行を書くと、
// 本当に変わった瞬間が埋もれます。**
func TestNothingIsRecordedWhenNothingChanged(t *testing.T) {
	sink := &fakeSink{last: map[string]string{"a": "1"}}
	tr := NewContentTracker(sink)

	if got := tr.Apply(context.Background(), map[string]string{"a": "1"}); got != nil {
		t.Errorf("変化が無いのに記録しています: %+v", got)
	}
	if got := tr.Apply(context.Background(), map[string]string{"a": "1"}); got != nil {
		t.Errorf("2 周目も記録しています: %+v", got)
	}
	if len(sink.recorded) != 0 {
		t.Errorf("記録先に書いています: %+v", sink.recorded)
	}
	if sink.loads != 1 {
		t.Errorf("前回値の読み直しは 1 回だけのはずです: %d 回", sink.loads)
	}
}

// ★ 再起動をまたいで比較できること。
//
// 覚えていた集合を再起動で失うと、**止まっている間の差し替えが記録から
// 消えます。** この環境ではデプロイのたびに api が止まるので、現実に起きます。
func TestTheBaselineComesFromTheSinkSoARestartDoesNotBlindIt(t *testing.T) {
	sink := &fakeSink{last: map[string]string{"edr-agent-linux-amd64": "OLD"}}
	tr := NewContentTracker(sink) // 再起動直後の状態（メモリ上の記憶は空）

	changes := tr.Apply(context.Background(), map[string]string{"edr-agent-linux-amd64": "NEW"})
	if len(changes) != 1 {
		t.Fatalf("停止中の差し替えが 1 件記録されるはずです: %+v", changes)
	}
	if changes[0].From != "OLD" || changes[0].To != "NEW" {
		t.Errorf("旧値が sink から来ていません: %+v", changes[0])
	}
	if changes[0].FirstSeen() {
		t.Error("初回観測として記録されています。**停止中の差し替えが見えなくなります**")
	}
}

// 前回値が読めなかったことを「記録が無い」と混ぜないこと。
//
// 混ぜると、**DB が読めないだけで全件が「初回観測」として残ります** ——
// そのあと本物の差し替えが来ても、旧値が消えているので比較になりません。
func TestAFailedBaselineReadIsNotTreatedAsNoRecord(t *testing.T) {
	sink := &fakeSink{lastErr: errors.New("connection refused")}
	tr := NewContentTracker(sink)

	if got := tr.Apply(context.Background(), map[string]string{"a": "1"}); got != nil {
		t.Errorf("読めなかった周期に記録しています: %+v", got)
	}
	if len(sink.recorded) != 0 {
		t.Errorf("記録先に書いています: %+v", sink.recorded)
	}
	// 次の周期では、直前に観測した値が基準になります（問い合わせ直しません）。
	if got := tr.Apply(context.Background(), map[string]string{"a": "2"}); len(got) != 1 {
		t.Fatalf("次の周期の変化が拾えていません: %+v", got)
	}
	if sink.loads != 1 {
		t.Errorf("毎周期問い合わせ直しています（DB 停止中に記録が溢れます）: %d 回", sink.loads)
	}
}

// 無くなった配布物も残すこと。
func TestARemovedArtifactIsRecorded(t *testing.T) {
	sink := &fakeSink{last: map[string]string{"gone": "1", "stays": "2"}}
	tr := NewContentTracker(sink)

	changes := tr.Apply(context.Background(), map[string]string{"stays": "2"})
	if len(changes) != 1 || changes[0].File != "gone" {
		t.Fatalf("消えた配布物が記録されていません: %+v", changes)
	}
	if !changes[0].Removed() {
		t.Errorf("消失として記録されていません: %+v", changes[0])
	}
}

// 記録先が無い構成でも落ちないこと（DB を持たない起動）。
func TestNoSinkStillReportsChanges(t *testing.T) {
	tr := NewContentTracker(nil)
	tr.Apply(context.Background(), map[string]string{"a": "1"})
	if got := tr.Apply(context.Background(), map[string]string{"a": "2"}); len(got) != 1 {
		t.Errorf("sink が無いと変化を返しません: %+v", got)
	}
}

// 記録先が書けなくても、後続のファイルを処理し続けること。
func TestOneFailedWriteDoesNotStopTheRest(t *testing.T) {
	sink := &fakeSink{recErr: errors.New("write failed")}
	tr := NewContentTracker(sink)

	changes := tr.Apply(context.Background(), map[string]string{"a": "1", "b": "2"})
	if len(changes) != 2 {
		t.Fatalf("2 件とも返るはずです: %+v", changes)
	}
	if len(sink.recorded) != 2 {
		t.Errorf("1 件目の失敗で止まっています: %+v", sink.recorded)
	}
}

// CheckManifest が実体の値を捨てていないこと。**捨てていたのが原因でした。**
func TestCheckManifestKeepsTheDigestsItAlreadyComputed(t *testing.T) {
	d := t.TempDir()
	writeConsistentDir(t, d, "1.4.14", "BODY")

	st := CheckManifest(d, "1.4.14")
	got := st.ContentHashes["edr-agent-linux-amd64"]
	if want := sha256Hex("BODY"); got != want {
		t.Errorf("配布物の値が残っていません: %q, want %q", got, want)
	}
	// ★ release.json / .sig は**意図して入っていません**（上の註）。
	// 入っていたら、正規の再署名が入れ替わりとして鳴ります。
	for _, k := range []string{"release.json", "release.json.sig"} {
		if _, ok := st.ContentHashes[k]; ok {
			t.Errorf("%s が入っています。contentWatch が再署名で鳴ります", k)
		}
	}
	if !st.ContentHashesComplete {
		t.Error("数え切れているのに不完全と言っています。**この周期が比較から外れます**")
	}
}

// ★ 配布物が**読めなかった**周期は「不完全」と言うこと。
//
// 読めなかった配布物は ContentHashes に入りません。完全と言うと、Apply は
// それを「無くなった」と記録して基準を捨て、次の周期に「初回観測」にします ——
// release.json が壊れた周期と同じ穴です。**無い（ENOENT）は本物の消失なので、
// そちらは完全のまま**比べます。
func TestAnUnreadableArtifactMakesTheCycleIncomplete(t *testing.T) {
	cases := []struct {
		name    string
		breakIt func(t *testing.T, path string)
		want    bool
	}{
		{
			// 開けるが読めない（io.Copy が EISDIR）。root でも再現します。
			name: "読めない",
			breakIt: func(t *testing.T, path string) {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0o755); err != nil {
					t.Fatal(err)
				}
			},
			want: false,
		},
		{
			// 開けない（ENOENT 以外）。親がファイルなので ENOTDIR。
			name: "開けない",
			breakIt: func(t *testing.T, path string) {
				// ★Windows ではこの壊し方が作れない。ファイルの下のパスを開くと
				// ERROR_PATH_NOT_FOUND になり、Go はそれを「無い」（os.IsNotExist）と
				// 返すので、陰性対照の「無い」と同じ状態になる。手元の Windows で
				// 回すとここだけ必ず落ち、本物の赤と見分けられなかった
				// （2026-11-09）。配布ディレクトリを読むのは Linux の api だけ。
				if runtime.GOOS == "windows" {
					t.Skip("Windows ではファイルの下のパスが ENOTDIR ではなく「無い」になる")
				}
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(filepath.Dir(path), "release.json", "x"), path); err != nil {
					t.Fatal(err)
				}
			},
			want: false,
		},
		{
			// 陰性対照: 本当に無いのは消失として比べる。
			name: "無い",
			breakIt: func(t *testing.T, path string) {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			},
			want: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := t.TempDir()
			writeConsistentDir(t, d, "1.4.14", "BODY")
			c.breakIt(t, filepath.Join(d, "edr-agent-linux-amd64"))

			st := CheckManifest(d, "1.4.14")
			if len(st.Missing)+len(st.Mismatched) == 0 {
				t.Fatalf("壊したのに Missing も Mismatched も空です（壊し方が効いていません）: %+v", st)
			}
			if st.ContentHashesComplete != c.want {
				t.Errorf("ContentHashesComplete = %v, want %v", st.ContentHashesComplete, c.want)
			}
		})
	}
}

// writeConsistentDir は「実体・サイドカー・マニフェスト・署名がすべて整合した」
// 配布ディレクトリを作ります。**2026-09-24 に置かれたのと同じ形**です。
func writeConsistentDir(t *testing.T, dir, version, body string) {
	t.Helper()
	write(t, filepath.Join(dir, "edr-agent-linux-amd64"), body)
	sum := sha256Hex(body)
	write(t, filepath.Join(dir, "edr-agent-linux-amd64.sha256"), sum+"  edr-agent-linux-amd64\n")
	mf := `{"version":"` + version + `","artifacts":[{"filename":"edr-agent-linux-amd64","sha256":"` + sum + `"}]}`
	write(t, filepath.Join(dir, "release.json"), mf)
	write(t, filepath.Join(dir, "release.json.sig"), signFor(t, mf))
}

// ★ release.json が壊れている周期を挟んでも、差し替えが遷移として残ること。
//
// 壊れている周期の ContentHashes には配布物が入りません。それを比較に使うと、
// 全件を「消失」と記録して基準を捨て、次の周期に全件が「初回観測」になります。
// **その間に本物の差し替えがあっても From が空になり、指標も動きません** ——
// 配布物の差し替えと release.json の作り直しは同時に起きるので、この窓は
// 実際に踏みます（書き込みの途中で 5 分の周期が当たる）。
func TestASwapAcrossABrokenManifestCycleIsStillATransition(t *testing.T) {
	for _, tc := range []struct {
		name    string
		breakIt func(t *testing.T, dir string)
	}{
		{"途中で切れた release.json", func(t *testing.T, dir string) {
			write(t, filepath.Join(dir, "release.json"), `{"version":"1.4.14","artif`)
		}},
		{"release.json が無い", func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "release.json")); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			ctx := context.Background()

			writeConsistentDir(t, d, "1.4.14", "LEGIT-BUILD")
			sink := &fakeSink{}
			tr := NewContentTracker(sink)
			tr.ApplyState(ctx, CheckManifest(d, "1.4.14")) // 基準

			// 壊れた周期: 何も記録しない。**特に「消失」を残さない。**
			sink.recorded = nil
			tc.breakIt(t, d)
			broken := CheckManifest(d, "1.4.14")
			if broken.ContentHashesComplete {
				t.Fatal("前提が壊れています。配布物を数えられないのに完全と言っています")
			}
			if got := tr.ApplyState(ctx, broken); got != nil {
				t.Errorf("壊れた周期に記録しています: %+v", got)
			}
			for _, c := range sink.recorded {
				if c.Removed() {
					t.Errorf("壊れた周期に消失を記録しています: %+v", c)
				}
			}

			// 差し替え + マニフェスト復旧: 遷移として残り、指標が動くこと。
			sink.recorded = nil
			before := counterValue(t, metrics.AgentManifestContentChanged)
			writeConsistentDir(t, d, "1.4.14", "SWAPPED-BUILD")
			changes := tr.ApplyState(ctx, CheckManifest(d, "1.4.14"))

			var bin *Change
			transitions := 0
			for i, c := range changes {
				if c.FirstSeen() {
					t.Errorf("初回観測になっています。**基準が壊れた周期で捨てられています**: %+v", c)
				}
				if !c.Removed() && !c.FirstSeen() {
					transitions++
				}
				if c.File == "edr-agent-linux-amd64" {
					bin = &changes[i]
				}
			}
			if bin == nil {
				t.Fatalf("差し替えた配布物が記録に出ていません: %+v", changes)
			}
			if bin.From != sha256Hex("LEGIT-BUILD") || bin.To != sha256Hex("SWAPPED-BUILD") {
				t.Errorf("旧値→新値になっていません: %+v", *bin)
			}
			if got := counterValue(t, metrics.AgentManifestContentChanged) - before; got != float64(transitions) || got == 0 {
				t.Errorf("edr_agent_manifest_content_changed_total の増分 = %v, want %d", got, transitions)
			}
		})
	}
}

func counterValue(t *testing.T, c interface{ Write(*dto.Metric) error }) float64 {
	t.Helper()
	var m dto.Metric
	if err := c.Write(&m); err != nil {
		t.Fatalf("counter を読めません: %v", err)
	}
	return m.GetCounter().GetValue()
}

// 正規のリリース（版が変わった周期）の入れ替わりは、警報の指標に数えない。
// 記録には残す（版の移り変わりも 1 件として残る）。
//
// 実測 (2026-11-09): 1.4.39 → 1.4.40 を配った直後、api の再起動後の 1 周目で
// 14 本ぶん数え、EDRAgentArtifactsSwappedInPlace（critical）が鳴った。
func TestAReleaseThatRaisesTheVersionIsNotCountedAsAnInPlaceSwap(t *testing.T) {
	sink := &fakeSink{last: map[string]string{
		"edr-agent-linux-amd64": "OLD",
		ManifestVersionKey:      "1.4.39",
	}}
	tr := NewContentTracker(sink) // 配布 → api 再起動の直後
	before := counterValue(t, metrics.AgentManifestContentChanged)

	st := ManifestState{
		ManifestVersion:       "1.4.40",
		SignatureValid:        true,
		ContentHashesComplete: true,
		ContentHashes:         map[string]string{"edr-agent-linux-amd64": "NEW"},
	}
	changes := tr.ApplyState(context.Background(), st)

	if got := counterValue(t, metrics.AgentManifestContentChanged) - before; got != 0 {
		t.Errorf("版が上がった配布で指標が %v 増えました（正規のリリースで critical が鳴る）", got)
	}
	var sawFile, sawVersion bool
	for _, c := range changes {
		switch c.File {
		case "edr-agent-linux-amd64":
			sawFile = c.From == "OLD" && c.To == "NEW"
		case ManifestVersionKey:
			sawVersion = c.From == "1.4.39" && c.To == "1.4.40"
		}
	}
	if !sawFile || !sawVersion {
		t.Errorf("入れ替わりと版の移り変わりが記録に残っていません: %+v", changes)
	}
}

// 版が同じまま中身が入れ替わったら、今までどおり数える（このテストの対照。
// 2026-09-24 に起きた形）。再起動をまたいでも、前回の版は記録から引ける。
func TestASameVersionSwapAcrossARestartIsStillCounted(t *testing.T) {
	sink := &fakeSink{last: map[string]string{
		"edr-agent-linux-amd64": "OLD",
		ManifestVersionKey:      "1.4.40",
	}}
	tr := NewContentTracker(sink)
	before := counterValue(t, metrics.AgentManifestContentChanged)

	tr.ApplyState(context.Background(), ManifestState{
		ManifestVersion:       "1.4.40",
		SignatureValid:        true,
		ContentHashesComplete: true,
		ContentHashes:         map[string]string{"edr-agent-linux-amd64": "SWAPPED"},
	})
	if got := counterValue(t, metrics.AgentManifestContentChanged) - before; got != 1 {
		t.Errorf("版据え置きの入れ替わりで指標の増分 = %v, want 1（鳴らなくなる）", got)
	}
}

// 前回の版が記録に無い（この仕組みを入れた直後）なら、今までどおり数える。
// 「分からない」を「版が上がった」に倒すと、据え置きの差し替えを黙らせる。
func TestAnUnknownPreviousVersionStillCounts(t *testing.T) {
	sink := &fakeSink{last: map[string]string{"edr-agent-linux-amd64": "OLD"}}
	tr := NewContentTracker(sink)
	before := counterValue(t, metrics.AgentManifestContentChanged)
	tr.ApplyState(context.Background(), ManifestState{
		ManifestVersion:       "1.4.40",
		SignatureValid:        true,
		ContentHashesComplete: true,
		ContentHashes:         map[string]string{"edr-agent-linux-amd64": "NEW"},
	})
	if got := counterValue(t, metrics.AgentManifestContentChanged) - before; got != 1 {
		t.Errorf("前回の版が不明なのに数えませんでした（増分 %v）", got)
	}
}
