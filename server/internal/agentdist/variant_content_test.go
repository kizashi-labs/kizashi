package agentdist

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/metrics"

	"github.com/edr-platform/server/internal/srcscan"
)

// 変種の実体を 1 つ置いた配布ディレクトリを作ります。
func dirWith(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, src := range files {
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatalf("%s を読めません: %v", src, err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o755); err != nil { // #nosec G306 -- 配布物は実行可能
			t.Fatal(err)
		}
	}
	return dir
}

func variantState(t *testing.T, variants []VariantContent, name string) VariantContent {
	t.Helper()
	for _, vc := range variants {
		if vc.Variant == name {
			return vc
		}
	}
	t.Fatalf("変種 %q が結果にありません（%d 件）", name, len(variants))
	return VariantContent{}
}

// ★**これが 2026-10-28 に実測した形そのものです。**
//
// `edr-agent-linux-amd64-ebpf` と `edr-agent-linux-amd64` が**バイト単位で
// 同一**（イメージの `cp` が作る弱い複製）。整合は完全に取れているので
// CheckManifest は何も言わず、deliverable は 1 のままでした。
func TestTheImageCopyUnderTheVariantNameIsWeak(t *testing.T) {
	plain := buildTiny(t, "ebpf", "1.4.33")
	dir := dirWith(t, map[string]string{
		"edr-agent-linux-amd64":      plain,
		"edr-agent-linux-amd64-ebpf": plain, // 同じ中身を別名で置く（実機と同じ）
	})

	vc := variantState(t, CheckVariants(dir), "ebpf")
	if vc.State != VariantWeak {
		t.Errorf("state = %q, want %q（名前は -ebpf だが prevention が無い）", vc.State, VariantWeak)
	}
	if len(vc.Offenders) != 1 || vc.Offenders[0] != "edr-agent-linux-amd64-ebpf" {
		t.Errorf("Offenders = %v, want [edr-agent-linux-amd64-ebpf]", vc.Offenders)
	}
	if vc.WantTag() != "prevention" {
		t.Errorf("WantTag = %q, want prevention —— `-ebpf` に `ebpf` を求めると"+
			"イメージの複製が通ります（それが 2 か月見逃された理由です）", vc.WantTag())
	}
	if !strings.Contains(vc.GotTags, "ebpf") {
		t.Errorf("GotTags = %q。配っているものが何なのかをログに出せません", vc.GotTags)
	}
}

// 強制版が載っていれば ok。
func TestTheEnforcingBuildUnderTheVariantNameIsOK(t *testing.T) {
	dir := dirWith(t, map[string]string{
		"edr-agent-linux-amd64-ebpf": buildTiny(t, "ebpf,prevention", "1.4.33"),
	})
	if vc := variantState(t, CheckVariants(dir), "ebpf"); vc.State != VariantOK {
		t.Errorf("state = %q, want %q（offenders=%v tags=%q）",
			vc.State, VariantOK, vc.Offenders, vc.GotTags)
	}
}

// **置かれていないことは異常ではありません。**
//
// 一覧に無いものは端末も要求できないので、「配っていない」だけです。ここを
// 異常にすると、macOS ESF 版を配らない構成で警報が鳴り続け、本物の
// 名前負け（weak）が埋もれます。
func TestAnAbsentVariantIsNotAFault(t *testing.T) {
	for _, vc := range CheckVariants(t.TempDir()) {
		if vc.State != VariantAbsent {
			t.Errorf("%s: state = %q, want %q", vc.Variant, vc.State, VariantAbsent)
		}
		if len(vc.Offenders) != 0 {
			t.Errorf("%s: Offenders = %v, want 空", vc.Variant, vc.Offenders)
		}
	}
}

// 読めないディレクトリでも落ちない（全部 absent と答える）。
func TestAnUnreadableDirectoryReportsAbsent(t *testing.T) {
	got := CheckVariants(filepath.Join(t.TempDir(), "ここには何もない"))
	if len(got) != len(AllVariants()) {
		t.Fatalf("%d 件、want %d 件", len(got), len(AllVariants()))
	}
	for _, vc := range got {
		if vc.State != VariantAbsent {
			t.Errorf("%s: state = %q, want %q", vc.Variant, vc.State, VariantAbsent)
		}
	}
}

// 変種を名乗らない名前と添えものについては、何も主張しません。
func TestPlainNamesAndSidecarsClaimNothing(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{"edr-agent-linux-amd64", false},
		{"edr-agent-linux-amd64.sha256", false},
		{"edr-agent-linux-amd64-ebpf.sha256", false},
		{"release.json", false},
		{"release.json.sig", false},
		{"edr-watchdog-linux-amd64", false},
		{"edr-agent-linux-amd64-ebpf", true},
		{"edr-agent-windows-amd64-prevention.exe", true},
		{"edr-agent-darwin-arm64-esf", true},
	}
	for _, c := range cases {
		if _, ok := variantOf(c.name); ok != c.want {
			t.Errorf("variantOf(%q) = %v, want %v", c.name, ok, c.want)
		}
	}
}

// 実体が複数ある変種（darwin の 2 アーキテクチャ）は、**重い方**を採ります。
// 1 つでも名前負けしていれば、それを要求する端末が居る以上 weak です。
func TestTheWorstFileDecidesTheVariantState(t *testing.T) {
	dir := dirWith(t, map[string]string{
		"edr-agent-darwin-arm64-esf": buildTiny(t, "esf", "1.4.33"),
		"edr-agent-darwin-amd64-esf": buildTiny(t, "ebpf", "1.4.33"), // esf が無い
	})
	vc := variantState(t, CheckVariants(dir), "esf")
	if vc.State != VariantWeak {
		t.Errorf("state = %q, want %q（片方が名前負けしている）", vc.State, VariantWeak)
	}
	if len(vc.Files) != 2 {
		t.Errorf("Files = %v, want 2 件", vc.Files)
	}
	if len(vc.Offenders) != 1 || vc.Offenders[0] != "edr-agent-darwin-amd64-esf" {
		t.Errorf("Offenders = %v, want [edr-agent-darwin-amd64-esf]", vc.Offenders)
	}
}

// Go のバイナリでないものは unreadable。**weak と断定しません** ——
// 分からないものを最悪として扱うと、Go 以外の配布物を 1 つ足すたびに鳴ります。
func TestANonGoBinaryIsUnreadableNotWeak(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "edr-agent-linux-amd64-ebpf"),
		[]byte("これは Go のバイナリではありません"), 0o755); err != nil { // #nosec G306 -- 配布物は実行可能
		t.Fatal(err)
	}
	if vc := variantState(t, CheckVariants(dir), "ebpf"); vc.State != VariantUnreadable {
		t.Errorf("state = %q, want %q", vc.State, VariantUnreadable)
	}
}

// ★**名前負けは配布を止めません。**
//
// 止めると**全端末の自動更新が止まります**。観測のみの agent が配られている
// 方がまだ軽いので、名指しして直し方を指すだけにしています。この分離が
// 外れると、強制版が載っていない環境で更新が一斉に止まります。
func TestAWeakVariantDoesNotStopDelivery(t *testing.T) {
	st := ManifestState{
		ManifestPresent: true, SignaturePresent: true, SignatureValid: true,
		Advertised: "1.0.0", ManifestVersion: "1.0.0",
	}
	if !st.Deliverable() {
		t.Fatal("前提が崩れています: この状態は配れるはずです")
	}
	st.Variants = []VariantContent{{Variant: "ebpf", State: VariantWeak}}
	if !st.Deliverable() {
		t.Error("名前負けで Deliverable が false になりました。**全端末の更新が止まります**")
	}
	if st.Cause() != FaultNone {
		t.Errorf("Cause = %q, want 空 —— 名前負けは「配れない原因」ではありません", st.Cause())
	}
}

// CheckManifest が変種も見ていること。**Observe だけで見ると、画面
// （agent_distribution_handler）と指標が別の事実を見ます。**
func TestCheckManifestObservesVariants(t *testing.T) {
	dir := dirWith(t, map[string]string{
		"edr-agent-linux-amd64-ebpf": buildTiny(t, "ebpf", "1.4.33"),
	})
	st := CheckManifest(dir, "1.4.33")
	if len(st.Variants) != len(AllVariants()) {
		t.Fatalf("Variants = %d 件, want %d 件", len(st.Variants), len(AllVariants()))
	}
	if vc := variantState(t, st.Variants, "ebpf"); vc.State != VariantWeak {
		t.Errorf("state = %q, want %q", vc.State, VariantWeak)
	}
}

// ★**該当する 1 つだけでなく、全部を毎回書くこと。**
//
// 書かないと、状態が変わったときに前の系列が 1 のまま残り、**直したはずの
// 警報が鳴り続けます**（AgentManifestFault と同じ理由）。weak → ok の順で
// 測り、weak の系列が 0 に戻ることを確かめます。
func TestEveryVariantStateIsWrittenEachCycle(t *testing.T) {
	weakDir := dirWith(t, map[string]string{
		"edr-agent-linux-amd64-ebpf": buildTiny(t, "ebpf", "1.4.33"),
	})
	Observe(weakDir, "1.4.33")
	if got := variantGauge(t, "ebpf", VariantWeak); got != 1 {
		t.Fatalf("weak = %v, want 1", got)
	}

	okDir := dirWith(t, map[string]string{
		"edr-agent-linux-amd64-ebpf": buildTiny(t, "ebpf,prevention", "1.4.33"),
	})
	Observe(okDir, "1.4.33")
	if got := variantGauge(t, "ebpf", VariantWeak); got != 0 {
		t.Errorf("直った後も weak = %v（want 0）。前の系列が残るので警報が鳴り続けます", got)
	}
	if got := variantGauge(t, "ebpf", VariantOK); got != 1 {
		t.Errorf("ok = %v, want 1", got)
	}

	// 置かれていない変種も毎回書かれていること（消えた変種の 1 が残らない）。
	for _, s := range AllVariantStates {
		want := 0.0
		if s == VariantAbsent {
			want = 1
		}
		if got := variantGauge(t, "esf", s); got != want {
			t.Errorf("esf/%s = %v, want %v", s, got, want)
		}
	}
}

// variantGauge は 1 つの系列の値を読みます（gaugeValue は manifest_metrics_test.go）。
func variantGauge(t *testing.T, variant, state string) float64 {
	t.Helper()
	return gaugeValue(t, metrics.AgentVariantContent.WithLabelValues(variant, state))
}

// 変種の状態が**変わったときだけ**ログに出すこと。5 分ごとに同じ WARN を
// 出すと、本当に変わった瞬間が埋もれます。
//
// **1 周目は、ok と absent 以外を出します** —— 起動した時点で既に名前負け
// しているのが普通の入り方なので（実測は 2 か月その状態）、「変わっていない
// から黙る」にすると永久に出ません。
func TestVariantChangesAreReportedOnceAndOnChange(t *testing.T) {
	weak := []VariantContent{{Variant: "ebpf", State: VariantWeak}}
	ok := []VariantContent{{Variant: "ebpf", State: VariantOK}}

	var w variantWatch
	if got := w.changed(weak); len(got) != 1 {
		t.Fatalf("1 周目で %d 件。起動時に既に名前負けしている場合に黙ります", len(got))
	}
	if got := w.changed(weak); len(got) != 0 {
		t.Errorf("変わっていないのに %d 件出ました（毎周期鳴ります）", len(got))
	}
	if got := w.changed(ok); len(got) != 1 || got[0].State != VariantOK {
		t.Errorf("直ったことが出ません: %v。直った時刻が読めなくなります", got)
	}

	// 1 周目の ok と absent は黙る（正常な状態を起動ごとに書かない）。
	var quiet variantWatch
	if got := quiet.changed([]VariantContent{
		{Variant: "ebpf", State: VariantOK},
		{Variant: "esf", State: VariantAbsent},
	}); len(got) != 0 {
		t.Errorf("1 周目の正常な状態で %d 件出ました", len(got))
	}
}

// ★**配り始めた変種には、求めるタグを決めてあること。**
//
// 表に無い接尾辞について CheckVariants は何も主張しません。**それは静かな
// 行き止まりです** —— 新しい変種を配っても、名前負けを誰も測りません。
// ワークフローが downloads/ へ commit する名前から接尾辞を数えて、表に
// 無ければ落とします（variant_collision_test.go と同じ考え）。
//
// **ここで落ちたら、表に足す前に「その変種を裏づける build タグは何か」を
// 決めてください。** ワークフローの `go build` の `-tags` が出どころです。
func TestEveryShippedVariantHasARequiredTag(t *testing.T) {
	t.Skip("公開版は配布物を作るワークフローの一部を同梱しない")
	shipped := namesCommittedByWorkflows(t, filepath.Join("..", "..", "..", ".github", "workflows"))
	// 2026-12-15 から強制版 2 本はワークフローではなく、リリースの組み立てが焼く。
	for n := range namesBuiltForRelease(t, forcedBuildScript) {
		shipped[n] = true
	}
	if len(shipped) < 2 {
		t.Fatalf("ワークフローから %d 名しか読めませんでした。走査が壊れています", len(shipped))
	}

	// 「変種らしい接尾辞」は、素の名前（platform-arch で終わるもの）との差で
	// 見ます。arch の語を並べるより、**既に配っている名前から引く**方が
	// 新しい arch が増えたときに嘘になりません。
	arch := map[string]bool{"amd64": true, "arm64": true, "386": true, "armv7": true}

	var undecided []string
	for name := range shipped {
		base := strings.TrimSuffix(name, ".exe")
		i := strings.LastIndex(base, "-")
		if i < 0 {
			continue
		}
		suffix := base[i+1:]
		if arch[suffix] {
			continue // 素の名前
		}
		if _, ok := requiredVariantTag[suffix]; !ok {
			undecided = append(undecided, name+"（接尾辞 -"+suffix+"）")
		}
	}
	sort.Strings(undecided)
	for _, n := range undecided {
		t.Errorf("%s を配っていますが、その変種を裏づける build タグが決まっていません。\n"+
			"  requiredVariantTag に足してください（出どころはワークフローの go build の -tags）。\n"+
			"  決めないと、名前だけが変種で中身が別の build でも、誰も測りません"+
			"（実測 2026-10-28: -ebpf がその状態で 2 か月配られていました）", n)
	}

	// 表の側も腐らせない。配っていない変種を残すと、次に読む人が
	// 「これは配っている」という誤った前提を置きます。
	//
	// ★**ここは名前ではなく接尾辞で見ます。** `namesCommittedByWorkflows` は
	// 解決済みのファイル名しか拾えませんが、`agent-macos-esf.yml` は
	// `downloads/edr-agent-darwin-${arch}-esf` のようにシェル変数で名前を
	// 組みます。名前で突き合わせると **esf を「配っていない」と誤って断じ**ます
	// （実際にこの検査が最初にそう言いました）。走査の弱さを、表の誤りとして
	// 報告してはいけません。
	for v := range requiredVariantTag {
		if !someWorkflowShipsVariantSuffix(t, v) {
			t.Errorf("requiredVariantTag に %q がありますが、どのワークフローも"+
				"その接尾辞の配布物を downloads/ へ置いていません。"+
				"配るのをやめたなら表から消してください", v)
		}
	}
}

// someWorkflowShipsVariantSuffix は、どれかのワークフローが `downloads/` へ
// この接尾辞の配布物を置いているかを返します。**名前が解決できなくても
// 見えるように、同じ行に `downloads/` と `-<変種>` が在ることで判断します。**
func someWorkflowShipsVariantSuffix(t *testing.T, variant string) bool {
	t.Helper()
	// リリースの組み立てが焼く強制版（2026-12-15 から。ワークフローは commit しない）
	for n := range namesBuiltForRelease(t, forcedBuildScript) {
		if strings.HasSuffix(strings.TrimSuffix(n, ".exe"), "-"+variant) {
			return true
		}
	}
	dir := filepath.Join("..", "..", "..", ".github", "workflows")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ワークフローを読めません: %v", err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yml") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		for _, line := range strings.Split(srcscan.Code(b), "\n") {
			tr := strings.TrimSpace(line)
			if strings.HasPrefix(tr, "#") {
				continue
			}
			if !strings.Contains(tr, "git add") && !strings.Contains(tr, "cp ") {
				continue
			}
			if strings.Contains(tr, "downloads/") && strings.Contains(tr, "-"+variant) {
				return true
			}
		}
	}
	return false
}
