package rulebundle

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// 台帳 P4-21: 端末側の定期確認（Poll）と、バンドルごと受け取る受け手
// （BundleApplier。メモリ走査が `memory` の印で選ぶため）。
//
// 確かめること:
//
//   - 告知を一度も受けていない端末が、定期確認で取り込める
//   - 告知なしで受け取った物が**いまの物より古く作られていたら入れない**
//     （版はハッシュで順序が無い。署名の内側の generated_at で巻き戻しを断る）
//   - 告知なしの経路でも、署名が違う・壊れた物は入れない
//   - 告げられて取り込めなかった版を、定期確認が**その版を指定して**やり直す
//   - 告知があれば古い版にも戻せる（意図した巻き戻しの道は残す）
//   - ディスクの控えが壊れていたら、覚えていた版を名乗らない

// signedBundleAt is signedBundle with an explicit generated_at.
func signedBundleAt(t *testing.T, k *ecdsa.PrivateKey, rules []Rule, generatedAt string) (raw []byte, sig, version string) {
	t.Helper()
	v, err := ComputeVersion(rules)
	if err != nil {
		t.Fatalf("版: %v", err)
	}
	sorted := append([]Rule(nil), rules...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	raw, err = json.Marshal(Bundle{
		SchemaVersion: SchemaVersion, Version: v,
		GeneratedAt: generatedAt, YARA: sorted,
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return raw, signWith(t, k, raw), v
}

// recordingApplier keeps every bundle it was handed.
type recordingApplier struct{ got []*Bundle }

func (r *recordingApplier) ApplyBundle(b *Bundle) error {
	r.got = append(r.got, b)
	return nil
}

// sinceServer serves one bundle and answers 304 when ?since= matches it.
type sinceServer struct {
	raw     []byte
	sig     string
	version string
	down    bool
	queries []string
}

func (s *sinceServer) start(t *testing.T) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.queries = append(s.queries, r.URL.RawQuery)
		switch {
		case s.down:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		case s.raw == nil:
			w.WriteHeader(http.StatusNotFound)
			return
		case r.URL.Query().Get("since") == s.version:
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set(HeaderSignature, s.sig)
		w.Header().Set(HeaderVersion, s.version)
		w.Write(s.raw) //nolint:errcheck
	}))
	t.Cleanup(ts.Close)
	return ts
}

func (s *sinceServer) serve(raw []byte, sig, version string) {
	s.raw, s.sig, s.version = raw, sig, version
}

// 告知を一度も受けていない端末（入れた直後・公開の時に落ちていた端末）が、
// 定期確認だけで取り込めること。**以前はこの経路が無く、次の公開まで空のままだった。**
func TestPollBootstrapsAnEndpointThatWasNeverTold(t *testing.T) {
	k := useTestKey(t)
	raw, sig, ver := signedBundleAt(t, k, rulesNamed("A"), "2026-12-01T00:00:00Z")
	srv := &sinceServer{}
	srv.serve(raw, sig, ver)
	ts := srv.start(t)

	ap := &recordingApplier{}
	c := &Client{ServerURL: ts.URL, AgentID: "a1", StateDir: t.TempDir()}
	if err := c.Poll(context.Background(), ap); err != nil {
		t.Fatalf("定期確認で取り込めません: %v", err)
	}
	if c.CurrentVersion() != ver || len(ap.got) != 1 || ap.got[0].Version != ver {
		t.Fatalf("取り込めていません: version=%q applied=%d", c.CurrentVersion(), len(ap.got))
	}

	// 2 回目は ?since= で 304。**作り直さない。**
	if err := c.Poll(context.Background(), ap); err != nil {
		t.Fatalf("変わっていないのに誤りになりました: %v", err)
	}
	if len(ap.got) != 1 {
		t.Fatalf("**版が変わっていないのに入れ替えました**（%d 回）", len(ap.got))
	}
	if last := srv.queries[len(srv.queries)-1]; last != "since="+ver {
		t.Fatalf("いまの版を名乗っていません: %q", last)
	}
}

// 告知なしで受け取った物が、いまの物より**古く作られていたら入れない**。
// 版はハッシュなので順序を持たず、署名が正しい昔のバンドルを返されると
// 巻き戻ってしまう。署名の内側の generated_at で断る。
func TestPollRefusesAnOlderUnannouncedBundle(t *testing.T) {
	k := useTestKey(t)
	oldRaw, oldSig, oldVer := signedBundleAt(t, k, rulesNamed("A"), "2026-11-01T00:00:00Z")
	newRaw, newSig, newVer := signedBundleAt(t, k, rulesNamed("A", "B"), "2026-12-01T00:00:00Z")

	srv := &sinceServer{}
	srv.serve(newRaw, newSig, newVer)
	ts := srv.start(t)
	ap := &recordingApplier{}
	c := &Client{ServerURL: ts.URL, AgentID: "a1", StateDir: t.TempDir()}
	if err := c.Poll(context.Background(), ap); err != nil {
		t.Fatalf("前提が崩れています: %v", err)
	}

	// 経路上で、正しく署名された昔の物が返る。
	srv.serve(oldRaw, oldSig, oldVer)
	err := c.Poll(context.Background(), ap)
	if !errors.Is(err, ErrNotNewer) {
		t.Fatalf("**古いバンドルを告知なしで受け取りました**（err=%v）", err)
	}
	if c.CurrentVersion() != newVer || len(ap.got) != 1 {
		t.Fatalf("**巻き戻りました**: version=%q applied=%d", c.CurrentVersion(), len(ap.got))
	}

	// 新しく作られた物なら、告知なしでも受け取る（告知の取りこぼしの受け皿）。
	newerRaw, newerSig, newerVer := signedBundleAt(t, k, rulesNamed("A", "B", "C"), "2026-12-02T00:00:00Z")
	srv.serve(newerRaw, newerSig, newerVer)
	if err := c.Poll(context.Background(), ap); err != nil {
		t.Fatalf("新しい物を受け取れません: %v", err)
	}
	if c.CurrentVersion() != newerVer || len(ap.got) != 2 {
		t.Fatalf("新しい物が入っていません: version=%q applied=%d", c.CurrentVersion(), len(ap.got))
	}
}

// 告知なしの経路（とくに何も入っていない端末の最初の 1 回）でも、
// **署名が違う・壊れた物は入れない**。版の照合が無い分、署名だけが守り。
func TestPollRefusesTamperedAndForeignBundles(t *testing.T) {
	k := useTestKey(t)
	raw, sig, ver := signedBundleAt(t, k, rulesNamed("A"), "2026-12-01T00:00:00Z")

	tampered := []byte(strings.Replace(string(raw), "high", "High", 1))
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	foreignSig := signWith(t, other, raw) // 埋め込みの鍵（k）とは別の鍵での署名

	for _, tc := range []struct {
		name string
		raw  []byte
		sig  string
	}{
		{"1 バイト違い", tampered, sig},
		{"別の鍵", raw, foreignSig},
		{"署名が壊れている", raw, "AAAA"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &sinceServer{}
			srv.serve(tc.raw, tc.sig, ver)
			ts := srv.start(t)
			ap := &recordingApplier{}
			dir := t.TempDir()
			c := &Client{ServerURL: ts.URL, AgentID: "a1", StateDir: dir}
			err := c.Poll(context.Background(), ap)
			if !errors.Is(err, ErrBadSignature) {
				t.Fatalf("**検証できない物を受け取りました**（err=%v）", err)
			}
			if c.CurrentVersion() != "" || len(ap.got) != 0 {
				t.Fatalf("**走査に渡しました**: version=%q applied=%d", c.CurrentVersion(), len(ap.got))
			}
			if _, err := os.Stat(filepath.Join(dir, "rules.json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("**検証できない物をディスクに置きました**（stat: %v）", err)
			}
		})
	}
}

// 告げられた版を取り込めなかったら、定期確認が**その版を指定して**やり直す。
// 告知は 1 回しか来ないので、忘れると次の公開まで古いまま残る。
func TestPollRetriesTheAnnouncedVersionThatFailedToArrive(t *testing.T) {
	k := useTestKey(t)
	oldRaw, oldSig, oldVer := signedBundleAt(t, k, rulesNamed("A"), "2026-11-01T00:00:00Z")
	annRaw, annSig, annVer := signedBundleAt(t, k, rulesNamed("A", "B"), "2026-12-01T00:00:00Z")

	srv := &sinceServer{}
	srv.serve(oldRaw, oldSig, oldVer)
	ts := srv.start(t)
	ap := &recordingApplier{}
	c := &Client{ServerURL: ts.URL, AgentID: "a1", StateDir: t.TempDir()}
	if err := c.Sync(context.Background(), oldVer, ap); err != nil {
		t.Fatalf("前提が崩れています: %v", err)
	}

	// 告知は来たが、取りに行った時に api が落ちていた。
	srv.down = true
	if err := c.Sync(context.Background(), annVer, ap); err == nil {
		t.Fatal("落ちているのに取り込めたことになっています")
	}
	if c.CurrentVersion() != oldVer {
		t.Fatalf("前の版を失いました: %q", c.CurrentVersion())
	}

	srv.down = false
	srv.serve(annRaw, annSig, annVer)
	if err := c.Poll(context.Background(), ap); err != nil {
		t.Fatalf("告げられた版をやり直せません: %v", err)
	}
	if c.CurrentVersion() != annVer {
		t.Fatalf("告げられた版が入っていません: %q", c.CurrentVersion())
	}
	if _, _, pending := c.state(); pending != "" {
		t.Fatalf("入れた後も覚えています: %q", pending)
	}
}

// 告知があれば古い版にも戻せる（意図した巻き戻しの道は、サーバが告げること）。
func TestAnAnnouncedOlderVersionIsStillAccepted(t *testing.T) {
	k := useTestKey(t)
	oldRaw, oldSig, oldVer := signedBundleAt(t, k, rulesNamed("A"), "2026-11-01T00:00:00Z")
	newRaw, newSig, newVer := signedBundleAt(t, k, rulesNamed("A", "B"), "2026-12-01T00:00:00Z")

	srv := &sinceServer{}
	srv.serve(newRaw, newSig, newVer)
	ts := srv.start(t)
	ap := &recordingApplier{}
	c := &Client{ServerURL: ts.URL, AgentID: "a1", StateDir: t.TempDir()}
	if err := c.Sync(context.Background(), newVer, ap); err != nil {
		t.Fatalf("前提が崩れています: %v", err)
	}
	srv.serve(oldRaw, oldSig, oldVer)
	if err := c.Sync(context.Background(), oldVer, ap); err != nil {
		t.Fatalf("告げられた古い版に戻せません: %v", err)
	}
	if c.CurrentVersion() != oldVer {
		t.Fatalf("戻っていません: %q", c.CurrentVersion())
	}
}

// ディスクの控えが壊れていたら、覚えていた版を名乗らない。名乗り続けると
// ?since= で 304 を受けて、**二度と取り直さなくなる**。
func TestABrokenStoredCopyForgetsTheVersion(t *testing.T) {
	k := useTestKey(t)
	raw, sig, ver := signedBundleAt(t, k, rulesNamed("A"), "2026-12-01T00:00:00Z")
	srv := &sinceServer{}
	srv.serve(raw, sig, ver)
	ts := srv.start(t)
	dir := t.TempDir()
	c := &Client{ServerURL: ts.URL, AgentID: "a1", StateDir: dir}
	if err := c.Sync(context.Background(), ver, nil); err != nil {
		t.Fatalf("前提が崩れています: %v", err)
	}

	// 控えを壊す（版のファイルは残る）。
	if err := os.WriteFile(filepath.Join(dir, "rules.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	fresh := &Client{ServerURL: ts.URL, AgentID: "a1", StateDir: dir}
	fresh.Load()
	if fresh.CurrentVersion() != ver {
		t.Fatalf("前提: 版のファイルは読めるはず: %q", fresh.CurrentVersion())
	}
	ap := &recordingApplier{}
	if err := fresh.LoadFromDisk(ap); err == nil {
		t.Fatal("壊れた控えを読めたことになっています")
	}
	if fresh.CurrentVersion() != "" || len(ap.got) != 0 {
		t.Fatalf("**検証できない控えの版を名乗っています**: %q", fresh.CurrentVersion())
	}
	// 定期確認で取り直せる。
	if err := fresh.Poll(context.Background(), ap); err != nil {
		t.Fatalf("取り直せません: %v", err)
	}
	if fresh.CurrentVersion() != ver || len(ap.got) != 1 {
		t.Fatalf("取り直せていません: version=%q applied=%d", fresh.CurrentVersion(), len(ap.got))
	}
}

// メモリ走査に載るのは `memory` の印があるルールだけ（大小文字は問わない）。
func TestMemoryRulesAreSelectedByTag(t *testing.T) {
	b := &Bundle{YARA: []Rule{
		{Name: "file_only", Content: "rule file_only { condition: true }"},
		{Name: "mem", Content: "rule mem { condition: true }", Tags: []string{"apt", "memory"}},
		{Name: "mem_upper", Content: "rule mem_upper { condition: true }", Tags: []string{" Memory "}},
		{Name: "near_miss", Content: "rule near_miss { condition: true }", Tags: []string{"in-memory"}},
	}}
	var names []string
	for _, r := range b.MemoryRules() {
		names = append(names, r.Name)
	}
	if strings.Join(names, ",") != "mem,mem_upper" {
		t.Fatalf("メモリ用に選ばれたルール: %v（mem,mem_upper のはず）", names)
	}
	text := b.MemoryRuleText()
	if strings.Contains(text, "file_only") || strings.Contains(text, "near_miss") {
		t.Fatalf("**印の無いルールがメモリ用に混ざりました**:\n%s", text)
	}
}

// 告げられた版 B を取り込めないうちに C が公開され、C の告知も取りこぼした。
// サーバは公開中の 1 本（C）しか配らないので、B を指定したやり直しは毎回
// 版の不一致で終わる。**覚えた B に縛られず、新しく作られた C は受け取る**
// （#2226 のレビュー指摘）。ただし古い物は、やはり告知なしでは入れない。
func TestPollRecoversWhenTheAnnouncedVersionWasSuperseded(t *testing.T) {
	k := useTestKey(t)
	aRaw, aSig, aVer := signedBundleAt(t, k, rulesNamed("A"), "2026-11-01T00:00:00Z")
	_, _, bVer := signedBundleAt(t, k, rulesNamed("A", "B"), "2026-12-01T00:00:00Z")
	cRaw, cSig, cVer := signedBundleAt(t, k, rulesNamed("A", "B", "C"), "2026-12-02T00:00:00Z")
	oldRaw, oldSig, oldVer := signedBundleAt(t, k, rulesNamed("Z"), "2026-10-01T00:00:00Z")

	srv := &sinceServer{}
	srv.serve(aRaw, aSig, aVer)
	ts := srv.start(t)
	ap := &recordingApplier{}
	c := &Client{ServerURL: ts.URL, AgentID: "a1", StateDir: t.TempDir()}
	if err := c.Sync(context.Background(), aVer, ap); err != nil {
		t.Fatalf("前提が崩れています: %v", err)
	}
	srv.down = true
	if err := c.Sync(context.Background(), bVer, ap); err == nil {
		t.Fatal("落ちているのに取り込めたことになっています")
	}
	srv.down = false

	// 経路上で昔の物が返っても、覚えた版を捨てた後に巻き戻らない。
	srv.serve(oldRaw, oldSig, oldVer)
	if err := c.Poll(context.Background(), ap); !errors.Is(err, ErrNotNewer) {
		t.Fatalf("**昔の物を受け取りました**（err=%v）", err)
	}
	if c.CurrentVersion() != aVer {
		t.Fatalf("**巻き戻りました**: %q", c.CurrentVersion())
	}

	// B の後に公開された C が配られている。
	srv.serve(cRaw, cSig, cVer)
	if err := c.Poll(context.Background(), ap); err != nil {
		t.Fatalf("**新しい版に追いつけません**: %v", err)
	}
	if c.CurrentVersion() != cVer {
		t.Fatalf("新しい版が入っていません: %q", c.CurrentVersion())
	}
}
