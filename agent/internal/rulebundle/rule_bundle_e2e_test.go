package rulebundle

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// docs/design/ルール配布設計.md 4 の表を、端末側の実コードで通します。
//
// | 確かめること | 方法 |
// |---|---|
// | 署名が無い／壊れたバンドルを受け取らない | 1 バイト書き換えて配り、前の版のまま走ることを見る |
// | 取得できないときに検知が止まらない | api を落とし、前の版のまま走り続けることを見る |
// | 版が巻き戻らない | 古いバンドルを置き、受け取らないことを見る |
// | 量が増えても壊れない | 10MB 分を配る |
//
// **実機の代わりにはなりません。** 設計 4 は検証 EC2 での確認を求めており、
// ここは「端末側のコードがその通りに振る舞うか」までです。画面の
// 「配布済み」が端末の申告と一致するかは、ここでは見られません。
//
// 使い捨ての鍵を使います（本物の秘密鍵は手元にもサーバにも無い）。
// **既定が本物の鍵であることは TestAForeignKeyIsRejected と
// TestEmbeddedKeyMatchesTheServer が押さえています。**

// useTestKey swaps the embedded key for the test's own, and restores it.
func useTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("鍵を作れません: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatalf("公開鍵: %v", err)
	}
	saved := publicKeyPEM
	publicKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	t.Cleanup(func() { publicKeyPEM = saved })
	return k
}

// signedBundle builds a bundle and its detached signature, as the server does.
func signedBundle(t *testing.T, k *ecdsa.PrivateKey, rules []Rule) (raw []byte, sig, version string) {
	t.Helper()
	v, err := ComputeVersion(rules)
	if err != nil {
		t.Fatalf("版: %v", err)
	}
	sorted := append([]Rule(nil), rules...)
	// ComputeVersion と同じ並び（名前順）で入れる。
	for i := 1; i < len(sorted); i++ {
		for j := i; j > 0 && sorted[j].Name < sorted[j-1].Name; j-- {
			sorted[j], sorted[j-1] = sorted[j-1], sorted[j]
		}
	}
	raw, err = json.Marshal(Bundle{
		SchemaVersion: SchemaVersion, Version: v,
		GeneratedAt: "2026-01-01T00:00:00Z", YARA: sorted,
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return raw, signWith(t, k, raw), v
}

// bundleServer serves whatever the test currently points it at.
type bundleServer struct {
	raw     []byte
	sig     string
	version string
	hits    int
}

func (b *bundleServer) start(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.hits++
		if b.raw == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set(HeaderSignature, b.sig)
		w.Header().Set(HeaderVersion, b.version)
		w.Write(b.raw) //nolint:errcheck
	}))
	t.Cleanup(srv.Close)
	return srv
}

func rulesNamed(names ...string) []Rule {
	out := make([]Rule, 0, len(names))
	for _, n := range names {
		out = append(out, Rule{Name: n, Content: "rule " + n + " { condition: true }", Severity: "high"})
	}
	return out
}

// 設計 4: **1 バイト書き換えた物を受け取らず、前の版のまま走る。**
func TestE2ETamperedBundleLeavesThePreviousVersionRunning(t *testing.T) {
	k := useTestKey(t)
	good, goodSig, goodVer := signedBundle(t, k, rulesNamed("A", "B"))

	srv := &bundleServer{raw: good, sig: goodSig, version: goodVer}
	ts := srv.start(t)
	ap := &fakeApplier{}
	c := &Client{ServerURL: ts.URL, AgentID: "a1", StateDir: t.TempDir()}

	if err := c.Sync(context.Background(), goodVer, ap); err != nil {
		t.Fatalf("正しいバンドルを入れられません: %v", err)
	}
	if c.CurrentVersion() != goodVer || len(ap.applied) != 1 {
		t.Fatalf("前提が崩れています: version=%q applied=%d", c.CurrentVersion(), len(ap.applied))
	}

	// 1 バイト書き換える。
	bad := append([]byte(nil), good...)
	i := strings.Index(string(bad), "high")
	if i < 0 {
		t.Fatal("書き換える場所が見つかりません")
	}
	bad[i] = 'H'
	srv.raw, srv.version = bad, "v-next"

	err := c.Sync(context.Background(), "v-next", ap)
	if err == nil {
		t.Fatal("**書き換えたバンドルを入れました。**")
	}
	if c.CurrentVersion() != goodVer {
		t.Fatalf("**前の版が失われました**: %q（%q のはず）", c.CurrentVersion(), goodVer)
	}
	if len(ap.applied) != 1 {
		t.Fatalf("**スキャナに渡しました**（%d 回目）", len(ap.applied))
	}
}

// 設計 4: **取得できないときに検知が止まらない。**
func TestE2EAnUnreachableServerDoesNotStopDetection(t *testing.T) {
	k := useTestKey(t)
	good, goodSig, goodVer := signedBundle(t, k, rulesNamed("A"))

	srv := &bundleServer{raw: good, sig: goodSig, version: goodVer}
	ts := srv.start(t)
	dir := t.TempDir()
	ap := &fakeApplier{}
	c := &Client{ServerURL: ts.URL, AgentID: "a1", StateDir: dir}
	if err := c.Sync(context.Background(), goodVer, ap); err != nil {
		t.Fatalf("前提が崩れています: %v", err)
	}

	ts.Close() // api を落とす

	if err := c.Sync(context.Background(), "v-next", ap); err == nil {
		t.Fatal("落ちているサーバから取得できたことになっています")
	}
	if c.CurrentVersion() != goodVer {
		t.Fatalf("**取得に失敗して版を失いました**: %q", c.CurrentVersion())
	}

	// 起動し直しても、ディスクの控えで走れること。
	fresh := &Client{ServerURL: "http://127.0.0.1:1", AgentID: "a1", StateDir: dir}
	fresh.Load()
	ap2 := &fakeApplier{}
	if err := fresh.LoadFromDisk(ap2); err != nil {
		t.Fatalf("**再起動後に前の版で走れません**: %v", err)
	}
	if fresh.CurrentVersion() != goodVer || len(ap2.applied) != 1 {
		t.Fatalf("控えから復帰できていません: version=%q applied=%d",
			fresh.CurrentVersion(), len(ap2.applied))
	}
}

// 設計 4: **版が巻き戻らない。**
//
// 告げられた版と中身の版が食い違うものは受け取りません。古いバンドルを
// 投げ返す再生は、署名が正しくてもここで止まります。
func TestE2EAReplayedOldBundleIsRejected(t *testing.T) {
	k := useTestKey(t)
	oldRaw, oldSig, oldVer := signedBundle(t, k, rulesNamed("A"))
	newRaw, newSig, newVer := signedBundle(t, k, rulesNamed("A", "B"))

	srv := &bundleServer{raw: oldRaw, sig: oldSig, version: oldVer}
	ts := srv.start(t)
	ap := &fakeApplier{}
	c := &Client{ServerURL: ts.URL, AgentID: "a1", StateDir: t.TempDir()}
	if err := c.Sync(context.Background(), oldVer, ap); err != nil {
		t.Fatalf("前提が崩れています: %v", err)
	}

	// 新しい版を告げられたのに、経路上で古い物が返る。
	srv.raw, srv.sig, srv.version = oldRaw, oldSig, newVer
	err := c.Sync(context.Background(), newVer, ap)
	if err == nil {
		t.Fatal("**巻き戻された（古い）バンドルを受け取りました。**")
	}
	if c.CurrentVersion() != oldVer {
		t.Fatalf("版が壊れました: %q", c.CurrentVersion())
	}
	_ = newRaw
	_ = newSig
}

// 設計 4: **量が増えても壊れない。**
func TestE2EALargeBundleIsApplied(t *testing.T) {
	k := useTestKey(t)
	// 1 本あたり約 1MB を 10 本 = 約 10MB。
	body := strings.Repeat("x", 1<<20)
	rules := make([]Rule, 0, 10)
	for i := 0; i < 10; i++ {
		rules = append(rules, Rule{
			Name:     fmt.Sprintf("big%02d", i),
			Content:  "rule big" + fmt.Sprint(i) + " { strings: $a = \"" + body + "\" condition: $a }",
			Severity: "high",
		})
	}
	raw, sig, ver := signedBundle(t, k, rules)
	if len(raw) < 10<<20 {
		t.Fatalf("検査が %d バイトしか作れていません（10MB 超のはず）", len(raw))
	}

	srv := &bundleServer{raw: raw, sig: sig, version: ver}
	ts := srv.start(t)
	ap := &fakeApplier{}
	c := &Client{ServerURL: ts.URL, AgentID: "a1", StateDir: t.TempDir()}
	if err := c.Sync(context.Background(), ver, ap); err != nil {
		t.Fatalf("**10MB のバンドルで壊れました**: %v", err)
	}
	if len(ap.applied) != 1 {
		t.Fatal("大きいバンドルが適用されていません")
	}
}
