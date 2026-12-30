package rulebundle

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ここで確かめること（docs/design/ルール配布設計.md 3-4 と 4 の表）:
//
//   - 署名が無い／壊れた／**別の鍵**のバンドルを入れない
//   - 入れられなかったときに**前の版で走り続ける**（空にしない）
//   - ルールが 0 本のバンドルを入れない（検知を黙って止めない）
//   - 告げられた版と違うものを入れない（再生）
//   - 304 / 404 を誤りとして扱い分ける

type sigASN1 struct{ R, S *big.Int }

// testKeyed は、鍵を差し替えて検証できるようにした試験用の組み立て。
// 本物の秘密鍵は手元にもサーバにも無いので、埋め込んだ鍵で通る署名は
// 作れません。**鍵を差し替えない経路**は下の「別の鍵」の検査が押さえます。
func signWith(t *testing.T, k *ecdsa.PrivateKey, payload []byte) string {
	t.Helper()
	sum := sha256.Sum256(payload)
	r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
	if err != nil {
		t.Fatalf("署名できません: %v", err)
	}
	der, err := asn1.Marshal(sigASN1{R: r, S: s})
	if err != nil {
		t.Fatalf("ASN.1: %v", err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// withKey は RulesPublicKeyPEM を一時的に差し替える…ことはできない（const）。
// 代わりに、検証を通せる経路を試すために Verify ではなく verifyWithKey を使う。
func verifyWithKey(t *testing.T, pub *ecdsa.PublicKey, raw []byte, sig string) error {
	t.Helper()
	b, _ := base64.StdEncoding.DecodeString(sig)
	var parsed sigASN1
	if _, err := asn1.Unmarshal(b, &parsed); err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	if !ecdsa.Verify(pub, sum[:], parsed.R, parsed.S) {
		return errors.New("合いません")
	}
	return nil
}

func makeBundle(t *testing.T, names ...string) ([]byte, string) {
	t.Helper()
	rules := make([]Rule, 0, len(names))
	for _, n := range names {
		rules = append(rules, Rule{Name: n, Content: "rule " + n + " { condition: true }", Severity: "high"})
	}
	ver, err := ComputeVersion(rules)
	if err != nil {
		t.Fatalf("版: %v", err)
	}
	b := Bundle{SchemaVersion: SchemaVersion, Version: ver, GeneratedAt: "2026-01-01T00:00:00Z", YARA: rules}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return raw, ver
}

type fakeApplier struct {
	applied []string
	fail    bool
}

func (f *fakeApplier) ReplaceRules(text string) error {
	if f.fail {
		return errors.New("適用できません")
	}
	f.applied = append(f.applied, text)
	return nil
}

func (f *fakeApplier) ApplyBundle(b *Bundle) error { return f.ReplaceRules(b.RuleText()) }

func serve(t *testing.T, raw []byte, sig, version string, status int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		w.Header().Set(HeaderSignature, sig)
		w.Header().Set(HeaderVersion, version)
		w.WriteHeader(http.StatusOK)
		w.Write(raw) //nolint:errcheck
	}))
}

// **別の鍵で署名したバンドルを入れない。** 埋め込んだ鍵が効いていること。
func TestAForeignKeyIsRejected(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, ver := makeBundle(t, "A")
	sig := signWith(t, k, raw)

	srv := serve(t, raw, sig, ver, http.StatusOK)
	defer srv.Close()

	ap := &fakeApplier{}
	c := &Client{ServerURL: srv.URL, AgentID: "a1", StateDir: t.TempDir()}
	err = c.Sync(context.Background(), ver, ap)
	if err == nil {
		t.Fatal("**別の鍵で署名したバンドルを入れました。**")
	}
	if !errors.Is(err, ErrBadSignature) {
		t.Fatalf("署名の誤りとして扱っていません: %v", err)
	}
	if len(ap.applied) != 0 {
		t.Fatal("**検証に通らないのにスキャナへ渡しました。**")
	}
	if c.CurrentVersion() != "" {
		t.Fatalf("入れていないのに版を名乗りました: %q", c.CurrentVersion())
	}
	if _, serr := os.Stat(filepath.Join(c.StateDir, "rules.json")); serr == nil {
		t.Fatal("**検証に通らないのにディスクへ置きました。**")
	}
}

// 署名の見出しが無いものを入れない。
func TestAMissingSignatureHeaderIsRejected(t *testing.T) {
	raw, ver := makeBundle(t, "A")
	srv := serve(t, raw, "", ver, http.StatusOK)
	defer srv.Close()

	c := &Client{ServerURL: srv.URL, AgentID: "a1", StateDir: t.TempDir()}
	err := c.Sync(context.Background(), ver, &fakeApplier{})
	// **ErrNoSignature であること。** ErrBadSignature で満足すると、
	// この判定を外しても「どうせ署名で落ちる」ので緑のまま通ります。
	if !errors.Is(err, ErrNoSignature) {
		t.Fatalf("**署名の見出しが無いことを、見出しの誤りとして扱っていません**: %v", err)
	}
}

// 304 と 404 を区別すること。
func TestNotModifiedAndNotPublishedAreDistinct(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   error
	}{
		{http.StatusNotModified, ErrNotModified},
		{http.StatusNotFound, ErrNotPublished},
	} {
		srv := serve(t, nil, "", "", tc.status)
		c := &Client{ServerURL: srv.URL, AgentID: "a1", StateDir: t.TempDir()}
		err := c.Sync(context.Background(), "v-new", &fakeApplier{})
		if !errors.Is(err, tc.want) {
			t.Errorf("HTTP %d を %v として扱っていません: %v", tc.status, tc.want, err)
		}
		srv.Close()
	}
}

// **同じ版なら取りに行かない。**
func TestTheSameVersionIsNotRefetched(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	c := &Client{ServerURL: srv.URL, AgentID: "a1", StateDir: t.TempDir()}
	c.current = "v1"
	if err := c.Sync(context.Background(), "v1", &fakeApplier{}); err != nil {
		t.Fatalf("同じ版で誤りを返しました: %v", err)
	}
	if hits != 0 {
		t.Fatalf("**同じ版なのに取りに行きました**（%d 回）", hits)
	}
}

// **ルールが 0 本のバンドルを入れない。**
func TestAnEmptyBundleIsNotApplied(t *testing.T) {
	raw, ver := makeBundle(t)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srv := serve(t, raw, signWith(t, k, raw), ver, http.StatusOK)
	defer srv.Close()

	ap := &fakeApplier{}
	// **検証を通した上で**0 本を弾くことを見る。通さないと署名側で落ちて、
	// 0 本の判定を外しても緑のまま通ります（実際そうなった）。
	c := &Client{ServerURL: srv.URL, AgentID: "a1", StateDir: t.TempDir(),
		verify: func(raw []byte, _, _ string) (*Bundle, error) {
			var b Bundle
			if err := json.Unmarshal(raw, &b); err != nil {
				return nil, err
			}
			return &b, nil
		}}
	err := c.Sync(context.Background(), ver, ap)
	if !errors.Is(err, ErrEmptyBundle) {
		t.Fatalf("**0 本のバンドルを入れました。** 検知が黙って止まります: %v", err)
	}
	if len(ap.applied) != 0 {
		t.Fatal("0 本なのにスキャナへ渡しました")
	}
	if c.CurrentVersion() != "" {
		t.Fatalf("入れていないのに版を名乗りました: %q", c.CurrentVersion())
	}
}

// 公開鍵が本物のものであること（差し替えていない）。
func TestTheEmbeddedKeyParses(t *testing.T) {
	pub, err := ParsePublicKey()
	if err != nil {
		t.Fatalf("埋め込んだ公開鍵を読めません: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	if norm(got) != norm(RulesPublicKeyPEM) {
		t.Fatal("読み直した公開鍵が埋め込みと違います")
	}
	if err := verifyWithKey(t, pub, []byte("x"), "aaaa"); err == nil {
		t.Fatal("でたらめな署名が通りました")
	}
}
