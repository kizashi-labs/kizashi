package updater

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/buildvariant"
	"github.com/edr-platform/agent/internal/vendorsig"
)

// ─── テスト用の署名 ──────────────────────────────────────────────────────
//
// ベンダ秘密鍵はここに無い（あってはならない）ので、テストは使い捨ての鍵ペアを
// 作り、manifestVerify をその公開鍵で検証するよう差し替える。**検証を無効化
// するのではなく、同じ検証コードを別の鍵で通している**ことに注意。

type sigEnvelope struct{ R, S *big.Int }

func signPayload(t *testing.T, priv *ecdsa.PrivateKey, payload []byte) string {
	t.Helper()
	digest := sha256.Sum256(payload)
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	der, err := asn1.Marshal(sigEnvelope{R: r, S: s})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func useTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	prev := manifestVerify
	manifestVerify = func(payload []byte, sig string) error {
		return vendorsig.VerifyWith(&priv.PublicKey, payload, sig)
	}
	t.Cleanup(func() { manifestVerify = prev })
	return priv
}

// distServer stands in for the distribution origin. Each field can be corrupted
// independently so a test can play "what if the server were hostile".
type distServer struct {
	manifest    []byte
	signature   string
	binary      []byte
	manifestOff bool // マニフェストを 404 にする（署名付き配布に未対応の配布元）
	sigOff      bool
}

func (d *distServer) start(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/release-manifest", func(w http.ResponseWriter, r *http.Request) {
		if d.manifestOff {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(d.manifest)
	})
	mux.HandleFunc("/api/v1/agents/release-manifest.sig", func(w http.ResponseWriter, r *http.Request) {
		if d.sigOff {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(d.signature))
	})
	mux.HandleFunc("/downloads/agent", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(d.binary)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// buildManifest returns a manifest covering THIS test binary's platform/arch/variant,
// so Apply's identity lookup resolves.
func buildManifest(t *testing.T, version string, payload []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(payload)
	m := ReleaseManifest{
		SchemaVersion: ReleaseManifestSchemaVersion,
		Version:       version,
		CreatedAt:     time.Date(2026, 8, 28, 12, 0, 0, 0, time.UTC),
		Artifacts: []ReleaseArtifact{{
			Filename: "edr-agent-under-test",
			Binary:   "agent",
			Platform: runtime.GOOS,
			Arch:     runtime.GOARCH,
			Variant:  buildvariant.Name,
			SHA256:   hex.EncodeToString(sum[:]),
			Bytes:    int64(len(payload)),
		}},
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return append(raw, '\n')
}

func newTestUpdater(t *testing.T, serverURL string) *Updater {
	t.Helper()
	return New(serverURL, "agent-1", "1.0.0", t.TempDir())
}

func TestApplyAcceptsASignedRelease(t *testing.T) {
	priv := useTestKey(t)
	payload := []byte("a genuine agent binary")
	manifest := buildManifest(t, "1.4.2", payload)

	d := &distServer{manifest: manifest, signature: signPayload(t, priv, manifest), binary: payload}
	srv := d.start(t)
	u := newTestUpdater(t, srv.URL)

	if err := u.Apply(context.Background(), &UpdateInfo{
		Version: "1.4.2", URL: "/downloads/agent",
	}); err != nil {
		t.Fatalf("正規の署名付き更新が拒否された: %v", err)
	}

	// .update-pending が書かれていること（watchdog がこれを見て入れ替える）。
	marker := filepath.Join(u.dataDir, ".update-pending")
	b, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf(".update-pending が無い: %v", err)
	}
	// 鍵の綴りはウォッチドッグ（cmd/watchdog の updateMarker）が読むもの。
	var m struct {
		NewBinary string `json:"new_binary"`
		SHA256    string `json:"sha256"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	if want := hex.EncodeToString(sum[:]); m.SHA256 != want {
		t.Errorf("印の sha256 = %q, want %q", m.SHA256, want)
	}
	if got, err := os.ReadFile(m.NewBinary); err != nil || string(got) != string(payload) {
		t.Errorf("印の指すファイル = %q, %v", got, err)
	}
}

// ★ここが本体。配布サーバを取られた攻撃者ができることを1件ずつ並べ、
// **すべてで更新が止まる**ことを確かめる。
//
// 「正しいものが通る」テストだけだと、Apply が検証を丸ごと飛ばすようになっても
// 緑のままになる。壊し方ごとに落ちることを見るのがこの関数の役目。
func TestApplyRefusesEverythingTheOriginCanForge(t *testing.T) {
	genuine := []byte("a genuine agent binary")

	cases := []struct {
		name    string
		mutate  func(t *testing.T, priv *ecdsa.PrivateKey, d *distServer, info *UpdateInfo)
		wantErr string
	}{
		{
			// 最重要。バイナリと、それに合うダイジェストを両方差し替えた状態。
			// これが以前は素通りしていた（P1-9）。
			name: "バイナリとマニフェストを両方すり替える（署名は古いまま）",
			mutate: func(t *testing.T, priv *ecdsa.PrivateKey, d *distServer, info *UpdateInfo) {
				evil := []byte("attacker-supplied binary")
				d.binary = evil
				d.manifest = buildManifest(t, "1.4.2", evil) // 署名し直さない
			},
			wantErr: "署名",
		},
		{
			name: "署名を攻撃者の鍵で作り直す",
			mutate: func(t *testing.T, priv *ecdsa.PrivateKey, d *distServer, info *UpdateInfo) {
				evil := []byte("attacker-supplied binary")
				attacker, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatalf("keygen: %v", err)
				}
				d.binary = evil
				d.manifest = buildManifest(t, "1.4.2", evil)
				d.signature = signPayload(t, attacker, d.manifest)
			},
			wantErr: "署名",
		},
		{
			// 署名ファイルを消せば検証が飛ぶ、という経路が無いこと。
			name: "署名を消す",
			mutate: func(t *testing.T, priv *ecdsa.PrivateKey, d *distServer, info *UpdateInfo) {
				d.signature = ""
			},
			wantErr: "署名",
		},
		{
			name: "マニフェストごと消す（署名付き配布に未対応の配布元を装う）",
			mutate: func(t *testing.T, priv *ecdsa.PrivateKey, d *distServer, info *UpdateInfo) {
				d.manifestOff = true
			},
			wantErr: "真正性を確認できません",
		},
		{
			name: "署名だけ消す",
			mutate: func(t *testing.T, priv *ecdsa.PrivateKey, d *distServer, info *UpdateInfo) {
				d.sigOff = true
			},
			wantErr: "真正性を確認できません",
		},
		{
			// 署名済みマニフェストは本物だが、配るバイナリだけ差し替えた場合。
			name: "バイナリだけ差し替える",
			mutate: func(t *testing.T, priv *ecdsa.PrivateKey, d *distServer, info *UpdateInfo) {
				d.binary = []byte("attacker-supplied binary")
			},
			wantErr: "ダイジェスト不一致",
		},
		{
			// 「古いが正規に署名された版」を新版と称して配る形。update-check の
			// 応答だけを書き換えても通らないこと。
			name: "広告する版と署名済みの版が食い違う",
			mutate: func(t *testing.T, priv *ecdsa.PrivateKey, d *distServer, info *UpdateInfo) {
				info.Version = "9.9.9"
			},
			wantErr: "一致しません",
		},
		{
			// 自分の variant 向けの配布物が一覧に無いとき、既定ビルドで代用しない。
			// ここが緩むと防御版が telemetry のみのビルドへ静かに落ちる（#681）。
			name: "自分の variant 向けの配布物が一覧に無い",
			mutate: func(t *testing.T, priv *ecdsa.PrivateKey, d *distServer, info *UpdateInfo) {
				var m ReleaseManifest
				if err := json.Unmarshal(d.manifest, &m); err != nil {
					t.Fatalf("unmarshal: %v", err)
				}
				m.Artifacts[0].Variant = "someone-elses-variant"
				raw, err := json.MarshalIndent(m, "", "  ")
				if err != nil {
					t.Fatalf("marshal: %v", err)
				}
				d.manifest = append(raw, '\n')
				d.signature = signPayload(t, priv, d.manifest) // 正規の鍵で署名し直す
			},
			wantErr: "向けの agent がありません",
		},
		{
			name: "読めない schema_version",
			mutate: func(t *testing.T, priv *ecdsa.PrivateKey, d *distServer, info *UpdateInfo) {
				d.manifest = []byte(`{"schema_version":99,"version":"1.4.2","created_at":"2026-08-28T12:00:00Z","artifacts":[]}` + "\n")
				d.signature = signPayload(t, priv, d.manifest)
			},
			wantErr: "対応していないマニフェスト形式",
		},
		{
			// 知らないフィールドを黙って無視すると、意味を取り違えたまま適用しうる。
			name: "知らないフィールドが増えている",
			mutate: func(t *testing.T, priv *ecdsa.PrivateKey, d *distServer, info *UpdateInfo) {
				d.manifest = []byte(`{"schema_version":1,"version":"1.4.2","created_at":"2026-08-28T12:00:00Z","artifacts":[],"surprise":true}` + "\n")
				d.signature = signPayload(t, priv, d.manifest)
			},
			wantErr: "内容が不正です",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			priv := useTestKey(t)
			manifest := buildManifest(t, "1.4.2", genuine)
			d := &distServer{
				manifest:  manifest,
				signature: signPayload(t, priv, manifest),
				binary:    genuine,
			}
			info := &UpdateInfo{Version: "1.4.2", URL: "/downloads/agent"}
			tc.mutate(t, priv, d, info)

			srv := d.start(t)
			u := newTestUpdater(t, srv.URL)

			err := u.Apply(context.Background(), info)
			if err == nil {
				t.Fatal("改ざんされた配布を受理した（この経路が P1-9 の欠陥そのもの）")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("拒否はされたが理由が想定と違う。\n got: %v\nwant contains: %q", err, tc.wantErr)
			}

			// 拒否したなら、差し替え待ちのマーカーを残していないこと。
			// 残っていると watchdog が次の再起動で拾ってしまう。
			if _, statErr := os.Stat(filepath.Join(u.dataDir, ".update-pending")); statErr == nil {
				t.Error("更新を拒否したのに .update-pending が残っている")
			}
		})
	}
}

// info.Checksum はもう照合に使っていないこと。
//
// サーバの言い分を信じるのをやめたのがこの変更の要点なので、そこが戻っていない
// ことを直接見る（署名済みマニフェストが正しければ、info.Checksum が嘘でも通る）。
func TestApplyIgnoresTheServerAdvertisedChecksum(t *testing.T) {
	priv := useTestKey(t)
	payload := []byte("a genuine agent binary")
	manifest := buildManifest(t, "1.4.2", payload)

	d := &distServer{manifest: manifest, signature: signPayload(t, priv, manifest), binary: payload}
	srv := d.start(t)
	u := newTestUpdater(t, srv.URL)

	err := u.Apply(context.Background(), &UpdateInfo{
		Version:  "1.4.2",
		URL:      "/downloads/agent",
		Checksum: "sha256:" + strings.Repeat("f", 64), // 明らかに嘘
	})
	if err != nil {
		t.Fatalf("署名済みマニフェストが正しいのに info.Checksum を見て落ちている: %v", err)
	}
}

func TestFindRequiresAnExactMatch(t *testing.T) {
	m := &ReleaseManifest{Artifacts: []ReleaseArtifact{
		{Binary: "agent", Platform: "linux", Arch: "amd64", Variant: "ebpf", Filename: "x"},
	}}
	if _, ok := m.Find("agent", "linux", "amd64", "ebpf"); !ok {
		t.Error("完全一致が引けない")
	}
	for _, tc := range [][4]string{
		{"agent", "linux", "amd64", ""}, // variant 違い＝防御版の取り違え
		{"watchdog", "linux", "amd64", "ebpf"},
		{"agent", "darwin", "amd64", "ebpf"},
		{"agent", "linux", "arm64", "ebpf"},
	} {
		if _, ok := m.Find(tc[0], tc[1], tc[2], tc[3]); ok {
			t.Errorf("%v が一致してしまった（代用してはいけない）", tc)
		}
	}
}

var _ = fmt.Sprintf
