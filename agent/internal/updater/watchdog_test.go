package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/buildvariant"
	"github.com/edr-platform/agent/internal/wdupdate"
)

// ─── 足場 ─────────────────────────────────────────────────────────────
//
// ウォッチドッグ用の配布元。マニフェストには agent と watchdog の両方を載せる
// （実際の release.json と同じ形。releasegen は downloads/ を走査して両方を
// 収録し、両方が署名対象になる）。

type watchdogOrigin struct {
	manifest  []byte
	signature string
	binary    []byte
	// downloads は「実際にバイナリを取りに来た回数」。**取りに来ないこと**を
	// 確かめる検査があるので数える。
	downloads atomic.Int32
}

func (o *watchdogOrigin) start(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/release-manifest", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(o.manifest)
	})
	mux.HandleFunc("/api/v1/agents/release-manifest.sig", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(o.signature))
	})
	mux.HandleFunc("/api/v1/agents/download", func(w http.ResponseWriter, r *http.Request) {
		// エージェントと取り違えないこと。ここが agent を返す実装だと、
		// **ウォッチドッグの位置にエージェントが据わる。**
		if r.URL.Query().Get("binary") != "watchdog" {
			http.Error(w, "binary=watchdog を要求していません: "+r.URL.RawQuery, http.StatusBadRequest)
			return
		}
		o.downloads.Add(1)
		_, _ = w.Write(o.binary)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// buildManifestWithWatchdog はこの検査バイナリの platform/arch 向けに
// agent と watchdog の 2 件を載せたマニフェストを返す。
func buildManifestWithWatchdog(t *testing.T, version string, agentPayload, watchdogPayload []byte) []byte {
	t.Helper()
	agentSum := sha256.Sum256(agentPayload)
	wdSum := sha256.Sum256(watchdogPayload)
	m := ReleaseManifest{
		SchemaVersion: ReleaseManifestSchemaVersion,
		Version:       version,
		CreatedAt:     time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC),
		Artifacts: []ReleaseArtifact{
			{
				Filename: "edr-agent-under-test",
				Binary:   "agent",
				Platform: runtime.GOOS, Arch: runtime.GOARCH, Variant: buildvariant.Name,
				SHA256: hex.EncodeToString(agentSum[:]), Bytes: int64(len(agentPayload)),
			},
			{
				// ウォッチドッグに variant は無い（防御コードを持たないので 1 本）。
				Filename: "edr-watchdog-under-test",
				Binary:   "watchdog",
				Platform: runtime.GOOS, Arch: runtime.GOARCH, Variant: "",
				SHA256: hex.EncodeToString(wdSum[:]), Bytes: int64(len(watchdogPayload)),
			},
		},
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}

// currentWatchdog は「いま端末に入っているウォッチドッグ」を作る。
func currentWatchdog(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "edr-watchdog")
	if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// ─── 本体 ─────────────────────────────────────────────────────────────

// **PR #1076 が自分自身を配れなかった穴**を塞ぐ検査。
//
// Apply は Find("agent", …) 固定で、署名済みマニフェストに載っていて署名対象
// にもなっている watchdog を一度も引かなかった。ここでは取得と staging を見る。
func TestStageWatchdogUpdateStagesANewerWatchdog(t *testing.T) {
	priv := useTestKey(t)
	newWatchdog := []byte("NEW WATCHDOG BINARY")
	manifest := buildManifestWithWatchdog(t, "1.4.13", []byte("agent"), newWatchdog)

	o := &watchdogOrigin{manifest: manifest, signature: signPayload(t, priv, manifest), binary: newWatchdog}
	srv := o.start(t)

	dataDir := t.TempDir()
	u := New(srv.URL, "agent-1", "1.4.12", dataDir)

	staged, err := u.StageWatchdogUpdate(context.Background(), currentWatchdog(t, "OLD WATCHDOG"))
	if err != nil {
		t.Fatalf("staging に失敗しました: %v", err)
	}
	if !staged {
		t.Fatal("staged=false。用意したと報告していません")
	}

	// 印が書かれていること（ウォッチドッグがこれを見て据える）。
	m, err := wdupdate.ReadMarker(dataDir)
	if err != nil || m == nil {
		t.Fatalf("印がありません: %v", err)
	}
	got, err := os.ReadFile(m.NewBinary)
	if err != nil {
		t.Fatalf("staging されたバイナリがありません: %v", err)
	}
	if string(got) != string(newWatchdog) {
		t.Errorf("中身が違います: %q", string(got))
	}
	// 印のダイジェストが実体と一致すること。据える側はこれで再確認する。
	sum, err := wdupdate.FileSHA256(m.NewBinary)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(sum, m.SHA256) {
		t.Errorf("印のダイジェストが実体と違います: %s / %s", m.SHA256, sum)
	}
	// **エージェント側の印と混ざっていないこと。** 混ざると、cmd/watchdog が
	// ウォッチドッグをエージェントの位置へ据えて、端末からエージェントが消える。
	if _, err := os.Stat(filepath.Join(dataDir, ".update-pending")); !os.IsNotExist(err) {
		t.Error("エージェント側の印を書いています")
	}
}

// **一致していれば何もしない。** これが通常経路で、毎時ここを通る。
func TestStageWatchdogUpdateDoesNothingWhenTheDigestMatches(t *testing.T) {
	priv := useTestKey(t)
	same := []byte("THE SAME WATCHDOG")
	manifest := buildManifestWithWatchdog(t, "1.4.13", []byte("agent"), same)

	o := &watchdogOrigin{manifest: manifest, signature: signPayload(t, priv, manifest), binary: same}
	srv := o.start(t)

	dataDir := t.TempDir()
	u := New(srv.URL, "agent-1", "1.4.13", dataDir)

	staged, err := u.StageWatchdogUpdate(context.Background(), currentWatchdog(t, string(same)))
	if err != nil {
		t.Fatalf("一致しているのに error: %v", err)
	}
	if staged {
		t.Error("同じものを置き直しています")
	}
	if o.downloads.Load() != 0 {
		t.Errorf("一致しているのにダウンロードしています: %d 回", o.downloads.Load())
	}
	if _, err := os.Stat(wdupdate.MarkerPath(dataDir)); !os.IsNotExist(err) {
		t.Error("印を書いています")
	}
}

// 配布元が差し替えたバイナリを配ってきたら止まること。
//
// エージェント側 (TestApplyRefusesEverythingTheOriginCanForge) と**同じ門を
// 通していること**を見る検査でもある。検証を 2 か所に書くと片方だけが緩む。
func TestStageWatchdogUpdateRefusesABinaryThatDoesNotMatchTheSignedManifest(t *testing.T) {
	priv := useTestKey(t)
	promised := []byte("NEW WATCHDOG BINARY")
	manifest := buildManifestWithWatchdog(t, "1.4.13", []byte("agent"), promised)

	o := &watchdogOrigin{
		manifest:  manifest,
		signature: signPayload(t, priv, manifest),
		binary:    []byte("attacker-supplied watchdog"), // 署名した一覧とは別物を配る
	}
	srv := o.start(t)

	dataDir := t.TempDir()
	u := New(srv.URL, "agent-1", "1.4.12", dataDir)

	staged, err := u.StageWatchdogUpdate(context.Background(), currentWatchdog(t, "OLD WATCHDOG"))
	if err == nil {
		t.Fatal("マニフェストと違うバイナリを受け入れました")
	}
	if staged {
		t.Error("staged=true")
	}
	if !strings.Contains(err.Error(), "ダイジェスト") {
		t.Errorf("理由が分かる文言になっていません: %v", err)
	}
	if _, err := os.Stat(wdupdate.MarkerPath(dataDir)); !os.IsNotExist(err) {
		t.Error("印を書いています。据える側が検証していなければ据わります")
	}
}

// 署名を検証できない配布元からは取らないこと。
func TestStageWatchdogUpdateRefusesAnUnsignedManifest(t *testing.T) {
	useTestKey(t)
	newWatchdog := []byte("NEW WATCHDOG BINARY")
	manifest := buildManifestWithWatchdog(t, "1.4.13", []byte("agent"), newWatchdog)

	o := &watchdogOrigin{manifest: manifest, signature: "", binary: newWatchdog}
	srv := o.start(t)

	dataDir := t.TempDir()
	u := New(srv.URL, "agent-1", "1.4.12", dataDir)

	if _, err := u.StageWatchdogUpdate(context.Background(), currentWatchdog(t, "OLD")); err == nil {
		t.Fatal("署名の無い一覧を受け入れました")
	}
	if o.downloads.Load() != 0 {
		t.Errorf("署名を確かめる前にダウンロードしています: %d 回", o.downloads.Load())
	}
}

// マニフェストに watchdog が載っていない配布元では、黙って agent で代用しないこと。
func TestStageWatchdogUpdateRefusesWhenTheManifestHasNoWatchdog(t *testing.T) {
	priv := useTestKey(t)
	payload := []byte("agent only")
	manifest := buildManifest(t, "1.4.13", payload) // agent だけの一覧

	o := &watchdogOrigin{manifest: manifest, signature: signPayload(t, priv, manifest), binary: payload}
	srv := o.start(t)

	dataDir := t.TempDir()
	u := New(srv.URL, "agent-1", "1.4.12", dataDir)

	_, err := u.StageWatchdogUpdate(context.Background(), currentWatchdog(t, "OLD"))
	if err == nil {
		t.Fatal("watchdog が無い一覧で staging しました")
	}
	if !strings.Contains(err.Error(), "watchdog") {
		t.Errorf("理由が分かる文言になっていません: %v", err)
	}
	if o.downloads.Load() != 0 {
		t.Errorf("載っていないのにダウンロードしています: %d 回", o.downloads.Load())
	}
}

// **据え付けが失敗する環境で、毎時置き直し続けないこと。**
//
// エージェント側の `.update-attempts` と同じ歯止め。数える鍵は版ではなく
// **ダイジェスト** —— ウォッチドッグには版が無い（`-X main.version` が効いて
// いない実体が現に出回っている）ため。
func TestStageWatchdogUpdateStopsAfterRepeatedFailures(t *testing.T) {
	priv := useTestKey(t)
	newWatchdog := []byte("NEW WATCHDOG BINARY")
	manifest := buildManifestWithWatchdog(t, "1.4.13", []byte("agent"), newWatchdog)

	o := &watchdogOrigin{manifest: manifest, signature: signPayload(t, priv, manifest), binary: newWatchdog}
	srv := o.start(t)

	dataDir := t.TempDir()
	u := New(srv.URL, "agent-1", "1.4.12", dataDir)
	current := currentWatchdog(t, "OLD WATCHDOG")

	// 据える側が毎回失敗する状況を作る: staging しても実体は入れ替わらない。
	for i := 0; i < maxApplyAttempts; i++ {
		staged, err := u.StageWatchdogUpdate(context.Background(), current)
		if err != nil || !staged {
			t.Fatalf("%d 回目の staging に失敗しました: staged=%v err=%v", i+1, staged, err)
		}
	}

	before := o.downloads.Load()
	staged, err := u.StageWatchdogUpdate(context.Background(), current)
	if err == nil {
		t.Fatal("上限を超えても置き直そうとしています")
	}
	if staged {
		t.Error("staged=true")
	}
	if o.downloads.Load() != before {
		t.Error("打ち切ったのにダウンロードしています")
	}
	if !strings.Contains(err.Error(), "3 回") {
		t.Errorf("理由が分かる文言になっていません: %v", err)
	}
}

// 場所が分からないときは、推測で更新しないこと。
func TestStageWatchdogUpdateNeedsTheWatchdogPath(t *testing.T) {
	u := New("http://127.0.0.1:1", "agent-1", "1.4.12", t.TempDir())
	if _, err := u.StageWatchdogUpdate(context.Background(), ""); err == nil {
		t.Fatal("場所が分からないのに進みました")
	}
	// 読めない場所を指している場合も同じ。「読めない」を「古い」と読み替えると、
	// 権限の問題が毎時のダウンロードに化ける。
	if _, err := u.StageWatchdogUpdate(context.Background(), filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Fatal("読めない実体を古いものとして扱いました")
	}
}

// **再生された古い正規署名済みマニフェストで、ウォッチドッグを巻き戻せないこと。**
//
// この経路の判断はダイジェストの不一致だけだった。「違う＝新しい」と読むので、
// 攻撃者が過去の正規リリース一式を再生すると、エージェントは拒否するのに
// **root / SYSTEM で常駐するウォッチドッグだけが古い実体へ戻る**。署名は本物なので
// 署名検証では止まらない（台帳 P1-9 残1）。
func TestStageWatchdogUpdateRefusesAReplayedOlderRelease(t *testing.T) {
	priv := useTestKey(t)
	oldWatchdog := []byte("OLD SIGNED WATCHDOG")
	// 過去に正規署名された 1.4.2 の一式。署名は本物である。
	manifest := buildManifestWithWatchdog(t, "1.4.2", []byte("agent"), oldWatchdog)

	o := &watchdogOrigin{manifest: manifest, signature: signPayload(t, priv, manifest), binary: oldWatchdog}
	srv := o.start(t)

	dataDir := t.TempDir()
	u := New(srv.URL, "agent-1", "1.4.13", dataDir) // 今は 1.4.13 が動いている

	staged, err := u.StageWatchdogUpdate(context.Background(), currentWatchdog(t, "CURRENT WATCHDOG"))
	if err == nil {
		t.Fatal("再生された旧版が通りました。ウォッチドッグを巻き戻せます")
	}
	if staged {
		t.Error("staged=true。拒否したのに用意したと報告しています")
	}
	if !strings.Contains(err.Error(), "降格") {
		t.Errorf("理由が版の降格だと分かりません: %v", err)
	}
	if _, err := wdupdate.ReadMarker(dataDir); err == nil {
		if m, _ := wdupdate.ReadMarker(dataDir); m != nil {
			t.Error("印を書いています。据える側がこれを見て巻き戻します")
		}
	}
}

// 降格許可つきなら通ること（正当なロールバックを塞がない）。
func TestStageWatchdogUpdateAllowsAPermittedRollback(t *testing.T) {
	priv := useTestKey(t)
	oldWatchdog := []byte("ROLLBACK WATCHDOG")
	manifest := buildManifestWithWatchdog(t, "1.4.2", []byte("agent"), oldWatchdog)
	// 降格許可（期限つき）を足して署名し直したもの。
	manifest = withDowngradePermission(t, manifest, time.Now().Add(72*time.Hour))

	o := &watchdogOrigin{manifest: manifest, signature: signPayload(t, priv, manifest), binary: oldWatchdog}
	srv := o.start(t)

	u := New(srv.URL, "agent-1", "1.4.13", t.TempDir())
	staged, err := u.StageWatchdogUpdate(context.Background(), currentWatchdog(t, "CURRENT WATCHDOG"))
	if err != nil {
		t.Fatalf("正当なロールバックが通りません: %v", err)
	}
	if !staged {
		t.Error("staged=false。ロールバックを用意していません")
	}
}

// withDowngradePermission は既存のマニフェスト JSON に降格許可を足して返す。
func withDowngradePermission(t *testing.T, manifest []byte, until time.Time) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(manifest, &m); err != nil {
		t.Fatalf("マニフェストを読めません: %v", err)
	}
	m["allow_downgrade"] = true
	m["downgrade_not_after"] = until.UTC().Format(time.RFC3339)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("マニフェストを書けません: %v", err)
	}
	return out
}
