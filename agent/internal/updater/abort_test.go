package updater

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// **Apply の「更新を中止しました」は、どれも種類つきで返る。**
//
// 2026-10-01 からの 4 日間、RHEL 検証端末は毎時「更新を中止しました: … を 3 回
// 試しましたが…」で止まっていたが、端末のログにしか出ていなかった。サーバへ
// 届けるかどうかは AbortKindOf で決めるので、ここで種類を取りこぼすと、その
// 中止はまた端末の中だけに残る。
//
// 一時的な失敗（ダウンロードの 500）は中止に数えないことも押さえる。
// そちらまで中止と読むと、回線の揺れが「更新が入らない端末」に見える。
func TestEveryAbortInApplyCarriesItsKind(t *testing.T) {
	genuine := []byte("a genuine agent binary")

	cases := []struct {
		name     string
		current  string
		mutate   func(t *testing.T, priv *ecdsa.PrivateKey, d *distServer, info *UpdateInfo, dataDir string)
		wantKind string // "" は「中止ではない」
	}{
		{
			name: "同じ実体を上限まで試した（2026-10-01 の RHEL 機）",
			mutate: func(t *testing.T, _ *ecdsa.PrivateKey, _ *distServer, info *UpdateInfo, dataDir string) {
				writeAttempts(t, dataDir, applyAttemptKey(info), maxApplyAttempts)
			},
			wantKind: AbortAttemptsExhausted,
		},
		{
			name: "署名済みマニフェストが無い",
			mutate: func(_ *testing.T, _ *ecdsa.PrivateKey, d *distServer, _ *UpdateInfo, _ string) {
				d.manifestOff = true
			},
			wantKind: AbortUnverifiable,
		},
		{
			name: "広告された版と署名済みの版が違う",
			mutate: func(_ *testing.T, _ *ecdsa.PrivateKey, _ *distServer, info *UpdateInfo, _ string) {
				info.Version = "9.9.9"
			},
			wantKind: AbortVersionMismatch,
		},
		{
			name: "自分の variant 向けが無い",
			mutate: func(t *testing.T, priv *ecdsa.PrivateKey, d *distServer, _ *UpdateInfo, _ string) {
				resign(t, priv, d, func(m *ReleaseManifest) { m.Artifacts[0].Variant = "someone-elses-variant" })
			},
			wantKind: AbortNoVariant,
		},
		{
			name: "バイナリのダイジェストが違う",
			mutate: func(_ *testing.T, _ *ecdsa.PrivateKey, d *distServer, _ *UpdateInfo, _ string) {
				d.binary = []byte("attacker-supplied binary")
			},
			wantKind: AbortDigestMismatch,
		},
		{
			name: "バイナリの大きさが違う",
			mutate: func(t *testing.T, priv *ecdsa.PrivateKey, d *distServer, _ *UpdateInfo, _ string) {
				resign(t, priv, d, func(m *ReleaseManifest) { m.Artifacts[0].Bytes++ })
			},
			wantKind: AbortSizeMismatch,
		},
		{
			name:    "版の降格",
			current: "1.5.0",
			mutate:  func(*testing.T, *ecdsa.PrivateKey, *distServer, *UpdateInfo, string) {},

			wantKind: AbortDowngrade,
		},
		{
			name: "ダウンロードの一時的な失敗は中止ではない",
			mutate: func(_ *testing.T, _ *ecdsa.PrivateKey, _ *distServer, info *UpdateInfo, _ string) {
				info.URL = "/downloads/not-there"
			},
			wantKind: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			priv := useTestKey(t)
			manifest := buildManifest(t, "1.4.2", genuine)
			d := &distServer{manifest: manifest, signature: signPayload(t, priv, manifest), binary: genuine}
			info := &UpdateInfo{Version: "1.4.2", URL: "/downloads/agent"}
			current := tc.current
			if current == "" {
				current = "1.0.0"
			}
			u := New("", "agent-1", current, t.TempDir())
			tc.mutate(t, priv, d, info, u.dataDir)
			srv := d.start(t)
			u.serverURL = srv.URL

			err := u.Apply(context.Background(), info)
			if err == nil {
				t.Fatal("Apply が通りました")
			}
			kind, ok := AbortKindOf(err)
			if tc.wantKind == "" {
				if ok {
					t.Errorf("一時的な失敗を中止 (%s) と読みました: %v", kind, err)
				}
				return
			}
			if !ok || kind != tc.wantKind {
				t.Errorf("AbortKindOf = (%q, %v), want %q\n err: %v", kind, ok, tc.wantKind, err)
			}
			// 端末のログと手順書はこの書き出しで引いている。文言は変えない。
			if !strings.HasPrefix(err.Error(), "更新を中止しました") {
				t.Errorf("文言が変わっています: %v", err)
			}
		})
	}
}

// 包んでも種類が取れる（呼び出し側が fmt.Errorf("…: %w") で包むことがある）。
// 元の失敗（真正性の理由）も辿れること。
func TestAbortKindSurvivesWrapping(t *testing.T) {
	cause := errors.New("署名がありません")
	err := abortf(AbortUnverifiable, "更新を中止しました（真正性を確認できません）: %w", cause)
	if got := err.Error(); got != "更新を中止しました（真正性を確認できません）: 署名がありません" {
		t.Errorf("文言 = %q", got)
	}
	wrapped := errors.Join(errors.New("外側"), err)
	if k, ok := AbortKindOf(wrapped); !ok || k != AbortUnverifiable {
		t.Errorf("包むと種類が取れません: (%q, %v)", k, ok)
	}
	if !errors.Is(err, cause) {
		t.Error("元の失敗を辿れません")
	}
}

// 報告は /update-status へ、種類・文言・提示された版・自分の版つきで届く。
// **watchdog-status には送らない**（あの口は本文全体でウォッチドッグの列を
// 上書きするので、古いサーバに届くと据え付けの失敗が消える）。
func TestUpdateAbortIsPostedToItsOwnEndpoint(t *testing.T) {
	var got []struct {
		path string
		body AgentUpdateReport
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var rep AgentUpdateReport
		_ = json.Unmarshal(b, &rep)
		got = append(got, struct {
			path string
			body AgentUpdateReport
		}{r.URL.Path, rep})
	}))
	defer srv.Close()

	u := New(srv.URL, "11111111-3700-4cd8-993e-c59b02c4f8cf", "0.1.0", t.TempDir())
	abort := abortf(AbortAttemptsExhausted, "更新を中止しました: v1.4.21 の適用を 3 回試しましたが、再起動後も中身が変わっていません")
	if err := u.ReportUpdateAbort(context.Background(), AbortAttemptsExhausted, abort, "1.4.21"); err != nil {
		t.Fatal(err)
	}
	if err := u.ReportUpdateNotAborted(context.Background()); err != nil {
		t.Fatal(err)
	}

	if len(got) != 2 {
		t.Fatalf("届いた報告 = %d 件, want 2", len(got))
	}
	want := "/api/v1/agents/11111111-3700-4cd8-993e-c59b02c4f8cf/update-status"
	for _, g := range got {
		if g.path != want {
			t.Errorf("送り先 = %s, want %s", g.path, want)
		}
	}
	a := got[0].body
	if !a.Aborted || a.Kind != AbortAttemptsExhausted || a.TargetVersion != "1.4.21" ||
		a.CurrentVersion != "0.1.0" || a.At == "" || !strings.Contains(a.Error, "3 回試しました") {
		t.Errorf("中止の報告が欠けています: %+v", a)
	}
	if c := got[1].body; c.Aborted || c.Kind != "" || c.Error != "" {
		t.Errorf("解消の報告に中止が載っています: %+v", c)
	}
}

func resign(t *testing.T, priv *ecdsa.PrivateKey, d *distServer, edit func(*ReleaseManifest)) {
	t.Helper()
	var m ReleaseManifest
	if err := json.Unmarshal(d.manifest, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	edit(&m)
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	d.manifest = append(raw, '\n')
	d.signature = signPayload(t, priv, d.manifest)
}
