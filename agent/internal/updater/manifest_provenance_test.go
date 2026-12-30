package updater

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 配る一式の出どころ（組んだコミットと組んだ主体）は、release.json の notes の
// 末尾に 1 行で入る（server/internal/updater/provenance.go）。新しい項目に
// しなかったのは、この updater が DisallowUnknownFields で読むからである。
//
// ここでは**実際に releasegen が書き出すバイト列**（サーバ側の
// TestServerWritesExactlyWhatTheAgentFixtureReads が試料と 1 バイトも違わない
// ことを確かめている）に署名し、**今の updater の門（ParseSignedManifest）を
// そのまま通す**。両方が緑なら、出どころつきの一覧で端末の更新は止まらない。

func readProvenanceFixture(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "release_manifest_with_provenance.json"))
	if err != nil {
		t.Fatalf("試料を読めません: %v", err)
	}
	// Windows のチェックアウトで CRLF になっていても、配るのは LF のバイト列。
	return []byte(strings.ReplaceAll(string(raw), "\r\n", "\n"))
}

func TestAgentReadsAManifestCarryingBuildProvenance(t *testing.T) {
	priv := useTestKey(t)
	raw := readProvenanceFixture(t)
	if !strings.Contains(string(raw), "build-provenance: commit=") {
		t.Fatal("試料に出どころの行がありません（試料が古い）")
	}

	m, err := ParseSignedManifest(raw, []byte(signPayload(t, priv, raw)))
	if err != nil {
		t.Fatalf("出どころつきの一覧を読めません。この形で配ると全端末の更新が止まります: %v", err)
	}
	if m.Version != "1.4.60" || len(m.Artifacts) != 1 {
		t.Errorf("中身を読み違えました: %+v", m)
	}
	if !strings.HasSuffix(m.Notes, "built_by=release-1460") {
		t.Errorf("notes が切れています: %q", m.Notes)
	}
}

// 出どころの行は署名の対象である（notes は一覧の一部）。書き換えれば落ちる。
func TestRewrittenProvenanceFailsTheSignature(t *testing.T) {
	priv := useTestKey(t)
	raw := readProvenanceFixture(t)
	sig := signPayload(t, priv, raw)
	forged := []byte(strings.Replace(string(raw),
		"commit=0123456789abcdef0123456789abcdef01234567",
		"commit=fedcba9876543210fedcba9876543210fedcba98", 1))
	if string(forged) == string(raw) {
		t.Fatal("試料の書き換えに失敗しました")
	}
	if _, err := ParseSignedManifest(forged, []byte(sig)); err == nil {
		t.Error("出どころを書き換えた一覧が署名検証を通りました")
	}
}

// **なぜ新しい項目にしなかったか**の証拠。同じ情報を最上位の項目で持たせると、
// 今の updater は拒否する（＝その形で配ると、全端末が更新を見送る）。
func TestAgentRejectsProvenanceAsATopLevelKey(t *testing.T) {
	priv := useTestKey(t)
	raw := readProvenanceFixture(t)
	withKey := []byte(strings.Replace(string(raw), `"schema_version": 1,`,
		`"schema_version": 1,
  "commit": "0123456789abcdef0123456789abcdef01234567",`, 1))
	if _, err := ParseSignedManifest(withKey, []byte(signPayload(t, priv, withKey))); err == nil {
		t.Error("最上位の未知の項目を受け付けました。DisallowUnknownFields が外れていないか確かめてください" +
			"（外れたなら、出どころを notes に置く理由も変わります）")
	}
}
