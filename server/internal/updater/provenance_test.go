package updater

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testCommit = "0123456789abcdef0123456789abcdef01234567"

func TestProvenanceRoundTrips(t *testing.T) {
	p := BuildProvenance{Commit: testCommit, BuiltBy: "release-1460"}
	for _, notes := range []string{"", "1.4.60 定例", "1 行目\n2 行目\n"} {
		got, err := AppendBuildProvenance(notes, p)
		if err != nil {
			t.Fatalf("notes=%q: %v", notes, err)
		}
		back, ok := ParseBuildProvenance(got)
		if !ok || back != p {
			t.Errorf("notes=%q: 読み戻せません: %+v ok=%v（書いたもの %q）", notes, back, ok, got)
		}
		if notes != "" && !strings.HasPrefix(got, strings.TrimRight(notes, "\n")+"\n") {
			t.Errorf("元のリリースノートが残っていません: %q", got)
		}
	}
}

func TestProvenanceRefusesMalformedInput(t *testing.T) {
	bad := []BuildProvenance{
		{Commit: "abc", BuiltBy: "x"},                          // 短い
		{Commit: strings.ToUpper(testCommit), BuiltBy: "x"},    // 大文字
		{Commit: testCommit, BuiltBy: ""},                      // 名乗りなし
		{Commit: testCommit, BuiltBy: "two words"},             // 空白
		{Commit: testCommit, BuiltBy: "a=b"},                   // 区切り文字
		{Commit: testCommit, BuiltBy: "line\nbuilt_by=forged"}, // 改行で行を偽る
	}
	for _, p := range bad {
		if _, err := AppendBuildProvenance("", p); err == nil {
			t.Errorf("%+v を受け付けました", p)
		}
	}
}

// 2 行目を書かせない。読む側は最後の行を取るが、書く側で曖昧さを作らない。
func TestProvenanceRefusesASecondLine(t *testing.T) {
	once, err := AppendBuildProvenance("x", BuildProvenance{Commit: testCommit, BuiltBy: "a"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AppendBuildProvenance(once, BuildProvenance{Commit: testCommit, BuiltBy: "b"}); err == nil {
		t.Error("出どころの行が既にある notes に、もう 1 行足せてしまいました")
	}
}

func TestNotesWithoutProvenanceReadAsAbsent(t *testing.T) {
	for _, notes := range []string{"", "1.4.59 定例", "build-provenance: commit=short built_by=x"} {
		if p, ok := ParseBuildProvenance(notes); ok {
			t.Errorf("notes=%q から %+v を読みました（記載なしのはず）", notes, p)
		}
	}
}

// ★**出どころは新しい JSON の項目にしない**ことを、出力のバイト列で固定する。
// 端末は DisallowUnknownFields で読むので、項目が 1 つ増えると全端末が更新を
// 見送る（provenance.go の注記）。出どころを入れても、キーの集合は今までと同じ。
func TestProvenanceAddsNoJSONKeys(t *testing.T) {
	notes, err := AppendBuildProvenance("n", BuildProvenance{Commit: testCommit, BuiltBy: "a"})
	if err != nil {
		t.Fatal(err)
	}
	m := ReleaseManifest{SchemaVersion: ReleaseManifestSchemaVersion, Version: "1.4.60",
		CreatedAt: time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC), Notes: notes,
		Artifacts: []ReleaseArtifact{{Filename: "edr-agent-linux-amd64", Binary: "agent", Platform: "linux", Arch: "amd64", SHA256: "x"}}}
	raw, err := MarshalReleaseManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatal(err)
	}
	for k := range top {
		switch k {
		case "schema_version", "version", "created_at", "notes", "artifacts":
		default:
			t.Errorf("出どころを入れたら一覧に %q が現れました。古い端末はこれを拒否します", k)
		}
	}
}

// agentProvenanceFixture は agent 側（別モジュール）の試験が**署名して読む**
// 一覧。ここではサーバの書き出し（MarshalReleaseManifest）がそれと 1 バイトも
// 違わないことを確かめる。両方が緑なら「releasegen が出す出どころつきの一覧を、
// 今の agent の updater が読める」ことになる。
const agentProvenanceFixture = "../../../agent/internal/updater/testdata/release_manifest_with_provenance.json"

func TestServerWritesExactlyWhatTheAgentFixtureReads(t *testing.T) {
	want, err := os.ReadFile(filepath.FromSlash(agentProvenanceFixture))
	if err != nil {
		t.Fatalf("agent 側の試料を読めません（agent/ と server/ を同じチェックアウトで試験してください）: %v", err)
	}
	notes, err := AppendBuildProvenance("1.4.60 定例\n#2041 入り", BuildProvenance{Commit: testCommit, BuiltBy: "release-1460"})
	if err != nil {
		t.Fatal(err)
	}
	signedAt := time.Date(2026, 12, 15, 1, 2, 3, 0, time.UTC)
	m := ReleaseManifest{
		SchemaVersion: ReleaseManifestSchemaVersion,
		Version:       "1.4.60",
		CreatedAt:     time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC),
		Notes:         notes,
		Artifacts: []ReleaseArtifact{{
			Filename: "edr-agent-linux-amd64", Binary: "agent", Platform: "linux", Arch: "amd64",
			SHA256: strings.Repeat("1", 64), Bytes: 1,
		}},
		SignedBy: "tester",
		SignedAt: &signedAt,
	}
	got, err := MarshalReleaseManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(got, want) {
		t.Errorf("サーバの書き出しと agent の試料が違います。agent の試料を書き出しに合わせ、agent 側の試験も通してください。\n--- agent 試料 ---\n%s\n--- サーバ ---\n%s", want, got)
	}
}
