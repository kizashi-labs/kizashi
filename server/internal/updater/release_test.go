package updater

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

func TestParseReleaseFilename(t *testing.T) {
	cases := []struct {
		name                              string
		ok                                bool
		binary, platform, arch, variantID string
	}{
		{name: "edr-agent-linux-amd64", ok: true, binary: "agent", platform: "linux", arch: "amd64"},
		{name: "edr-agent-linux-amd64-ebpf", ok: true, binary: "agent", platform: "linux", arch: "amd64", variantID: "ebpf"},
		{name: "edr-agent-darwin-arm64-esf", ok: true, binary: "agent", platform: "darwin", arch: "arm64", variantID: "esf"},
		{name: "edr-agent-windows-amd64.exe", ok: true, binary: "agent", platform: "windows", arch: "amd64"},
		{name: "edr-agent-windows-amd64-prevention.exe", ok: true, binary: "agent", platform: "windows", arch: "amd64", variantID: "prevention"},
		{name: "edr-watchdog-windows-amd64.exe", ok: true, binary: "watchdog", platform: "windows", arch: "amd64"},
		{name: "edr-watchdog-linux-amd64", ok: true, binary: "watchdog", platform: "linux", arch: "amd64"},

		// 走査対象外。無視されること（＝一覧に紛れ込まないこと）を確かめる。
		{name: "edr-agent-linux-amd64.sha256", ok: false},
		{name: "README.md", ok: false},
		{name: "coverage.out", ok: false},
		{name: "edr-agent-linux", ok: false}, // arch 無し（旧名）
		{name: "edr-agent-linux-amd64.exe", ok: false},
		{name: "edr-agent-windows-amd64", ok: false},
		{name: "edr-agent-linux-amd64-bogus", ok: false},
		{name: "../../etc/passwd", ok: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ParseReleaseFilename(tc.name)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v", ok, tc.ok)
			}
			if !tc.ok {
				return
			}
			if got.Binary != tc.binary || got.Platform != tc.platform ||
				got.Arch != tc.arch || got.Variant != tc.variantID {
				t.Errorf("got %+v, want binary=%s platform=%s arch=%s variant=%q",
					got, tc.binary, tc.platform, tc.arch, tc.variantID)
			}
		})
	}
}

func TestBuildReleaseManifest(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "edr-agent-linux-amd64", "linux agent")
	writeFile(t, dir, "edr-agent-linux-amd64-ebpf", "linux agent with prevention")
	writeFile(t, dir, "edr-agent-windows-amd64.exe", "windows agent")
	// 走査対象外のものを混ぜる。
	writeFile(t, dir, "edr-agent-linux-amd64.sha256", "deadbeef  edr-agent-linux-amd64")
	writeFile(t, dir, "README.md", "hi")

	m, err := BuildReleaseManifest(dir, "1.4.2", "テスト", time.Now())
	if err != nil {
		t.Fatalf("BuildReleaseManifest: %v", err)
	}
	if len(m.Artifacts) != 3 {
		t.Fatalf("artifacts = %d, want 3 (%+v)", len(m.Artifacts), m.Artifacts)
	}
	if m.Version != "1.4.2" || m.SchemaVersion != ReleaseManifestSchemaVersion {
		t.Errorf("version/schema = %q/%d", m.Version, m.SchemaVersion)
	}

	// 既定ビルドと prevention 版が別のエントリとして立っていること。
	// ここが潰れると、防御版の端末が既定ビルドで更新される経路が復活する。
	def, ok := m.Find("agent", "linux", "amd64", "")
	if !ok {
		t.Fatal("既定の linux/amd64 が見つからない")
	}
	ebpf, ok := m.Find("agent", "linux", "amd64", "ebpf")
	if !ok {
		t.Fatal("ebpf variant が見つからない")
	}
	if def.SHA256 == ebpf.SHA256 {
		t.Error("既定版と ebpf 版が同じダイジェストになっている（別ファイルのはず）")
	}
	if def.Bytes != int64(len("linux agent")) {
		t.Errorf("bytes = %d, want %d", def.Bytes, len("linux agent"))
	}

	// 存在しない組み合わせは返らない（寛容に代用しない）。
	if _, ok := m.Find("agent", "darwin", "arm64", "esf"); ok {
		t.Error("存在しない配布物が見つかったことになっている")
	}
}

// 空の一覧に署名させない。「検証は通るが何も配れない」マニフェストは、
// 原因の分かりにくい故障になる。
func TestBuildReleaseManifestRefusesAnEmptyDirectory(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "README.md", "配布物なし")
	if _, err := BuildReleaseManifest(dir, "1.4.2", "", time.Now()); err == nil {
		t.Fatal("配布物ゼロで成功した（空のマニフェストが作れてしまう）")
	}
}

func TestMarshalReleaseManifestIsDeterministic(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "edr-agent-windows-amd64.exe", "w")
	writeFile(t, dir, "edr-agent-linux-amd64", "l")

	at := time.Date(2026, 8, 28, 12, 0, 0, 0, time.UTC)
	m1, err := BuildReleaseManifest(dir, "1.4.2", "", at)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	m2, err := BuildReleaseManifest(dir, "1.4.2", "", at)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	raw1, err := MarshalReleaseManifest(m1)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	raw2, err := MarshalReleaseManifest(m2)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(raw1) != string(raw2) {
		t.Error("同じ入力から違うバイト列が出た（署名を作り直すたびに差分が出る）")
	}
	// ファイル順ではなく名前順に決まっていること。
	if !strings.Contains(string(raw1), `"filename": "edr-agent-linux-amd64"`) {
		t.Errorf("期待したフィールド名が無い:\n%s", raw1)
	}
	if i, j := strings.Index(string(raw1), "edr-agent-linux-amd64"), strings.Index(string(raw1), "edr-agent-windows-amd64.exe"); i > j {
		t.Error("artifacts が名前順に並んでいない")
	}
}

// golden は agent 側（別モジュール）のテストも読む。JSON のキー名がどちらかで
// 変わったら、両方のテストが落ちる。agent は DisallowUnknownFields で読むので、
// **サーバ側でフィールドを足すと古い agent が更新できなくなる**——その事故を
// マージ前に見えるようにするのがこの golden の役目。
const goldenPath = "testdata/release_manifest_golden.json"

func TestGoldenMatchesTheCurrentStruct(t *testing.T) {
	raw, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("golden を読めない: %v", err)
	}

	// 1) golden が今の構造体で「余りフィールド無し」で読めること
	var m ReleaseManifest
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		t.Fatalf("golden を今の構造体で読めない（agent 側でも同じ失敗が起きる）: %v", err)
	}

	// 2) 読んで書き戻すと同じバイト列になること（キー名・順序・整形の固定）
	back, err := MarshalReleaseManifest(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(back) != string(raw) {
		t.Errorf("構造体と golden がずれている。意図した変更なら golden を更新し、"+
			"agent 側の対応が行き渡るまで schema_version を上げること。\n--- golden ---\n%s\n--- 現在 ---\n%s",
			raw, back)
	}
}

// **通常のリリースでは release.json に新しい項目が現れないこと。**
//
// 端末側は DisallowUnknownFields で未知の項目を拒みます。降格許可の 2 項目が
// 常時出力されると、この変更より古いエージェントが**全て**更新できなくなります。
// omitempty が外れていないことを、JSON のバイト列で固定します。
func TestANormalManifestCarriesNoDowngradeKeys(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "edr-agent-linux-amd64", "x")

	m, err := BuildReleaseManifest(dir, "1.4.13", "", time.Now())
	if err != nil {
		t.Fatalf("BuildReleaseManifest: %v", err)
	}
	raw, err := MarshalReleaseManifest(m)
	if err != nil {
		t.Fatalf("MarshalReleaseManifest: %v", err)
	}
	for _, key := range []string{"allow_downgrade", "downgrade_not_after"} {
		if strings.Contains(string(raw), key) {
			t.Errorf("通常のリリースに %q が出ている。古いエージェントが全台更新できなくなる:\n%s",
				key, raw)
		}
	}
}

// 降格許可を付けたときは、署名対象のバイト列に載ること（載らなければ端末は拒否する）。
func TestADowngradeManifestCarriesThePermissionAndItsExpiry(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "edr-agent-linux-amd64", "x")

	m, err := BuildReleaseManifest(dir, "1.4.2", "ロールバック", time.Now())
	if err != nil {
		t.Fatalf("BuildReleaseManifest: %v", err)
	}
	until := time.Date(2026, 9, 30, 0, 0, 0, 0, time.UTC)
	m.AllowDowngrade = true
	m.DowngradeNotAfter = &until

	raw, err := MarshalReleaseManifest(m)
	if err != nil {
		t.Fatalf("MarshalReleaseManifest: %v", err)
	}
	for _, want := range []string{`"allow_downgrade": true`, `"downgrade_not_after": "2026-09-30T00:00:00Z"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("署名対象に %s が無い:\n%s", want, raw)
		}
	}
}

// エージェントは `1.2.3` の形でない版の一覧を受け取らない
// （agent/internal/updater/downgrade.go の checkNotADowngrade）。
// 同じ規則で一覧を作る段階から止めること。
func TestBuildReleaseManifestRefusesAVersionTheAgentCannotRead(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "edr-agent-linux-amd64", "linux agent")

	for _, v := range []string{"main-de0be92", "dev", "", "  ", "1.4", "latest", "1.4.x"} {
		if _, err := BuildReleaseManifest(dir, v, "", time.Now()); err == nil {
			t.Errorf("版 %q で一覧が作れてしまった（全端末が更新を中止する）", v)
		}
	}
	// エージェントが読める形は通す（先頭の v と接尾辞はエージェントも落とす）。
	for _, v := range []string{"1.4.27", "v1.4.27", "1.4.27-rc1", " 1.4.27 "} {
		if _, err := BuildReleaseManifest(dir, v, "", time.Now()); err != nil {
			t.Errorf("版 %q が断られた: %v", v, err)
		}
	}
}
