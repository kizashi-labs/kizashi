package main

import (
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edr-platform/agent/internal/config"
	"github.com/edr-platform/agent/internal/resource"
	"github.com/edr-platform/agent/internal/transport"
)

const policyTestTOML = `
[agent]
id = "agent-001"

[server]
url = "https://edr.example.com"
`

func writePolicyTestConfig(t *testing.T) (*config.Manager, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.toml")
	if err := os.WriteFile(path, []byte(policyTestTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	m := config.NewManager(path)
	if err := m.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	return m, dir
}

// ★★控えるのは「受け入れた上限」であって「要求された上限」ではないこと。
//
// サーバの検査は `mem_limit_mb >= 64` を通すが、端末は
// `MinMemoryLimitMB`（128）を下回る値を断って前の上限を保つ。**要求値を
// 控えてしまうと、次の再起動でその断った値が復元され、10 秒ごとに GC を
// 強制し続ける** —— 床が防いでいた病理が、控えの経路から戻ってくる。
// #2084 のレビューで指摘された（P1）。
func TestOnlyTheAcceptedCeilingIsSaved(t *testing.T) {
	cfgMgr, dataDir := writePolicyTestConfig(t)
	throttle := resource.New(resource.DefaultMaxMemoryMB)

	applyServerPolicy(cfgMgr, throttle, dataDir, transport.ApplyPolicyCmd{
		PolicyID:       "p-low",
		EnabledModules: []string{"network"},
		MemLimitMB:     64, // サーバは通すが端末は断る
	})

	if got := throttle.MemLimitMB(); got != resource.DefaultMaxMemoryMB {
		t.Fatalf("上限 = %d, want %d（64MB は断られること）",
			got, uint64(resource.DefaultMaxMemoryMB))
	}
	saved, ok := config.LoadPolicyModules(dataDir)
	if !ok {
		t.Fatal("ポリシーが控えられていません")
	}
	if saved.MemLimitMB != resource.DefaultMaxMemoryMB {
		t.Errorf("控えた上限 = %d, want %d —— "+
			"断った要求値を控えると、再起動でそれが復元されます",
			saved.MemLimitMB, resource.DefaultMaxMemoryMB)
	}
}

// 受け入れた値はそのまま控えること（断る側だけを確かめて満足しない）。
func TestAnAcceptedCeilingIsSavedAsItIs(t *testing.T) {
	cfgMgr, dataDir := writePolicyTestConfig(t)
	throttle := resource.New(resource.DefaultMaxMemoryMB)

	// ★受け入れられる値は「この試験プロセスの常駐量より上」でなければならない
	// （SetMemLimitMB は今の使用量以下を断る）。256 にしていたら、Windows の
	// ランナーで -race を付けると常駐量が 256MB を超え、断られて 150 のまま
	// 残った（2026-12-01、Windows platform tests。11-30 の同じ試験は緑で、
	// 常駐量しだいで結果が変わっていた）。上限側の制約は無いので、どの環境の
	// 常駐量よりも十分に大きい値を使う。
	const accepted = 4096

	applyServerPolicy(cfgMgr, throttle, dataDir, transport.ApplyPolicyCmd{
		PolicyID:       "p-ok",
		EnabledModules: []string{"dns"},
		MemLimitMB:     accepted,
	})

	if got := throttle.MemLimitMB(); got != accepted {
		t.Fatalf("上限 = %d, want %d", got, accepted)
	}
	saved, ok := config.LoadPolicyModules(dataDir)
	if !ok || saved.MemLimitMB != accepted {
		t.Errorf("控えた上限 = %+v, want %d", saved, accepted)
	}
	if !saved.DNS || saved.Network {
		t.Errorf("控えた切り替え = network:%v dns:%v, want false/true",
			saved.Network, saved.DNS)
	}
}

// ★★起動時の復元のあと、`cfg` を読み直していること。
//
// `cfg := cfgMgr.Get()` は復元よりずっと前で取られ、`ApplyPolicyModules` は
// Manager の設定を**新しい複製に差し替える**ので、手元のポインタは差し替え前を
// 指したままになる。どの収集器を動かすかを決めるのは**その変数**なので
// （`buildCollectors(cfg)` と network/DNS の判定）、読み直さないと
// **端末はファイルどおりに収集器を起こしながら、ログだけが「ポリシーを
// 適用した」と言う。** #2084 のレビューで指摘された（P1）。
//
// main() の中なので単体では呼べない。**ソースを読んで確かめる** ——
// 注記では満たせないように、コメントを落としてから見る。
func TestTheRestoredPolicyIsReReadIntoCfg(t *testing.T) {
	src := readMainSourceWithoutComments(t, "main.go")

	const apply = "cfgMgr.ApplyPolicyModules(savedPolicy)"
	i := strings.Index(src, apply)
	if i < 0 {
		t.Fatalf("%q が見当たりません。復元の経路が変わったなら、この検査も直してください", apply)
	}
	// 復元の直後（同じブロックの中）で読み直していること。
	window := src[i : i+400]
	if !strings.Contains(window, "cfg = cfgMgr.Get()") {
		t.Errorf("復元のあとで cfg を読み直していません。\n"+
			"  **収集器は復元前の設定で起き、ログだけが「適用した」と言います**\n"+
			"  （buildCollectors(cfg) と network/DNS の判定がこの変数を読みます）\n"+
			"  直後の 400 文字:\n%s", window)
	}
	// 走査が効いていることの確認: 読む側が本当にこの変数であること。
	for _, anchor := range []string{"buildCollectors(cfg)", "cfg.Collection.DNSMonitoring"} {
		if !strings.Contains(src, anchor) {
			t.Fatalf("%q が見当たりません。この検査は中身を見ていません", anchor)
		}
	}
}

// readMainSourceWithoutComments prints the file back without comments, so a
// note cannot satisfy a check that is about code.
func readMainSourceWithoutComments(t *testing.T, name string) string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, nil, 0) // ParseComments を付けない
	if err != nil {
		t.Fatalf("%s を解析できません: %v", name, err)
	}
	var b strings.Builder
	if err := (&printer.Config{Mode: printer.TabIndent, Tabwidth: 8}).Fprint(&b, fset, f); err != nil {
		t.Fatalf("%s を書き出せません: %v", name, err)
	}
	return b.String()
}
