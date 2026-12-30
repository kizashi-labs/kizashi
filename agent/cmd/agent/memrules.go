package main

import (
	"fmt"
	"log/slog"
	"sync"

	"github.com/edr-platform/agent/internal/rulebundle"
	"github.com/edr-platform/agent/internal/scanner"
)

// このファイルは OS を問わず建ちます（main.go が全 OS で memoryRuleSet を
// 作るため）。メモリ走査そのものは memscan.go（linux || windows）にあり、
// それ以外の OS では memscan_other.go の何もしない版が動きます。

// memoryYARARules is a small, memory-SPECIFIC ruleset for scanning RWX regions.
// Signatures are distinctive implant/loader strings that do not appear in ordinary
// JIT/executable memory, so they do not over-match (unlike the file-scanning HKTL
// set). Extend with vetted in-memory rules; keep conditions specific.
const memoryYARARules = `
rule InMemory_Test_Implant {
    meta: description = "test marker for the in-memory YARA path"
    strings:
        $s = "in_memory_implant_test"
    condition: any of them
}
rule InMemory_CobaltStrike_Beacon {
    meta: description = "Cobalt Strike beacon in-memory markers"
    strings:
        $a = "ReflectiveLoader"
        $b = "%s as %s\\%s: %d"
        $c = "beacon.x64.dll"
        $d = "beacon.dll"
    condition: any of them
}
rule InMemory_Meterpreter {
    meta: description = "Meterpreter in-memory markers"
    strings:
        $a = "metsrv.dll"
        $b = "stdapi_"
        $c = "ReflectiveLoader@"
        $d = "stdapi_railgun_api"
        $e = "core_channel_open"
        $f = "priv_passwd_get_sam_hashes"
    condition: any of them
}
rule InMemory_Mimikatz {
    meta: description = "Mimikatz credential-dumping tool in-memory markers"
    strings:
        $a = "sekurlsa::logonpasswords"
        $b = "kuhl_m_sekurlsa"
        $c = "lsadump::sam"
        $d = "kerberos::ptt"
        $e = "gentilkiwi"
    condition: any of them
}
rule InMemory_AMSI_Bypass {
    meta: description = "In-memory AMSI bypass (PowerShell) markers"
    strings:
        $a = "amsiInitFailed"
        $b = "System.Management.Automation.AmsiUtils"
    condition: any of them
}
rule InMemory_Kerberos_Abuse {
    meta: description = "Rubeus / Kerberoasting toolkit markers"
    strings:
        $a = "asreproast"
        $b = "kerberoast"
        $c = "Rubeus.Domain"
        $d = "createnetonly"
    condition: any of them
}
rule InMemory_SharpHound {
    meta: description = "SharpHound / BloodHound AD recon markers"
    strings:
        $a = "SharpHound"
        $b = "BloodHound"
        $c = "Sharphound.Client"
    condition: any of them
}
rule InMemory_Havoc_Demon {
    meta: description = "Havoc C2 Demon agent markers"
    strings:
        $a = "Demon.x64.dll"
        $b = "Demon.x86.dll"
        $c = "KaynLdr"
    condition: any of them
}
`

// memoryRuleSet is the YARA rule set the always-on memory scanner uses.
//
// 台帳 P4-21: 運用者が管理する YARA ルールは、以前は**手動スキャンにしか
// 載らず**、常時の走査（ここ）はソース直書きの memoryYARARules だけでした。
// 署名済みバンドルが検証を通ったときに、ここへ差し込みます。
//
// **載せるのは `memory` の印（タグ）が付いたルールだけです。** ファイル用の
// ルール（HKTL_NET_GUID_* や PE の magic を見るもの）は、純 Go のエンジンで
// 任意の実行可能メモリに当てると過剰に一致します（JIT の RWX ページが数十本の
// APT ルールに一致したのを実機で見ている。runMemoryScanService のコメント）。
// 全部を載せると誤検知で埋まるので、メモリで使ってよいと運用者が印を付けた
// ものだけを、直書きの組み込みに**足し**ます（組み込みは消さない）。
//
// 入れ替えは rulebundle.Client が**検証を通した後にだけ**呼びます
// （ApplyBundle）。同じ版を 2 度渡されても作り直しません。
type memoryRuleSet struct {
	ys *scanner.YARAScanner

	mu      sync.Mutex
	version string // いま載っているバンドルの版（"" は組み込みだけ）
	extra   int    // バンドルから足したルールの数
}

// newMemoryRuleSet builds the set with only the built-in curated rules.
func newMemoryRuleSet() *memoryRuleSet {
	ys := scanner.NewYARAScanner()
	if err := ys.ReplaceRules(memoryYARARules); err != nil {
		// 直書きの文字列なので起きないはず。起きたら黙らない。
		slog.Error("[memscan] 組み込みのメモリ用 YARA ルールを読めません", "error", err)
	}
	return &memoryRuleSet{ys: ys}
}

// ApplyBundle implements rulebundle.BundleApplier.
//
// **失敗したら前のルールのまま**です（ReplaceRules が誤りを返したときは
// 何も入れ替えない）。Client は誤りを受けて版を進めないので、次の確認で
// やり直されます。走査器が評価できないルールは誤りにならず、そのルールだけを
// 読み込まずに数えます（Skipped()。1 本のために残りを捨てない）。
func (m *memoryRuleSet) ApplyBundle(b *rulebundle.Bundle) error {
	if b == nil {
		return fmt.Errorf("memscan: バンドルがありません")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if b.Version != "" && b.Version == m.version {
		return nil // 版が同じ＝中身も同じ。作り直さない。
	}
	mem := b.MemoryRules()
	text := memoryYARARules
	if extra := b.MemoryRuleText(); extra != "" {
		text = rulebundle.JoinRuleText(text, extra)
	}
	if err := m.ys.ReplaceRules(text); err != nil {
		return fmt.Errorf("memscan: バンドルのメモリ用ルールを載せられません（前のルールのまま続けます）: %w", err)
	}
	m.version, m.extra = b.Version, len(mem)
	slog.Info("[memscan] 署名済みバンドルのメモリ用ルールを載せました",
		"version", b.Version, "memory_rules", len(mem), "bundle_rules", len(b.YARA),
		"loaded_total", m.ys.RuleCount(),
		// 評価できずに読み込まなかった本数（モジュール・for など）。
		"skipped", len(m.ys.Skipped()))
	return nil
}

// scan returns the names of the rules that match data.
func (m *memoryRuleSet) scan(data []byte) []string {
	var names []string
	for _, hit := range m.ys.ScanBytes(data) {
		names = append(names, hit.RuleName)
	}
	return names
}

// state reports the bundle version and how many rules it added.
func (m *memoryRuleSet) state() (version string, extra int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.version, m.extra
}
