package aiconsent

import (
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// 外部の AI API のホスト。コード（注記を除く）にこれを含むファイルを「送る所」とみなす。
// api. を付けないのは、URL を組み立て直した書き方（"https://" + host など）でも拾うため。
var aiHosts = []string{"anthropic.com", "openai.com"}

// senders は外部の AI API へ送るファイルと、その中で同意を確かめる経路の名前。
//
// ★**ここに無いファイルがホスト名を含んだら赤になる。** 送る所を足すなら、送る
// 直前に aiconsent.Check を呼び、ここに 1 行足すこと。顧客向けの文書（DPA 添付書類B・
// プライバシーポリシー §5.1）は「同意が無ければ一切送らない」と約束している。
var senders = map[string]string{
	"internal/detection/ai_agent.go": "PathDetectionAI", // 検知エンジン（別プロセス）の Claude エージェント
}

// notSenders はホスト名を含むが送らないファイルと、その理由。
var notSenders = map[string]string{}

// TestEveryExternalAISenderChecksConsent は、外部の AI API のホスト名を含む
// 全ファイルが、表に載っていて同意を確かめていることを見る。
//
// 2026-12-14 まで、同意を確かめていたのは HTTP の門（RequireAIOptIn）だけで、
// 背景の 3 経路（自動調査・AI トリアージ・検知エンジン）は API キーさえあれば
// 送っていた。門が HTTP にしか無いと、HTTP を通らない呼び手が増えるたびに
// 同じ穴が開く。だから送る所そのものに置き、送る所が増えたらここで止める。
func TestEveryExternalAISenderChecksConsent(t *testing.T) {
	root := filepath.Join("..", "..")
	found := map[string]string{} // server からの相対パス → 注記を除いたコード

	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "vendor", "testdata", "node_modules", ".git":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		code, err := srcscan.ReadCode(p)
		if err != nil {
			return err
		}
		for _, h := range aiHosts {
			if strings.Contains(code, h) {
				rel, _ := filepath.Rel(root, p)
				found[filepath.ToSlash(rel)] = code
				break
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("走査できませんでした（読めないことを「送る所なし」と混ぜない）: %v", err)
	}
	// 逆向き: 走査が壊れて 0 件になると、下の判定はどれも通る。
	if len(found) < len(senders) {
		t.Fatalf("ホスト名を含むファイルが %d 件しか見つかりません（表には送る所が %d 件）。走査範囲が壊れています", len(found), len(senders))
	}

	var paths []string
	for p := range found {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		code := found[p]
		if why, ok := notSenders[p]; ok {
			if strings.Contains(code, "http.NewRequest") {
				t.Errorf("%s は「送らない（%s）」として表に載っていますが、HTTP 要求を組み立てています。送るなら aiconsent.Check を呼んで senders へ移してください", p, why)
			}
			continue
		}
		label, ok := senders[p]
		if !ok {
			t.Errorf("%s が外部の AI API のホスト名を含みますが、表（senders）にありません。"+
				"送るなら、送る直前に aiconsent.Check を呼び、senders に足してください。"+
				"送らないなら notSenders に理由を書いてください", p)
			continue
		}
		if !strings.Contains(code, "aiconsent.Check(") {
			t.Errorf("%s は外部の AI API へ送りますが aiconsent.Check を呼んでいません。"+
				"同意（/admin/license の「AI 外部送信」）が無いまま送ります", p)
		}
		if !strings.Contains(code, "aiconsent."+label) {
			t.Errorf("%s の経路の名前が aiconsent.%s ではありません（表と実装がずれています）", p, label)
		}
	}
	// 表に残ったまま、送る所ではなくなったもの（消えた・移った）。
	for p := range senders {
		if _, ok := found[p]; !ok {
			t.Errorf("表の %s にホスト名が見つかりません。送る所が移ったなら表を直してください（古い表は新しい送る所を隠します）", p)
		}
	}
}
