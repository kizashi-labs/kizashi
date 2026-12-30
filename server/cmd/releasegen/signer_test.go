package main

import "testing"

// 署名するときに署名者の名前が要ること。
//
// **署名はこの仕組みで最も信頼の重い操作なのに、記録が 1 つもありませんでした。**
// 2026-09-24 に「誰も署名していないはずなのに .sig が更新されている」状態が実際に
// 起き、追跡する手段がありませんでした。
func TestSigningRequiresASignerName(t *testing.T) {
	for _, by := range []string{"", " ", "\t", "\n  "} {
		if err := requireSigner(by); err == nil {
			t.Errorf("by=%q を通しています。**空の署名者では誰が署名したか分かりません**", by)
		}
	}
}

// 名前が入っていれば通ること（過検出していないこと）。
func TestANamedSignerPasses(t *testing.T) {
	for _, by := range []string{"camel", "ops-bot", " 名前 "} {
		if err := requireSigner(by); err != nil {
			t.Errorf("by=%q を落としています: %v", by, err)
		}
	}
}
