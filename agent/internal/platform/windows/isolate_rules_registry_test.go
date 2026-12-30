//go:build windows

package windows

import (
	"reflect"
	"testing"
	"time"
)

// 永続ストアの値から、隔離ルールの名前だけを拾うこと。
func TestIsolationRuleNamesFromRegistryValues(t *testing.T) {
	values := []string{
		// netsh advfirewall firewall add rule が書く形
		`v2.33|Action=Block|Active=TRUE|Dir=Out|Protocol=256|RA4=1.0.0.0-9.255.255.255|Name=EDR-ISOLATE-BLOCK-RANGE-1-OUT|`,
		`v2.33|Action=Block|Active=TRUE|Dir=In|Protocol=256|RA4=1.0.0.0-9.255.255.255|Name=EDR-ISOLATE-BLOCK-RANGE-1-IN|`,
		`v2.33|Action=Block|Active=TRUE|Dir=In|Name=EDR-ISOLATE-BLOCK-RANGE-1-IN|`, // 同名がもう 1 つ（重複を除く）
		// 組み込みのルール（名前は間接参照）
		`v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Name=@FirewallAPI.dll,-28502|Desc=@FirewallAPI.dll,-28503|`,
		// 説明欄に隔離ルールの名前を書いた別のルール（数えない）
		`v2.33|Action=Allow|Active=TRUE|Dir=In|Name=Admin RDP|Desc=EDR-ISOLATE-BLOCK-RANGE-2-IN を外したあと用|`,
		// 名前が似ているだけのもの（数えない）
		`v2.33|Action=Allow|Active=TRUE|Dir=In|Name=EDR-ISOLATE-BLOCK-RANGE-3-IN-copy|`,
		// Name= の無い値
		`v2.33|Action=Allow|Active=TRUE|Dir=In|`,
	}
	got := isolationRuleNamesFromRegistryValues(values)
	want := []string{"EDR-ISOLATE-BLOCK-RANGE-1-IN", "EDR-ISOLATE-BLOCK-RANGE-1-OUT"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestIsolationRuleNamesFromRegistryValuesEmpty(t *testing.T) {
	if got := isolationRuleNamesFromRegistryValues(nil); got != nil {
		t.Errorf("got %v, want nil", got)
	}
}

// 実物のキーが読めること（隔離していない端末では 0 件が正しい）。
// 読めないと netsh に落ち、遅い経路が常用になる。
func TestIsolationRulesFromRegistryReadsTheRealStore(t *testing.T) {
	start := time.Now()
	names, err := isolationRulesFromRegistry()
	if err != nil {
		t.Fatalf("永続ストアを読めません: %v", err)
	}
	t.Logf("隔離ルール %d 件・%v", len(names), time.Since(start))
}
