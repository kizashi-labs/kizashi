//go:build windows

package windows

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// fwRulesKey は Windows ファイアウォールの永続ストアです。`netsh advfirewall
// firewall add rule` が書くルールは、ここに 1 ルール 1 値（REG_SZ）で入ります:
//
//	v2.33|Action=Block|Active=TRUE|Dir=In|…|Name=EDR-ISOLATE-BLOCK-RANGE-1-IN|…|
//
// ─── なぜ netsh をやめるか ────────────────────────────────────
//
// 隔離のドリフト確認は、隔離していないときも 15 分ごとに走ります（孤児ルールの
// 検出。response/executor.go の defaultIdleDriftInterval）。そのたびに
// `netsh advfirewall firewall show rule name=all` を起動していました。
//
// 実測 (2026-11-09):
//
//   - 検証環境の 24 時間で WIN-ENDPOINT-01・WIN-ENDPOINT-02 がそれぞれ 90 回。
//     **エージェント自身が起こすプロセスとして、端末のプロセスイベントに毎回
//     載ります**（親は edr-agent.exe）。2026-09-03 には同じ起動が自分の Sigma
//     「Firewall Configuration Discovery Via Netsh.EXE」を 1 日 240 件鳴らした
//   - 1 回の列挙が遅い。666 ルールの端末で netsh は 101 秒、同じ 666 件を
//     レジストリから読むと PowerShell 経由でも 1.5 秒（このキーの値の数と
//     netsh の件数は一致した）
//
// ─── 名前だけを見る ──────────────────────────────────────────
//
// 値の中の `Name=` の欄だけを照合します。値全体に正規表現を当てると、説明欄
// （`Desc=`）に隔離ルールの名前を書いた別のルールまで隔離ルールに数えます。
//
// 組み込みのルールの名前は `@FirewallAPI.dll,-28502` のような間接参照で入って
// いて、netsh はそれを表示言語に直して出します（実測で 666 件中 280 件）。
// **隔離ルールの名前は ASCII の固定名なので、間接参照になりません** ——
// isolationRuleNameRe が netsh の「Rule Name:」ラベルではなく名前そのものに
// 当てているのと同じ理由で、言語に左右されません。
const fwRulesKey = fwPolicyKeyRoot + `\FirewallRules`

// isolationRulesFromRegistry は永続ストアから隔離ルールの名前を読みます。
// キーを開けない・値の一覧を読めないときはエラーを返し、呼び出し側は netsh に
// 落ちます（読めないことを「ルールが無い」と答えると、孤児ルールを見落とす）。
func isolationRulesFromRegistry() ([]string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, fwRulesKey, registry.QUERY_VALUE)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", fwRulesKey, err)
	}
	defer func() { _ = k.Close() }()

	valueNames, err := k.ReadValueNames(-1)
	if err != nil {
		return nil, fmt.Errorf("read value names of %s: %w", fwRulesKey, err)
	}
	values := make([]string, 0, len(valueNames))
	for _, vn := range valueNames {
		v, _, err := k.GetStringValue(vn)
		if err != nil {
			// REG_SZ でない値はルールではない（このキーのルールは全部 REG_SZ）。
			// 1 つ読めないことで全体を netsh に落とすと、遅い経路が常用になる。
			continue
		}
		values = append(values, v)
	}
	return isolationRuleNamesFromRegistryValues(values), nil
}

// isolationRuleNamesFromRegistryValues は永続ストアの値から、`Name=` の欄が
// 隔離ルールの名前であるものを拾います（重複を除き、名前順）。
func isolationRuleNamesFromRegistryValues(values []string) []string {
	var b strings.Builder
	for _, v := range values {
		name, ok := firewallRuleNameField(v)
		if !ok {
			continue
		}
		// 名前の欄**全体**が隔離ルールの名前であるときだけ数える。
		// 「EDR-ISOLATE-BLOCK-RANGE-1-IN-copy」のような別名を拾わない。
		if loc := isolationRuleNameRe.FindStringIndex(name); loc != nil && loc[0] == 0 && loc[1] == len(name) {
			b.WriteString(name)
			b.WriteByte('\n')
		}
	}
	return parseIsolationRuleNames([]byte(b.String()))
}

// firewallRuleNameField は `…|Name=<名前>|…` の <名前> を返します。
func firewallRuleNameField(v string) (string, bool) {
	for _, f := range strings.Split(v, "|") {
		if name, ok := strings.CutPrefix(f, "Name="); ok {
			return name, true
		}
	}
	return "", false
}
