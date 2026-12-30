package dbtest

import (
	"testing"

	"github.com/edr-platform/server/internal/store"
)

// 名乗りの綴りが `store` とずれていないこと。
//
// **写した定数は、写した瞬間から本体と別の寿命を持ちます。** ずれると
// テストは落ちず、**イベントを撒くテストだけが 0 行で静かに落ちます** ——
// 原因がここにあるとは誰も思いません。
func TestDBTestClaimMatchesStore(t *testing.T) {
	if systemTenant != store.SystemTenant {
		t.Fatalf("名乗りの綴りがずれています: dbtest=%q store=%q", systemTenant, store.SystemTenant)
	}
}
