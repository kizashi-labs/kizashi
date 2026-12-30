package store_test

import (
	"context"
	"reflect"
	"testing"

	"github.com/edr-platform/server/internal/store"
)

// 作者が取り下げたルールの無効化（同期から呼ぶ）は、同期が取り込んだ有効な行だけを
// 無効にする。運用者が作った行（created_by あり）と、既に無効な行には触らない。
func TestYARADisableWithdrawnImports(t *testing.T) {
	db := covTestDB(t)
	ctx := context.Background()
	ys := store.NewYARAStore(db.Pool())
	sfx := uuidNewStr()[:8]
	imported := "withdrawn-imported-" + sfx
	already := "withdrawn-already-off-" + sfx
	operator := "withdrawn-operator-" + sfx
	untouched := "withdrawn-not-listed-" + sfx
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(),
			`DELETE FROM yara_rules WHERE name = ANY($1)`, []string{imported, already, operator, untouched})
	})

	for _, n := range []string{imported, already, untouched} {
		if _, err := ys.Upsert(ctx, store.UpsertYARARuleInput{Name: n,
			Content: "rule x { condition: true }", Enabled: true, Severity: "low"}); err != nil {
			t.Fatalf("Upsert %s: %v", n, err)
		}
	}
	if _, err := db.Pool().Exec(ctx, `UPDATE yara_rules SET enabled = false WHERE name = $1`, already); err != nil {
		t.Fatal(err)
	}
	// 運用者が作った行（created_by あり。users への外部キーがあるので利用者も作る）
	uid := uuidNewStr()
	if _, err := db.Pool().Exec(ctx, `INSERT INTO users (id, email) VALUES ($1, $2)`,
		uid, "withdrawn-"+sfx+"@example.test"); err != nil {
		t.Fatalf("users: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), `DELETE FROM yara_rules WHERE created_by = $1`, uid)
		_, _ = db.Pool().Exec(context.Background(), `DELETE FROM users WHERE id = $1`, uid)
	})
	if _, err := ys.Create(ctx, store.CreateYARARuleInput{Name: operator,
		Content: "rule y { condition: true }", Enabled: true, Severity: "low", CreatedBy: &uid}); err != nil {
		t.Fatalf("Create: %v", err)
	}

	got, err := ys.DisableWithdrawnImports(ctx, []string{imported, already, operator})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []string{imported}) {
		t.Fatalf("無効にした = %v, want [%s]（運用者の行・既に無効な行には触らない）", got, imported)
	}
	enabled := func(n string) bool {
		var e bool
		if err := db.Pool().QueryRow(ctx, `SELECT enabled FROM yara_rules WHERE name = $1`, n).Scan(&e); err != nil {
			t.Fatal(err)
		}
		return e
	}
	if enabled(imported) || !enabled(operator) || !enabled(untouched) {
		t.Fatalf("enabled: imported=%v operator=%v untouched=%v", enabled(imported), enabled(operator), enabled(untouched))
	}

	// 次の同期の Upsert は、無効にした行を有効へ戻さない（autoEnable でない取り込み）
	if _, err := ys.Upsert(ctx, store.UpsertYARARuleInput{Name: imported,
		Content: "rule x { condition: true }", Enabled: false, Severity: "low"}); err != nil {
		t.Fatal(err)
	}
	if enabled(imported) {
		t.Fatal("Upsert が無効にした行を有効へ戻しました")
	}
}
