package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
)

// 走査結果のマッチは、規則の名前で引いて回数を足す。表に無い名前は数えず、
// updated_at（規則の中身が変わった時刻）は動かさない。
func TestYARARecordMatchesByName(t *testing.T) {
	db := covTestDB(t)
	ctx := context.Background()
	ys := store.NewYARAStore(db.Pool())
	name := "match-count-" + uuidNewStr()[:8]
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), `DELETE FROM yara_rules WHERE name = $1`, name)
	})
	if _, err := ys.Upsert(ctx, store.UpsertYARARuleInput{Name: name,
		Content: "rule x { condition: true }", Severity: "medium", Category: "malware"}); err != nil {
		t.Fatalf("Upsert: %v", err)
	}
	var updatedBefore time.Time
	if err := db.Pool().QueryRow(ctx, `SELECT updated_at FROM yara_rules WHERE name = $1`, name).Scan(&updatedBefore); err != nil {
		t.Fatal(err)
	}

	n, err := ys.RecordMatchesByName(ctx, map[string]int{name: 2, "no-such-rule-" + name: 5})
	if err != nil {
		t.Fatalf("RecordMatchesByName: %v", err)
	}
	if n != 1 {
		t.Errorf("数えた規則 = %d, want 1（表に無い名前は数えない）", n)
	}
	if _, err := ys.RecordMatchesByName(ctx, map[string]int{name: 1}); err != nil {
		t.Fatal(err)
	}

	var count int
	var matchedAt *time.Time
	var updatedAfter time.Time
	if err := db.Pool().QueryRow(ctx,
		`SELECT last_match_count, last_matched_at, updated_at FROM yara_rules WHERE name = $1`, name,
	).Scan(&count, &matchedAt, &updatedAfter); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Errorf("last_match_count = %d, want 3", count)
	}
	if matchedAt == nil {
		t.Error("last_matched_at が入っていません")
	}
	if !updatedAfter.Equal(updatedBefore) {
		t.Errorf("updated_at が動きました（%v → %v）。規則の中身は変わっていません", updatedBefore, updatedAfter)
	}
}
