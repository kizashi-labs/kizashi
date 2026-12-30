package store_test

import (
	"context"
	"reflect"
	"testing"

	"github.com/edr-platform/server/internal/store"
)

// 同期（Upsert）は、既にある印を消さない。
//
// 以前は `tags = EXCLUDED.tags` で丸ごと置き換えていた。同期は api の起動のたびと
// 一定の間隔で走る（scheduler.YARASyncScheduler）ので、運用者が画面で公開ルールに
// 付けた `memory`（常時のメモリ走査に載せる印）は、**api を再起動するたびに消えていた**。
func TestYARAUpsertKeepsExistingTags(t *testing.T) {
	db := covTestDB(t)
	ctx := context.Background()
	ys := store.NewYARAStore(db.Pool())
	name := "upsert-tags-" + uuidNewStr()[:8]
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), `DELETE FROM yara_rules WHERE name = $1`, name)
	})

	in := store.UpsertYARARuleInput{Name: name, Content: "rule c : RAT { condition: true }",
		Tags: []string{"RAT"}, Severity: "medium", Category: "malware"}
	if _, err := ys.Upsert(ctx, in); err != nil {
		t.Fatalf("Upsert: %v", err)
	}
	// 運用者が画面で memory を足す
	if _, err := db.Pool().Exec(ctx,
		`UPDATE yara_rules SET tags = array_append(tags, 'memory') WHERE name = $1`, name); err != nil {
		t.Fatal(err)
	}

	// 次の同期。作者の印が 1 つ増えている
	in.Tags = []string{"RAT", "Family"}
	if _, err := ys.Upsert(ctx, in); err != nil {
		t.Fatalf("Upsert: %v", err)
	}
	// もう一度同じ同期（重複させない）
	if _, err := ys.Upsert(ctx, in); err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	var got []string
	if err := db.Pool().QueryRow(ctx, `SELECT tags FROM yara_rules WHERE name = $1`, name).Scan(&got); err != nil {
		t.Fatal(err)
	}
	want := []string{"RAT", "memory", "Family"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("tags = %q, want %q（運用者の memory を残し、作者の印を足し、重複させない）", got, want)
	}
}
