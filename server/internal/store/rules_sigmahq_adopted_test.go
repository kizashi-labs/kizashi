package store_test

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/edr-platform/server/internal/rulepack"
	"github.com/edr-platform/server/internal/store"
)

// パックが引き取った SigmaHQ の規則を、同期がもう 1 行増やさないこと。
//
// 新しく入れた環境ではパックが先に読まれ、行の id は DB が振る。同期は SigmaHQ の id で
// 書くので衝突せず、直す前の版が並んで鳴っていた。
func TestSigmaHQSyncDoesNotDuplicateAnAdoptedRule(t *testing.T) {
	db := covTestDB(t)
	rs := store.NewRuleStore(db)
	ctx := context.Background()
	adopted, related, other := uuid.NewString(), uuid.NewString(), uuid.NewString()
	name := "zz-adopted-" + adopted[:8]
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), `DELETE FROM rules WHERE name LIKE $1`, name+"%")
	})

	if _, err := rs.UpsertPackRule(ctx, "zztest/"+name, rulepack.Rule{
		Name: name, Type: "sigma", Platform: []string{"linux"}, Severity: 7, Source: "community",
		Content: "title: " + name + "\nid: " + adopted + "\nrelated:\n    - id: " + related + "\n      type: derived\n",
	}); err != nil {
		t.Fatal(err)
	}
	sync := func(id, title string) bool {
		t.Helper()
		created, err := rs.Upsert(ctx, &store.RuleRow{ID: id, Name: title, Type: "sigma", Platform: []string{"linux"},
			Severity: 7, Content: "title: upstream\nid: " + id + "\n", Enabled: true, Source: "sigmahq"})
		if err != nil {
			t.Fatal(err)
		}
		return created
	}
	count := func(id string) (n int) {
		t.Helper()
		if err := db.Pool().QueryRow(ctx, `SELECT count(*) FROM rules WHERE id = $1`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if sync(adopted, name) || count(adopted) != 0 {
		t.Error("パックが引き取った規則が、別の行として増えた")
	}
	// 題が違っても id で見分ける。
	if sync(adopted, name+" renamed") || count(adopted) != 0 {
		t.Error("SigmaHQ 側で題が変わると、別の行として増えた")
	}
	if !sync(related, name+" related") || count(related) != 1 {
		t.Error("related に書いてあるだけの規則まで取り込まなかった")
	}
	if !sync(other, name+" other") || count(other) != 1 {
		t.Error("関係のない規則を取り込まなかった")
	}
}
