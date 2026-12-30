package store_test

import (
	"context"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/store"
)

// 台帳 P4-21 の残り 1: 端末が申告した適用版を agents に置き、画面へ並べる。

var (
	ruleVerA = strings.Repeat("a", 64)
	ruleVerB = strings.Repeat("b", 64)
)

func TestValidRuleBundleVersion(t *testing.T) {
	for _, ok := range []string{ruleVerA, strings.Repeat("0123456789abcdef", 4)} {
		if !store.ValidRuleBundleVersion(ok) {
			t.Errorf("%q を版の形ではないと言いました", ok)
		}
	}
	for _, bad := range []string{"", "abc", strings.ToUpper(ruleVerA), ruleVerA + "0", ruleVerA[:63] + "g", "<script>" + ruleVerA[8:]} {
		if store.ValidRuleBundleVersion(bad) {
			t.Errorf("%q を版の形だと言いました", bad)
		}
	}
}

func TestUpdateRuleBundleVersion(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()

	id := uuidNewStr()
	if err := s.UpdateLastSeen(ctx, id, "cov-rulever", []string{"10.0.0.9"}, "1.4.60", "RHEL", "linux"); err != nil {
		t.Fatalf("UpdateLastSeen: %v", err)
	}
	t.Cleanup(func() { _ = s.DeleteAgent(ctx, id) })

	read := func() (string, bool) {
		t.Helper()
		var v *string
		var reported bool
		if err := db.Pool().QueryRow(ctx,
			`SELECT rule_bundle_version, rule_bundle_reported_at IS NOT NULL FROM agents WHERE id = $1::uuid`, id).
			Scan(&v, &reported); err != nil {
			t.Fatal(err)
		}
		if v == nil {
			return "", reported
		}
		return *v, reported
	}

	// まだ申告の無い端末は NULL（「届いていない」ではなく「分からない」）。
	if v, reported := read(); v != "" || reported {
		t.Fatalf("申告前から値があります: %q reported=%v", v, reported)
	}

	if err := s.UpdateRuleBundleVersion(ctx, id, ruleVerA); err != nil {
		t.Fatalf("UpdateRuleBundleVersion: %v", err)
	}
	if v, reported := read(); v != ruleVerA || !reported {
		t.Fatalf("申告が保存されていません: %q reported=%v", v, reported)
	}

	// ★申告しない古い版（空）は前の値を潰さない。
	if err := s.UpdateRuleBundleVersion(ctx, id, ""); err != nil {
		t.Fatalf("空の申告で失敗しました: %v", err)
	}
	if v, _ := read(); v != ruleVerA {
		t.Fatalf("**空の申告で前の値が消えました**: %q", v)
	}

	// 形の合わない値は書かずに失敗を返す（呼び出し側が警告を出す）。
	if err := s.UpdateRuleBundleVersion(ctx, id, "not-a-version"); err == nil {
		t.Fatal("形の合わない版を受け付けました")
	}
	if v, _ := read(); v != ruleVerA {
		t.Fatalf("形の合わない版で上書きされました: %q", v)
	}

	// 新しい版へ進み、一覧に出る。
	if err := s.UpdateRuleBundleVersion(ctx, id, ruleVerB); err != nil {
		t.Fatal(err)
	}
	list, total, err := s.RuleBundleVersions(ctx)
	if err != nil {
		t.Fatalf("RuleBundleVersions: %v", err)
	}
	found := false
	for _, a := range list {
		if a.AgentID == id {
			found = true
			if a.Version != ruleVerB || a.ReportedAt == nil || a.Hostname != "cov-rulever" {
				t.Fatalf("一覧の行が違います: %+v", a)
			}
		}
	}
	if total < len(list) {
		t.Fatalf("台数の合計 %d が行数 %d より少ない", total, len(list))
	}
	if !found {
		t.Fatalf("申告した端末が一覧にありません（%d 行）", len(list))
	}
}
