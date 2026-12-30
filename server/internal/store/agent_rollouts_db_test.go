package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
)

// エージェント更新の段階配布（agent_rollouts、migration 505）。update-check は
// この行の段（canary / all / halted）で「いまこの端末に配ってよいか」を決める。
//
// 台帳 P2-1 の再測定（2026-12-07、CI の main@cff9d5e4）で、このファイルは
// CountCanaryHealthAlerts 以外の 7 関数が**被覆 0%** だった。読み書きを実スキーマで
// 通し、設計書（docs/design/エージェント更新のカナリア配布.md）が約束している
// 性質を固定する:
//
//   - 既にある行は、api の起動時の既定（環境変数）で書き換えない
//   - all → canary は無い（全台に出した版は段を戻しても端末から戻らない）
//   - 止めた後の古い「昇格」は通らない（移り元を WHERE に入れた 1 文で書いている）
//   - 停止の理由は停止のときだけ残る
//
// **CI では同じ DB を別のパッケージの試験が同時に使う。** 版の名前は毎回作り、
// 端末の数え方（UncoveredCanaryOSFamilies は稼働中の全端末を見る）は、他の行が
// 増えても崩れない形でだけ確かめる。

func rolloutVersion(t *testing.T, db *store.DB) string {
	t.Helper()
	v := "0.0.0-test-" + uuidNewStr()
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), `DELETE FROM agent_rollouts WHERE version = $1`, v)
	})
	return v
}

func TestAgentRolloutStore_EnsureDoesNotOverwrite(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentRolloutStore(db.Pool())
	ctx := context.Background()
	v := rolloutVersion(t, db)

	r, err := s.EnsureAgentRollout(ctx, v, store.RolloutCanary, []string{" WIN-ENDPOINT-01 ", "zz-linux-01", "", "win-endpoint-01"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Version != v || r.Stage != store.RolloutCanary || r.StageChangedBy != "default" {
		t.Fatalf("作った行: %+v", r)
	}
	if got := strings.Join(r.CanaryHosts, ","); got != "win-endpoint-01,zz-linux-01" {
		t.Fatalf("canary_hosts = %q（小文字・空白除去・重複除去・整列のはず）", got)
	}

	// 人が昇格した後に api を作り直しても、既定（canary・別の端末）で巻き戻らない。
	if _, err := s.SetAgentRolloutStage(ctx, v, store.RolloutAll, "operator", ""); err != nil {
		t.Fatal(err)
	}
	r, err = s.EnsureAgentRollout(ctx, v, store.RolloutCanary, []string{"someone-else"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Stage != store.RolloutAll || r.StageChangedBy != "operator" || strings.Join(r.CanaryHosts, ",") != "win-endpoint-01,zz-linux-01" {
		t.Fatalf("既にある行が起動時の既定で書き換わった: %+v", r)
	}

	for _, c := range []struct{ version, start string }{
		{"", store.RolloutCanary},
		{v, store.RolloutHalted}, // 止まった状態で始めることはない
		{v, "bogus"},
	} {
		if _, err := s.EnsureAgentRollout(ctx, c.version, c.start, nil); err == nil {
			t.Errorf("EnsureAgentRollout(%q, %q) が通った", c.version, c.start)
		}
	}

	// 端末を指定しない作成でも canary_hosts は nil ではなく空（JSON で [] になる）。
	v2 := rolloutVersion(t, db)
	r, err = s.EnsureAgentRollout(ctx, v2, store.RolloutAll, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.CanaryHosts == nil || len(r.CanaryHosts) != 0 || r.Stage != store.RolloutAll {
		t.Fatalf("端末なしの作成: %+v", r)
	}
}

func TestAgentRolloutStore_GetMissingIsNotFound(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentRolloutStore(db.Pool())
	v := "0.0.0-test-missing-" + uuidNewStr()
	if _, err := s.GetAgentRollout(context.Background(), v); !errors.Is(err, store.ErrRolloutNotFound) {
		t.Fatalf("無い版: ErrRolloutNotFound のはず、got %v", err)
	}
	if _, err := s.SetAgentRolloutCanaryHosts(context.Background(), v, []string{"a"}, "x"); !errors.Is(err, store.ErrRolloutNotFound) {
		t.Fatalf("無い版のカナリア変更: ErrRolloutNotFound のはず、got %v", err)
	}
	// 段の変更は、行が無いのか移れないのかを分けて返す。
	if _, err := s.SetAgentRolloutStage(context.Background(), v, store.RolloutAll, "x", ""); !errors.Is(err, store.ErrRolloutNotFound) {
		t.Fatalf("無い版の段の変更: ErrRolloutNotFound のはず、got %v", err)
	}
}

func TestAgentRolloutStore_StageTransitions(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentRolloutStore(db.Pool())
	ctx := context.Background()
	v := rolloutVersion(t, db)
	created, err := s.EnsureAgentRollout(ctx, v, store.RolloutCanary, []string{"canary-1"})
	if err != nil {
		t.Fatal(err)
	}

	mustStage := func(stage, by, reason, wantReason string) *store.AgentRollout {
		t.Helper()
		r, err := s.SetAgentRolloutStage(ctx, v, stage, by, reason)
		if err != nil {
			t.Fatalf("→ %s: %v", stage, err)
		}
		if r.Stage != stage || r.StageChangedBy != by || r.HaltedReason != wantReason {
			t.Fatalf("→ %s: %+v（by=%q reason=%q のはず）", stage, r, by, wantReason)
		}
		return r
	}
	mustRefuse := func(stage, wantMsg string) {
		t.Helper()
		_, err := s.SetAgentRolloutStage(ctx, v, stage, "x", "")
		if !errors.Is(err, store.ErrRolloutTransition) {
			t.Fatalf("→ %s が通った（ErrRolloutTransition のはず）: %v", stage, err)
		}
		if wantMsg != "" && !strings.Contains(err.Error(), wantMsg) {
			t.Fatalf("→ %s のエラーに今の段が出ていない: %v", stage, err)
		}
	}

	// canary → halted: 理由が残る。
	halted := mustStage(store.RolloutHalted, "op-a", "カナリアで CPU が張り付いた", "カナリアで CPU が張り付いた")
	if halted.StageChangedAt.Before(created.StageChangedAt) {
		t.Errorf("stage_changed_at が進んでいない: %v → %v", created.StageChangedAt, halted.StageChangedAt)
	}
	if !halted.StartedAt.Equal(created.StartedAt) {
		t.Errorf("段を移しただけで started_at が変わった: %v → %v", created.StartedAt, halted.StartedAt)
	}

	// 止めた後の古い「昇格」は通らない（2 人が同時に押したとき、停止を上書きしない）。
	mustRefuse(store.RolloutAll, "halted → all")
	if r, _ := s.GetAgentRollout(ctx, v); r == nil || r.Stage != store.RolloutHalted {
		t.Fatalf("断った昇格で段が動いた: %+v", r)
	}

	// halted → canary: 理由は消える（再開した版に古い停止理由を残さない）。
	mustStage(store.RolloutCanary, "op-b", "無視される理由", "")
	// canary → all。
	mustStage(store.RolloutAll, "promoter", "", "")
	// all → canary は無い。
	mustRefuse(store.RolloutCanary, "all → canary")
	// all → halted。
	mustStage(store.RolloutHalted, "op-c", "全台で落ちる", "全台で落ちる")
	// 知らない段。
	mustRefuse("bogus", "")
	mustRefuse(store.RolloutHalted, "halted → halted")
}

func TestAgentRolloutStore_SetCanaryHostsNormalizes(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentRolloutStore(db.Pool())
	ctx := context.Background()
	v := rolloutVersion(t, db)
	if _, err := s.EnsureAgentRollout(ctx, v, store.RolloutCanary, []string{"old-host"}); err != nil {
		t.Fatal(err)
	}
	r, err := s.SetAgentRolloutCanaryHosts(ctx, v, []string{"WIN-ENDPOINT-02", " zz-linux-09 ", "zz-linux-09"}, "op")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(r.CanaryHosts, ","); got != "win-endpoint-02,zz-linux-09" || r.StageChangedBy != "op" || r.Stage != store.RolloutCanary {
		t.Fatalf("カナリアの差し替え: hosts=%q %+v", got, r)
	}
	// 差し替えた端末が update-check の判定（Allows）に効く。大小文字は問わない。
	if !r.Allows("WIN-ENDPOINT-02") || r.Allows("old-host") {
		t.Fatalf("差し替えた端末で Allows が変わらない: %+v", r)
	}
}

func TestAgentRolloutStore_ListNewestFirst(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentRolloutStore(db.Pool())
	ctx := context.Background()
	older, newer := rolloutVersion(t, db), rolloutVersion(t, db)
	for _, v := range []string{older, newer} {
		if _, err := s.EnsureAgentRollout(ctx, v, store.RolloutCanary, nil); err != nil {
			t.Fatal(err)
		}
	}
	// 並びを決めるため、他の行より新しい時刻を明示する（CI では他の試験も行を足す）。
	future := time.Now().Add(24 * time.Hour)
	if _, err := db.Pool().Exec(ctx, `UPDATE agent_rollouts SET started_at = $2 WHERE version = $1`, older, future); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Pool().Exec(ctx, `UPDATE agent_rollouts SET started_at = $2 WHERE version = $1`, newer, future.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	got, err := s.ListAgentRollouts(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Version != newer || got[1].Version != older {
		t.Fatalf("新しい順の先頭 2 件: %+v", got)
	}
	if got[0].CanaryHosts == nil {
		t.Error("一覧の canary_hosts が nil（JSON で null になる）")
	}

	// 範囲外の limit は 20 に丸める（0 で空・巨大な値で全件、にはしない）。
	for _, limit := range []int{0, -1, 201} {
		got, err := s.ListAgentRollouts(ctx, limit)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) == 0 || len(got) > 20 || got[0].Version != newer {
			t.Errorf("limit=%d: %d 件、先頭 %q（1〜20 件で先頭は %q のはず）", limit, len(got), firstVersion(got), newer)
		}
	}
}

func firstVersion(rs []store.AgentRollout) string {
	if len(rs) == 0 {
		return ""
	}
	return rs[0].Version
}

// カナリアが覆っていない OS 系統。稼働中の全端末を見るので、CI で他の試験が
// 足した端末があっても崩れない性質だけを見る:
//
//   - 稼働中のカナリア（windows）がいれば windows は覆えている
//   - カナリアに名指しされていても、止まっている端末は覆わない
//   - カナリアの指定は大小文字を問わない
func TestAgentRolloutStore_UncoveredCanaryOSFamilies(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentRolloutStore(db.Pool())
	ctx := context.Background()

	suffix := uuidNewStr()[:8]
	winCanary, linuxOnline, linuxCanaryOffline := uuidNewStr(), uuidNewStr(), uuidNewStr()
	hostWin := "cov-rollout-win-" + suffix
	hostLinuxOff := "cov-rollout-linux-off-" + suffix
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), "DELETE FROM agents WHERE id = ANY($1::uuid[])",
			[]string{winCanary, linuxOnline, linuxCanaryOffline})
	})
	for _, a := range []struct{ id, host, os, status string }{
		{winCanary, hostWin, "windows", "online"},
		{linuxOnline, "cov-rollout-linux-" + suffix, "linux", "online"},
		{linuxCanaryOffline, hostLinuxOff, "linux", "offline"},
	} {
		if _, err := db.Pool().Exec(ctx, `
			INSERT INTO agents (id, hostname, os_type, status, enrolled_at, updated_at)
			VALUES ($1::uuid, $2, $3, $4, NOW(), NOW())`, a.id, a.host, a.os, a.status); err != nil {
			t.Fatalf("seed agent %s: %v", a.host, err)
		}
	}

	got, err := s.UncoveredCanaryOSFamilies(ctx, []string{strings.ToUpper(hostWin), hostLinuxOff})
	if err != nil {
		t.Fatal(err)
	}
	has := map[string]bool{}
	for i, os := range got {
		if has[os] {
			t.Errorf("%q が 2 回出た: %v", os, got)
		}
		if i > 0 && got[i-1] > os {
			t.Errorf("並びが安定していない: %v", got)
		}
		has[os] = true
	}
	if has["windows"] {
		t.Errorf("稼働中の windows のカナリアがいるのに windows を覆えていないと言った: %v", got)
	}
	if !has["linux"] {
		t.Errorf("linux のカナリアは止まっているのに、linux を覆えていると言った: %v", got)
	}
}
