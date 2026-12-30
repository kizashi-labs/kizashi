package agentlock

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAcquireRefusesASecondAgent(t *testing.T) {
	dir := t.TempDir()

	first, err := Acquire(dir)
	if err != nil {
		t.Fatalf("1 つ目のロックが取れません: %v", err)
	}
	defer first.Release()

	if _, err := Acquire(dir); !errors.Is(err, ErrHeld) {
		t.Fatalf("2 つ目の Acquire が ErrHeld を返しません: %v", err)
	}

	// 解放したら取り直せる。**取り直せないとウォッチドッグの再起動ごとに
	// エージェントが起動できなくなる。**
	if err := first.Release(); err != nil {
		t.Fatalf("解放に失敗しました: %v", err)
	}
	second, err := Acquire(dir)
	if err != nil {
		t.Fatalf("解放後に取り直せません: %v", err)
	}
	second.Release()
}

func TestPeek(t *testing.T) {
	tests := []struct {
		name       string
		setup      func(t *testing.T, dir string)
		wantHeld   bool
		wantHolder bool
	}{
		{
			name:  "一度も走っていない",
			setup: func(t *testing.T, dir string) {},
		},
		{
			// **これが PID ファイル単体では答えられなかった問い。**
			// 残骸のファイルは「走っている」ことを意味しない。
			name: "残骸のPIDファイルだけがある",
			setup: func(t *testing.T, dir string) {
				writeRecord(t, dir, Holder{PID: 999999, Exe: "/usr/local/bin/edr-agent"})
			},
		},
		{
			name: "走っている",
			setup: func(t *testing.T, dir string) {
				h, err := Acquire(dir)
				if err != nil {
					t.Fatalf("Acquire: %v", err)
				}
				t.Cleanup(func() { h.Release() })
			},
			wantHeld:   true,
			wantHolder: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			tt.setup(t, dir)

			holder, held, err := Peek(dir)
			if err != nil {
				t.Fatalf("Peek: %v", err)
			}
			if held != tt.wantHeld {
				t.Fatalf("held=%v, 期待 %v", held, tt.wantHeld)
			}
			if (holder != nil) != tt.wantHolder {
				t.Fatalf("holder=%v, 期待あり=%v", holder, tt.wantHolder)
			}
			if tt.wantHolder && holder.PID != os.Getpid() {
				t.Fatalf("holder.PID=%d, 期待 %d", holder.PID, os.Getpid())
			}
		})
	}
}

// TestPeekDoesNotHoldTheLock は Peek が調べるためだけに掴んだロックを
// **必ず離す**ことを固定する。離し損ねると、ウォッチドッグが確認した直後に
// 起こしたエージェントが自分の親にロックを奪われて起動できない。
func TestPeekDoesNotHoldTheLock(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 3; i++ {
		if _, held, err := Peek(dir); err != nil || held {
			t.Fatalf("%d 回目の Peek: held=%v err=%v", i, held, err)
		}
	}
	h, err := Acquire(dir)
	if err != nil {
		t.Fatalf("Peek のあと Acquire できません: %v", err)
	}
	h.Release()
}

// TestPeekDoesNotCreateTheLockFile は、**問うだけの呼び出しが dataDir に
// 何も置かない**ことを固定する。
//
// Peek は監視のたびに、エージェントを一度も起こしていない端末でも呼ばれる。
// 作りに行く実装だと、答えを得るためだけにファイルが増え、置き場に書けない
// 端末では「走っていない」という答えすら返せなくなる。
func TestPeekDoesNotCreateTheLockFile(t *testing.T) {
	dir := t.TempDir()

	holder, held, err := Peek(dir)
	if err != nil || held || holder != nil {
		t.Fatalf("Peek=(%v, %v, %v)、期待は (nil, false, nil)", holder, held, err)
	}
	if _, err := os.Stat(Path(dir)); !os.IsNotExist(err) {
		t.Fatalf("問うただけでロックファイルが作られています: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("dataDir に %d 件のファイルが増えています: %v", len(entries), entries)
	}
}

// TestAcquireDoesNotLeaveAStaleRecordReadable は、**記録を書けなかったとき
// 前の世代の記録が今の保持者として読まれない**ことを固定する。
//
// Acquire は「ロックは取れたが記録が書けない」ときハンドルと error を両方
// 返し、エージェントはそれを Warn で受けて走り続ける（記録が書けないだけで
// 監視を止めるのは割に合わない）。Release はファイルも中身も消さないので、
// **何もしないと前の世代の JSON がそこに残ったままになる。** 残ると
// StopExisting が再利用されているかもしれない他人の PID を掴む。
//
// この検査が押さえているのは invalidateRecord のフォールバックである。
// Truncate を撃ち直すだけの実装にすると、他の検査は全部緑のままここだけが
// 落ちる（実測で確認済み）—— 問題になるのは Truncate 自身が失敗したときで、
// 同じ呼び出しを繰り返しても同じ理由で失敗するためだ。
func TestAcquireDoesNotLeaveAStaleRecordReadable(t *testing.T) {
	dir := t.TempDir()

	// 前の世代が残した記録。PID は既にいない（あるいは別のプロセスに
	// 再利用されている）ものとする。
	const stalePID = 999999
	writeRecord(t, dir, Holder{PID: stalePID, Exe: "/usr/local/bin/edr-agent"})

	// **Truncate だけを失敗させる。** ここが問題になる唯一の経路で、
	// 注入しないと作れない。
	swap(t, &truncateFile, func(*os.File, int64) error {
		return errors.New("切り詰められません")
	})

	h, err := Acquire(dir)
	if h == nil {
		t.Fatal("ロックは取れているのにハンドルが返っていません")
	}
	defer h.Release()
	if err == nil {
		t.Fatal("記録を書けなかったのに error が返っていません")
	}

	holder, held, _ := Peek(dir)
	if !held {
		t.Fatal("ロックを握っているのに held=false です")
	}
	if holder != nil {
		t.Fatalf("前の世代の記録 (PID %d) を今の保持者として読んでいます", holder.PID)
	}

	// 「誰か分からないので殺さない」に合流していること。ここが繋がって
	// いないと、上でロックが空でも意味が無い。
	swap(t, &imageFn, func(int) (string, error) { return "", ErrImageUnavailable })
	swap(t, &terminateFn, func(pid int) error {
		t.Fatalf("読めない記録なのに PID %d を止めにいきました", pid)
		return nil
	})
	swap(t, &killFn, func(pid int) error {
		t.Fatalf("読めない記録なのに PID %d を強制終了しにいきました", pid)
		return nil
	})

	out, err := StopExisting(dir, 200*time.Millisecond)
	if err != nil {
		t.Fatalf("StopExisting: %v", err)
	}
	if out.Action != ActionRefused {
		t.Fatalf("Action=%q, 期待 %q", out.Action, ActionRefused)
	}
}

func TestStopExisting(t *testing.T) {
	tests := []struct {
		name       string
		hold       bool
		corrupt    bool
		image      func(int) (string, error)
		terminate  func(*Handle) func(int) error
		wantAction Action
		wantForced bool
	}{
		{
			name:       "走っていなければ何もしない",
			wantAction: ActionNone,
		},
		{
			name:       "促しで止まる",
			hold:       true,
			wantAction: ActionStopped,
		},
		{
			// 実体パスが引けない OS / 権限でも止める。**引けないことは
			// 「別物である」証拠ではない。**
			name:       "実体パスが引けなくても止める",
			hold:       true,
			image:      func(int) (string, error) { return "", ErrImageUnavailable },
			wantAction: ActionStopped,
		},
		{
			// PID が再利用されて無関係なプロセスに乗っていた場合。
			// **確かめられたうえで食い違ったときだけ手を引く。**
			name:       "実体が食い違ったら殺さない",
			hold:       true,
			image:      func(int) (string, error) { return "/usr/bin/sshd", nil },
			wantAction: ActionRefused,
		},
		{
			name:       "保持者の記録が読めなければ殺さない",
			hold:       true,
			corrupt:    true,
			wantAction: ActionRefused,
		},
		{
			name: "促しで死ななければ強制終了する",
			hold: true,
			terminate: func(h *Handle) func(int) error {
				return func(int) error { return nil } // 促しても何も起きない
			},
			wantAction: ActionStopped,
			wantForced: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()

			var held *Handle
			if tt.hold {
				h, err := Acquire(dir)
				if err != nil {
					t.Fatalf("Acquire: %v", err)
				}
				held = h
				defer h.Release()
			}
			if tt.corrupt {
				if err := os.WriteFile(Path(dir), []byte("{not json"), 0o644); err != nil {
					t.Fatalf("記録の破壊に失敗: %v", err)
				}
			}

			// 実プロセスを殺さずに「死んだ」状態へ持っていく。ロックの解放こそが
			// 死の証明なので、解放させれば判断は製品の経路をそのまま通る。
			release := func(int) error {
				if held != nil {
					return held.Release()
				}
				return nil
			}
			swap(t, &terminateFn, release)
			swap(t, &killFn, release)
			if tt.terminate != nil {
				swap(t, &terminateFn, tt.terminate(held))
			}
			if tt.image != nil {
				swap(t, &imageFn, tt.image)
			} else {
				self, _ := os.Executable()
				swap(t, &imageFn, func(int) (string, error) { return self, nil })
			}

			out, err := StopExisting(dir, 300*time.Millisecond)
			if err != nil {
				t.Fatalf("StopExisting: %v (%s)", err, out.Reason)
			}
			if out.Action != tt.wantAction {
				t.Fatalf("Action=%q, 期待 %q (reason=%s)", out.Action, tt.wantAction, out.Reason)
			}
			if out.Forced != tt.wantForced {
				t.Fatalf("Forced=%v, 期待 %v", out.Forced, tt.wantForced)
			}
			if tt.wantAction == ActionRefused && out.Reason == "" {
				t.Fatal("見送ったのに理由が空です。ログだけでは何も分かりません")
			}
			if tt.wantAction == ActionStopped {
				if _, stillHeld, _ := Peek(dir); stillHeld {
					t.Fatal("停止したと報告しましたがロックが握られたままです")
				}
			}
		})
	}
}

func TestSameImage(t *testing.T) {
	tests := []struct {
		name             string
		recorded, actual string
		want             bool
	}{
		{"同じパス", "/usr/local/bin/edr-agent", "/usr/local/bin/edr-agent", true},
		// **自己更新の直後は必ずこうなる。** ここを一致と見なさないと、
		// 更新したエージェントの孤児を二度と片付けられない。
		{"入れ替え済み", "/usr/local/bin/edr-agent", "/usr/local/bin/edr-agent (deleted)", true},
		{"置き場が変わった", "/usr/local/bin/edr-agent", "/opt/edr/edr-agent", true},
		{"別物", "/usr/local/bin/edr-agent", "/usr/bin/sshd", false},
		{"記録が空", "", "/usr/local/bin/edr-agent", false},
		{"実際が空", "/usr/local/bin/edr-agent", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := SameImage(tt.recorded, tt.actual); got != tt.want {
				t.Fatalf("SameImage(%q, %q)=%v, 期待 %v", tt.recorded, tt.actual, got, tt.want)
			}
		})
	}
}

func TestPathUsesDataDir(t *testing.T) {
	// ウォッチドッグとエージェントが引数無しで一致させられることが要点。
	if got, want := Path("/etc/edr"), filepath.Join("/etc/edr", LockFileName); got != want {
		t.Fatalf("Path=%q, 期待 %q", got, want)
	}
}

func writeRecord(t *testing.T, dir string, rec Holder) {
	t.Helper()
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(Path(dir), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func swap[T any](t *testing.T, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}
