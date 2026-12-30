package ingestion

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/edr-platform/server/internal/rollback"
)

type fakeExecer struct {
	sqls []string
	args [][]any
	err  error
	tag  pgconn.CommandTag
}

func (f *fakeExecer) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	f.sqls = append(f.sqls, sql)
	f.args = append(f.args, args)
	return f.tag, f.err
}

// 台帳を閉じる UPDATE が、**ACK の command_id だけ**を鍵にすること。
func TestTheJournalIsClosedByTheAcknowledgedCommand(t *testing.T) {
	db := &fakeExecer{tag: pgconn.NewCommandTag("UPDATE 1")}
	markRollbackReverted(context.Background(), db, "ra-7")

	if len(db.sqls) != 1 {
		t.Fatalf("UPDATE が 1 回ではありません: %d", len(db.sqls))
	}
	sql := db.sqls[0]
	for _, want := range []string{
		"remediation_journal", "reverted = TRUE", "response_actions",
		rollback.DetailIncidentID, rollback.DetailPath,
	} {
		if !strings.Contains(sql, want) {
			t.Fatalf("UPDATE に %q がありません。**台帳が閉じられないか、関係ない行まで閉じます**: %s", want, sql)
		}
	}
	// ロールバック以外の ACK で閉じないこと。
	if !strings.Contains(sql, rollback.DetailIncidentID+"' IS NOT NULL") {
		t.Fatalf("ロールバック以外の行を除外していません。**隔離やスキャンの ACK でも台帳を触ります**: %s", sql)
	}
	// **絞りが広がっていないこと。** 部分一致だけ見ていると
	// `IS NOT NULL OR TRUE` のような書き足しを見逃す（実際に見逃した）。
	// この WHERE は純粋な AND の連なりでなければならない —— OR が 1 つでも
	// 入れば、関係ない ACK で別のインシデントの台帳が閉じる。
	if strings.Contains(strings.ToUpper(sql), " OR ") {
		t.Fatalf("WHERE に OR があります。**関係ない ACK で別のインシデントの台帳が閉じます**: %s", sql)
	}
	if strings.Count(sql, "$") != 1 {
		t.Fatalf("引数は command_id の 1 つだけであるべきです: %s", sql)
	}
	if len(db.args[0]) != 1 || db.args[0][0] != "ra-7" {
		t.Fatalf("command_id を渡していません: %+v", db.args[0])
	}
}

// command_id が空なら何もしないこと（全行を閉じにいかない）。
func TestAnEmptyCommandIDClosesNothing(t *testing.T) {
	db := &fakeExecer{}
	markRollbackReverted(context.Background(), db, "")
	if len(db.sqls) != 0 {
		t.Fatalf("**command_id が空のまま UPDATE を投げました**: %v", db.sqls)
	}
}

// DB が落ちても落ちないこと（実機の操作は成功している）。
func TestAFailedJournalUpdateDoesNotPanic(t *testing.T) {
	markRollbackReverted(context.Background(), &fakeExecer{err: errors.New("db down")}, "ra-1")
	markRollbackReverted(context.Background(), nil, "ra-1")
}

// **success の ACK でだけ台帳を閉じること。**
//
// failure や timeout でも呼ぶと、失敗した操作が「復元済み」になります。
// 上の 3 本は関数の中身しか見ていないので、呼び出し側がこの条件を外しても
// 緑のままです。
func TestTheJournalIsClosedOnlyForSuccessfulAcks(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "handler.go", nil, 0)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	var guarded, anywhere bool
	ast.Inspect(f, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "markRollbackReverted" {
				anywhere = true
			}
		}
		ifs, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		cond, ok := ifs.Cond.(*ast.BinaryExpr)
		if !ok || cond.Op != token.EQL {
			return true
		}
		lit, ok := cond.Y.(*ast.BasicLit)
		if !ok || lit.Value != `"success"` {
			return true
		}
		ast.Inspect(ifs.Body, func(k ast.Node) bool {
			if call, ok := k.(*ast.CallExpr); ok {
				if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "markRollbackReverted" {
					guarded = true
				}
			}
			return true
		})
		return true
	})
	if !anywhere {
		t.Fatal("**applyCommandAcks が markRollbackReverted を呼んでいません。** " +
			"台帳は永久に「未復元」のままになります（送出は成功するので外からは正常に見えます）")
	}
	if !guarded {
		t.Fatal(`**status == "success" の外で台帳を閉じています。** 失敗した操作が「復元済み」になります`)
	}
}
