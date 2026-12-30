package store

import (
	"strings"
	"testing"
)

// 検索パレットの `?search=` が条件になること（以前は読まれず、どの語でも
// 新しい順の先頭を返していた。見直し B2）。値は SQL に埋めずプレースホルダで渡す。
func TestIncidentListWhereSearchIsAPlaceholder(t *testing.T) {
	where, args := incidentListWhere("open", "ransom'; DROP")
	if !strings.Contains(where, "i.title ILIKE $2 OR i.description ILIKE $2") {
		t.Errorf("検索の条件がありません（または番号がずれています）: %s", where)
	}
	if strings.Contains(where, "ransom") {
		t.Errorf("検索語を SQL に埋めています: %s", where)
	}
	if len(args) != 2 || args[0] != "open" || args[1] != "%ransom'; DROP%" {
		t.Errorf("args = %#v", args)
	}
	if w, a := incidentListWhere("", ""); strings.Contains(w, "ILIKE") || len(a) != 0 {
		t.Errorf("空の検索で絞っています: %s %v", w, a)
	}
}
