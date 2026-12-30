package api

import (
	"reflect"
	"testing"
)

// テスト用の fixture が noncoreHandlers の全フィールドを埋めていること。
//
// **埋め忘れると、そのハンドラのルートはテストのルータに登録されません。**
// 契約テスト(TestEveryConsoleAPICallHasARoute)は実ルータを見るので、
// 実装したのに「まだ未ルート」と数えられ、台帳がそのままなので**緑のまま**
// になります —— 実装が一度も検査に掛からずに通ります。
//
// 2026-09-08 に実際に踏みました。統合一覧と NATS 統計を実装して全テストが
// 緑だったのに、未ルート件数が 1 件も減っていませんでした。**数字を見て
// いなければ気づけません。** fixture のコメントには「全フィールドを埋める」
// と書いてありましたが、それを見張るものがありませんでした。
func TestNoncoreFixtureFillsEveryHandler(t *testing.T) {
	f := noncoreFixture()
	v := reflect.ValueOf(f)
	typ := v.Type()

	var empty []string
	for i := 0; i < v.NumField(); i++ {
		field := v.Field(i)
		name := typ.Field(i).Name

		switch field.Kind() {
		case reflect.Ptr, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func:
			if field.IsNil() {
				empty = append(empty, name)
			}
		}
	}

	if len(empty) > 0 {
		t.Errorf("noncoreFixture が埋めていないハンドラがあります: %v\n"+
			"router_handlers_fixture_noncore_test.go に足してください。"+
			"**埋めないと、そのハンドラのルートは契約テストのルータに登録されず、"+
			"実装しても「未ルート」と数えられたまま緑になります。**", empty)
	}
}
