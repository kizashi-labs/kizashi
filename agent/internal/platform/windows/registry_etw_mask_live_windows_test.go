//go:build windows

package windows

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/collector"
	"golang.org/x/sys/windows/registry"
)

// 購読を registryMatchAnyKeyword（CreateKey / OpenKey / SetValueKey /
// DeleteValueKey）に絞っても、**持続化キーの作成・書き込み・削除が届く**こと。
//
// マスクを絞ったのは読み取り側のイベントを捨てるため（registryMatchAnyKeyword
// の注記）。絞りすぎると、検知に要るイベントまで**黙って**来なくなる —— 届いた
// 件数は減るのが正しいので、件数を見ていても気づけない。だから中身で確かめる。
//
// 実際に ETW を張って HKCU の App Paths（sensitiveRegFragments に入っている）に
// 使い捨てのキーを作り、値を書いて消す。作ったものは defer で消す。
//
// CI の windows ランナー（管理者）では必ず走る。手元では EDR_ETW_LIVE=1 の
// ときだけ走る（開発者の箱のレジストリへ黙って書かないため）。CI で張れない
// ときは skip ではなく失敗にする（wmi_etw_live_windows_test.go と同じ理由）。
func TestRegistryCollectorNarrowMaskStillDeliversPersistenceWrites(t *testing.T) {
	onCI := os.Getenv("GITHUB_ACTIONS") == "true"
	if !onCI && os.Getenv("EDR_ETW_LIVE") != "1" {
		t.Skip("live ETW check: runs on the CI windows runner, or locally with EDR_ETW_LIVE=1 as administrator")
	}
	t.Setenv("EDR_AGENT_ETW", "1")

	out := make(chan collector.RegistryEvent, 4096)
	c := NewETWRegistryCollector()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := c.Start(ctx, out); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer c.teardownETW()
	if c.etwSession == nil {
		t.Fatal("ETW のレジストリ購読が張れていません（管理者で実行していますか）")
	}
	time.Sleep(2 * time.Second) // 購読が流れ始めるまで

	name := fmt.Sprintf("edr-etw-mask-test-%d.exe", os.Getpid())
	sub := `Software\Microsoft\Windows\CurrentVersion\App Paths\` + name
	k, _, err := registry.CreateKey(registry.CURRENT_USER, sub, registry.ALL_ACCESS)
	if err != nil {
		t.Fatalf("テスト用のキーを作れません: %v", err)
	}
	defer func() { _ = registry.DeleteKey(registry.CURRENT_USER, sub) }()
	if err := k.SetStringValue("Path", `C:\edr-etw-mask-test`); err != nil {
		t.Fatalf("値を書けません: %v", err)
	}
	if err := k.DeleteValue("Path"); err != nil {
		t.Fatalf("値を消せません: %v", err)
	}
	k.Close()

	want := map[string]bool{"create": false, "modify": false, "delete": false}
	deadline := time.After(15 * time.Second)
	for !(want["create"] && want["modify"] && want["delete"]) {
		select {
		case ev := <-out:
			if !strings.Contains(strings.ToLower(ev.KeyPath), strings.ToLower(name)) {
				continue
			}
			switch ev.Action {
			case "create":
				want["create"] = true
			case "modify", "delete":
				if ev.ValueName == "Path" {
					want[ev.Action] = true
				}
			}
		case <-deadline:
			t.Fatalf("マスク 0x%x で届かなかった操作があります: %v。"+
				"**絞りすぎると検知に要るイベントが黙って消える**", registryMatchAnyKeyword, want)
		}
	}
}

// 購読マスクの中身を固定する（ETW を張らずに走る）。必要な 4 つを含み、
// 読み取り側を含まないこと。値は `logman query providers
// Microsoft-Windows-Kernel-Registry` の一覧と同じ。
func TestRegistryMatchAnyKeywordExcludesReadSideOperations(t *testing.T) {
	need := map[string]uint64{"SetValueKey": 0x100, "DeleteValueKey": 0x200, "CreateKey": 0x1000, "OpenKey": 0x2000}
	for n, b := range need {
		if registryMatchAnyKeyword&b == 0 {
			t.Errorf("%s (0x%x) が購読から落ちています。**検知に要るイベントが黙って来なくなる**", n, b)
		}
	}
	reads := map[string]uint64{
		"CloseKey": 0x1, "QuerySecurityKey": 0x2, "EnumerateValueKey": 0x10,
		"QueryMultipleValueKey": 0x20, "QueryValueKey": 0x400, "EnumerateKey": 0x800, "QueryKey": 0x8000,
	}
	for n, b := range reads {
		if registryMatchAnyKeyword&b != 0 {
			t.Errorf("読み取り側の %s (0x%x) を購読しています。捨てるだけのイベントを全部デコードし、"+
				"Inspector の棚卸しのような読み取りの波で EventsLost が出る", n, b)
		}
	}
}
