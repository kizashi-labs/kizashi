package config

import (
	"reflect"
	"testing"
)

// ★★「入っていない」と「このサーバは知らない」を分けること。
//
// `enabled_modules` は入っているものしか運べない。欠けている名前を「切れ」と
// 読むと、**古いサーバが新しい端末のセンサーを黙って止める**。
// `Managed`（面倒を見ると言われた名前）に出てこない切り替えは触らない。
func TestAToggleTheServerDoesNotManageIsLeftAlone(t *testing.T) {
	m := &Manager{current: &Config{}}
	m.current.Collection = CollectionConfig{
		ProcessMonitoring:  true,
		FileMonitoring:     true,
		RegistryMonitoring: true,
		NetworkMonitoring:  true,
		DNSMonitoring:      true,
	}

	// 古いサーバの形: Managed が空で、network だけが入っている。
	m.ApplyPolicyModules(PolicyModules{PolicyID: "p-old", Network: true, DNS: false})

	got := m.Get()
	if !got.Collection.NetworkMonitoring {
		t.Error("指示された network が入っていません")
	}
	if got.Collection.DNSMonitoring {
		t.Error("指示どおり dns が切れていません")
	}
	// ★ ここが肝心。名前が出てこない 3 つは**そのまま**。
	if !got.Collection.ProcessMonitoring || !got.Collection.FileMonitoring || !got.Collection.RegistryMonitoring {
		t.Error("サーバが面倒を見ていない切り替えまで切れました。" +
			"**古いサーバが新しい端末のセンサーを止める形です**")
	}
}

// 面倒を見ると言われた切り替えは、入っていなければ切れること。
func TestAManagedToggleThatIsAbsentIsTurnedOff(t *testing.T) {
	m := &Manager{current: &Config{}}
	m.current.Collection = CollectionConfig{
		ProcessMonitoring:  true,
		FileMonitoring:     true,
		RegistryMonitoring: true,
	}

	m.ApplyPolicyModules(PolicyModules{
		PolicyID: "p-new",
		Managed:  []string{"process", "file", "registry"},
		Enabled:  []string{"process"}, // file と registry は入っていない
	})

	got := m.Get()
	if !got.Collection.ProcessMonitoring {
		t.Error("入っている process が切れました")
	}
	if got.Collection.FileMonitoring || got.Collection.RegistryMonitoring {
		t.Error("面倒を見ると言われて入っていないものが切れていません")
	}
}

// ★ 古い控え（順 34〜。`managed` / `enabled` の無いもの）を読んでも、
// network / dns の指示として効くこと。**更新した瞬間に挙動が変わらない。**
func TestAnOldSavedPolicyStillMeansNetworkAndDNS(t *testing.T) {
	old := PolicyModules{PolicyID: "p-34", Network: false, DNS: true}
	want := map[string]bool{"network": false, "dns": true}
	if got := old.Toggles(); !reflect.DeepEqual(got, want) {
		t.Errorf("Toggles() = %v, want %v", got, want)
	}
	// 名前が入っていれば、そちらが使われる。
	newer := PolicyModules{
		PolicyID: "p-43",
		Network:  true, // ★ 古い欄は無視されること（名前の一覧が正）
		Managed:  []string{"network", "process"},
		Enabled:  []string{"process"},
	}
	want = map[string]bool{"network": false, "process": true}
	if got := newer.Toggles(); !reflect.DeepEqual(got, want) {
		t.Errorf("Toggles() = %v, want %v（名前の一覧が古い欄より優先されること）", got, want)
	}
}

// 控えが名前の一覧ごと往復すること（再起動をまたぐ経路）。
func TestTheNamesSurviveTheSaveAndLoad(t *testing.T) {
	dir := t.TempDir()
	want := PolicyModules{
		PolicyID:   "p-43",
		Network:    true,
		DNS:        true,
		Managed:    []string{"network", "dns", "process", "file", "registry"},
		Enabled:    []string{"network", "dns", "process"},
		MemLimitMB: 256,
	}
	if err := SavePolicyModules(dir, want); err != nil {
		t.Fatalf("控え: %v", err)
	}
	got, ok := LoadPolicyModules(dir)
	if !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("読み戻し = %+v (ok=%v), want %+v", got, ok, want)
	}
	// ★ 読み戻した指示で、面倒を見る 5 つが揃って効くこと。
	m := &Manager{current: &Config{}}
	m.ApplyPolicyModules(got)
	c := m.Get().Collection
	if !c.NetworkMonitoring || !c.DNSMonitoring || !c.ProcessMonitoring {
		t.Error("入っているはずの 3 つが入っていません")
	}
	if c.FileMonitoring || c.RegistryMonitoring {
		t.Error("入っていないはずの 2 つが入っています")
	}
}
