package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// ★★この束は、旧 `ApplyRemote` の試験を置き換えたものである。
//
// 旧い形は「コレクション設定のブロックを丸ごと上書きする」ので、呼び手が
// サーバの送らない項目を**その時読んでいた設定ファイルの値で埋める**必要が
// あった。試験はその危険を「見えるように固定する」ものだった ——
// つまり**作法で守っていた**。
//
// 覚えて再適用する必要が出た時点で、その作法では足りなくなった:
// 古い値を新しいファイルの上に書き戻し、**誰も編集していないファイルから
// センサーが切れる**。だから型をサーバが実際に送る分だけに狭めた。
// 守っていた性質（network/dns だけの指示で他が切れない）は、
// **構造的に成り立つ**ようになったので、ここではそれを確かめる。

func TestAPolicyNamingOnlyTheTwoTogglesLeavesEverythingElseAlone(t *testing.T) {
	m := &Manager{current: &Config{}}
	m.current.Collection = CollectionConfig{
		ProcessMonitoring:    true,
		FileMonitoring:       true,
		MonitoredPaths:       []string{"/etc", "/home"},
		ExcludedPaths:        []string{"/var/lib/docker"},
		EventBatchIntervalMS: 500,
		MaxEventsPerSecond:   1000,
		AuthMonitoring:       true,
	}

	// 呼び手は 2 つしか渡さない。旧い形ではこれで他が全部消えていた。
	m.ApplyPolicyModules(PolicyModules{PolicyID: "p-1", Network: true, DNS: true})

	got := m.Get()
	if !got.Collection.ProcessMonitoring || !got.Collection.FileMonitoring {
		t.Error("network/dns だけの指示で process/file 監視が切れています")
	}
	if len(got.Collection.MonitoredPaths) != 2 || len(got.Collection.ExcludedPaths) != 1 {
		t.Error("パス一覧がポリシーの適用で消えています")
	}
	if got.Collection.EventBatchIntervalMS != 500 || got.Collection.MaxEventsPerSecond != 1000 {
		t.Error("バッチ間隔・毎秒上限がポリシーの適用で消えています")
	}
	if !got.Collection.AuthMonitoring {
		t.Error("認証監視がポリシーの適用で消えています")
	}
	if !got.Collection.NetworkMonitoring || !got.Collection.DNSMonitoring {
		t.Error("指示された 2 つが入っていません")
	}
}

// 指示どおり「切る」も効くこと（既定が true のファイルでも false にできる）。
func TestAPolicyCanTurnTheTogglesOff(t *testing.T) {
	m := &Manager{current: &Config{}}
	m.current.Collection = CollectionConfig{NetworkMonitoring: true, DNSMonitoring: true}

	m.ApplyPolicyModules(PolicyModules{PolicyID: "p-1", Network: false, DNS: false})

	got := m.Get()
	if got.Collection.NetworkMonitoring || got.Collection.DNSMonitoring {
		t.Error("ポリシーで切れていません")
	}
}

// 版が上がること（監視側がこれで作り直しを判断する）。
func TestApplyingAPolicyBumpsTheVersion(t *testing.T) {
	m := &Manager{current: &Config{}}
	before := m.Version()
	m.ApplyPolicyModules(PolicyModules{PolicyID: "p-1", Network: true})
	if m.Version() <= before {
		t.Errorf("版が上がっていません: %d → %d", before, m.Version())
	}
}

// ★★これが順 34 の本体。**再読み込みでポリシーが消えないこと。**
//
// `Load()` は `m.current` をファイルから作り直すので、以前は読み直すたびに
// 割り当てられたポリシーが捨てられた。しかも `Load()` は 4 か所から呼ばれる
// —— 起動・登録後・**サーバの `reload_config` コマンド**・設定ファイルの
// mtime 監視。つまり**サーバが押したポリシーを、サーバ自身の指示で捨てられた**。
func TestAPolicySurvivesAConfigReload(t *testing.T) {
	dir := t.TempDir()
	path := writeTOML(t, dir, minimalValidTOML)
	m := NewManager(path)
	if err := m.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}

	// ★**既定と逆の向きで測る。** `minimalValidTOML` に [collection] が無いので
	// 既定（network=true, dns=true）が効く。ポリシーで true を入れて true を
	// 確かめる試験は、**再適用が無くても既定が同じ答えを出すので通ってしまう**
	// —— 最初に書いた形がそれで、変異（Load から再適用を外す）が生き残った。
	// off を入れて off のままであることだけが、再適用を測れる。
	if got := m.Get(); !got.Collection.NetworkMonitoring || !got.Collection.DNSMonitoring {
		t.Fatalf("前提: ファイルの既定は network/dns ともに on のはず（%v/%v）",
			got.Collection.NetworkMonitoring, got.Collection.DNSMonitoring)
	}
	m.ApplyPolicyModules(PolicyModules{PolicyID: "p-42", Network: false, DNS: false})
	if got := m.Get(); got.Collection.NetworkMonitoring || got.Collection.DNSMonitoring {
		t.Fatal("適用の直後に切れていません")
	}

	// 設定ファイルを読み直す（reload_config / WatchFile / 登録後と同じ経路）
	if err := m.Load(); err != nil {
		t.Fatalf("2 回目の Load: %v", err)
	}

	got := m.Get()
	if got.Collection.NetworkMonitoring || got.Collection.DNSMonitoring {
		t.Errorf("再読み込みでポリシーが消えました: network=%v dns=%v / "+
			"画面は「off」と言い、端末は集め続ける状態になります",
			got.Collection.NetworkMonitoring, got.Collection.DNSMonitoring)
	}
	if p, ok := m.PolicyModules(); !ok || p.PolicyID != "p-42" {
		t.Errorf("覚えているポリシー = %+v (ok=%v), want p-42", p, ok)
	}
}

// ★再読み込みは、ポリシーが触らない項目については**ファイルの新しい値**を
// 採ること。覚えているのが「サーバが送った分」だけなので成り立つ ——
// 合成後を覚えていたら、ここで古い値が復活する。
func TestAReloadStillPicksUpTheFilesOtherChanges(t *testing.T) {
	dir := t.TempDir()
	path := writeTOML(t, dir, minimalValidTOML)
	m := NewManager(path)
	if err := m.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	// ★ここも既定と逆の向き（既定は network/dns ともに on）。
	m.ApplyPolicyModules(PolicyModules{PolicyID: "p-1", Network: false, DNS: false})

	// ファイル側で別の項目を変える
	body := minimalValidTOML + "\n[collection]\nprocess_monitoring = true\nevent_batch_interval_ms = 1234\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.Load(); err != nil {
		t.Fatalf("2 回目の Load: %v", err)
	}

	got := m.Get()
	if got.Collection.EventBatchIntervalMS != 1234 {
		t.Errorf("EventBatchIntervalMS = %d, want 1234（ファイルの新しい値）",
			got.Collection.EventBatchIntervalMS)
	}
	if !got.Collection.ProcessMonitoring {
		t.Error("ファイルで有効にした process 監視が、古いポリシーで上書きされています")
	}
	if got.Collection.NetworkMonitoring || got.Collection.DNSMonitoring {
		t.Error("ポリシーの 2 つ（off）は残ること")
	}
}

// 何も適用していなければ、`Load()` はファイルのまま（余計なことをしない）。
func TestWithoutAPolicyTheFileStands(t *testing.T) {
	dir := t.TempDir()
	path := writeTOML(t, dir, minimalValidTOML+"\n[collection]\nnetwork_monitoring = true\n")
	m := NewManager(path)
	if err := m.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !m.Get().Collection.NetworkMonitoring {
		t.Error("ポリシーが無いのにファイルの値が変わっています")
	}
	if _, ok := m.PolicyModules(); ok {
		t.Error("適用していないポリシーが在ることになっています")
	}
}

// ─── 控え（再起動をまたぐ） ──────────────────────────────

// ★★再起動をまたいで残ること。updater は版を当てるたびに agent を再起動し、
// 検証端末は 2026-11-20 の 1 日で 3 回再起動している。
func TestASavedPolicyComesBackAfterARestart(t *testing.T) {
	dataDir := t.TempDir()

	if _, ok := LoadPolicyModules(dataDir); ok {
		t.Fatal("まだ控えていないので、見つからないこと")
	}
	want := PolicyModules{PolicyID: "p-42", Network: true, DNS: false, MemLimitMB: 256}
	if err := SavePolicyModules(dataDir, want); err != nil {
		t.Fatalf("控え: %v", err)
	}

	got, ok := LoadPolicyModules(dataDir)
	// ★ 名前の一覧を持つようになったので reflect.DeepEqual で見る
	// （struct の中に []string が入ると `!=` では比べられない）。
	if !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("読み戻し = %+v (ok=%v), want %+v", got, ok, want)
	}

	// 再起動の形: 新しい Manager に控えを適用する
	dir := t.TempDir()
	m := NewManager(writeTOML(t, dir, minimalValidTOML))
	if err := m.Load(); err != nil {
		t.Fatal(err)
	}
	m.ApplyPolicyModules(got)
	if cfg := m.Get(); !cfg.Collection.NetworkMonitoring || cfg.Collection.DNSMonitoring {
		t.Errorf("network/dns = %v/%v, want true/false",
			cfg.Collection.NetworkMonitoring, cfg.Collection.DNSMonitoring)
	}
}

// ★★壊れた控えで**両方の監視が切れてはいけない。**
//
// 読めなかったときに zero 値を「見つかった」として返すと、それは
// `{Network:false, DNS:false}` —— **ファイルが壊れただけで 2 つのセンサーが
// 黙る**。「読めなかった」と「off と言われた」は別のことで、ここでは
// その差がセンサーの生死である。
func TestACorruptSavedPolicyLeavesTheFileAlone(t *testing.T) {
	for _, body := range []string{
		"", "   \n", "{", "null", "[]", `{"network":true}`, // policy_id が無い
		`{"policy_id":"","network":true}`,
	} {
		dataDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dataDir, policyFile), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, ok := LoadPolicyModules(dataDir); ok {
			t.Errorf("中身 %q を %+v として受け入れました。設定ファイルのままにすること", body, got)
		}
	}
}

// 控えは誰でも書ける場所に置かないこと（書ければ起動時の設定を変えられる）。
func TestTheSavedPolicyIsNotWorldWritable(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("Windows では Unix の許可ビットを測れません")
	}
	dataDir := t.TempDir()
	if err := SavePolicyModules(dataDir, PolicyModules{PolicyID: "p-1"}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dataDir, policyFile))
	if err != nil {
		t.Fatal(err)
	}
	if mode := fi.Mode().Perm(); mode&0o177 != 0 {
		t.Errorf("mode = %04o, want 0600 以下", mode)
	}
}
