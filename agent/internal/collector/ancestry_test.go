package collector

import (
	"strings"
	"sync"
	"testing"
)

// chain は「エージェントが観測した系統」を仕込むための小道具。
// 生成順に Observe するので、実機で親が先に生まれるのと同じ形になる。
func observeChain(r *ParentResolver, links []struct {
	pid, ppid uint32
	image     string
}) {
	for _, l := range links {
		r.Observe(l.pid, l.ppid, pathBase(l.image), l.image)
	}
}

func pathBase(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// TestAncestryNamesTheChainAboveTheParent は、**深さ 1 の親では区別できない
// 誤検知**を落とすための材料が実際に載ることを確かめる。
//
// 2026-09-08 に検証環境で実測した形をそのまま使う。AWS SSM Patch Manager
// (AWS-RunPatchBaseline) が毎日インスタンスロールを取りに行っており、
// IMDS 認証情報アクセスの検知が 1 日 1 件の誤検知を出していた:
//
//	ssm-document-wo → sh -c .../PatchLinux/_script.sh
//	  → python3 -u ./main_entrance_cross_account.py
//	    → sh -c curl .../latest/meta-data/iam/security-credentials
//	      → curl                                   ← 検知が見ているのはここ
//
// **curl の親は sh、その親が python3 で、SSM が見えるのは 3 段上。**
// ParentImage だけでは攻撃者の curl と区別する材料がどこにも無かった。
func TestAncestryNamesTheChainAboveTheParent(t *testing.T) {
	r := NewParentResolver()
	const ssm = "/var/lib/amazon/ssm/i-0123456789abcdef0/document/orchestration/247a53e9/PatchLinux/_script.sh"

	observeChain(r, []struct {
		pid, ppid uint32
		image     string
	}{
		{100, 1, "/usr/bin/amazon-ssm-agent"},
		{101, 100, "/usr/bin/ssm-document-worker"},
		{102, 101, ssm},
		{103, 102, "/usr/bin/python3"},
		{104, 103, "/bin/sh"},
	})

	evt := &ProcessEvent{PID: 105, PPID: 104, ProcessName: "curl", ImagePath: "/usr/bin/curl"}
	r.Fill(evt)

	if evt.ParentImage != "/bin/sh" {
		t.Fatalf("親が取れていません: %q", evt.ParentImage)
	}
	// 先頭は親。以降が上流。
	want := []string{
		"/bin/sh",
		"/usr/bin/python3",
		ssm,
		"/usr/bin/ssm-document-worker",
		"/usr/bin/amazon-ssm-agent",
	}
	if len(evt.AncestorImages) != len(want) {
		t.Fatalf("系統の件数が %d 件 (期待 %d): %v", len(evt.AncestorImages), len(want), evt.AncestorImages)
	}
	for i := range want {
		if evt.AncestorImages[i] != want[i] {
			t.Errorf("系統 %d 段目が %q (期待 %q)", i, evt.AncestorImages[i], want[i])
		}
	}

	// **これが本題**: 3 段上の SSM が、深さ 1 の親からは見えないのに系統からは見える。
	joined := strings.Join(evt.AncestorImages, " ")
	if !strings.Contains(joined, "/var/lib/amazon/ssm/") {
		t.Error("SSM の系統が載っていません。ルール側で除外する材料が無いままです")
	}
	if strings.Contains(evt.ParentImage, "/var/lib/amazon/ssm/") {
		t.Error("親そのものが SSM になっています。この検査の前提 (3 段上) が崩れています")
	}
}

// pid 1 は含めない。どの系統も最後は init/systemd に行き着くので、
// 区別の役に立たないうえ、イベントの文字数だけ増える。
func TestAncestryStopsBeforeInit(t *testing.T) {
	r := NewParentResolver()
	r.Observe(2, 1, "bash", "/bin/bash")
	r.Observe(1, 0, "systemd", "/usr/lib/systemd/systemd")

	evt := &ProcessEvent{PID: 3, PPID: 2, ProcessName: "sh", ImagePath: "/bin/sh"}
	r.Fill(evt)

	for _, a := range evt.AncestorImages {
		if strings.Contains(a, "systemd") {
			t.Errorf("pid 1 を系統に含めています: %v", evt.AncestorImages)
		}
	}
	if len(evt.AncestorImages) != 1 || evt.AncestorImages[0] != "/bin/bash" {
		t.Errorf("系統が %v (期待 [/bin/bash])", evt.AncestorImages)
	}
}

// 上限で切る。切らないと 1 イベントの文字数が系統の深さだけ伸びる。
func TestAncestryIsBounded(t *testing.T) {
	r := NewParentResolver()
	// 50 段の系統を作る (pid 2..51、親は 1 つ下)。
	for pid := uint32(2); pid <= 51; pid++ {
		r.Observe(pid, pid-1, "p", "/p")
	}
	evt := &ProcessEvent{PID: 52, PPID: 51, ProcessName: "leaf", ImagePath: "/leaf"}
	r.Fill(evt)

	if len(evt.AncestorImages) != maxAncestry {
		t.Errorf("系統が %d 件。上限 %d で切れていません", len(evt.AncestorImages), maxAncestry)
	}
}

// 壊れた ppid や pid の使い回しで輪ができても回り続けないこと。
// **上限があるので止まる、ではなく、輪を見つけて止める** —— 上限まで
// 同じ名前を並べたら、それは系統ではない。
func TestAncestryDoesNotLoop(t *testing.T) {
	r := NewParentResolver()
	r.Observe(10, 11, "a", "/a")
	r.Observe(11, 10, "b", "/b") // 相互に親を名乗る

	evt := &ProcessEvent{PID: 12, PPID: 10, ProcessName: "c", ImagePath: "/c"}
	done := make(chan struct{})
	go func() {
		r.Fill(evt)
		close(done)
	}()
	<-done // 戻ってこなければテストがタイムアウトする

	if len(evt.AncestorImages) != 2 {
		t.Errorf("輪を辿って %d 件になりました: %v", len(evt.AncestorImages), evt.AncestorImages)
	}
}

// 名前が引けない段で止める。推測して埋めない。
func TestAncestryStopsWhereItCannotName(t *testing.T) {
	r := NewParentResolver()
	// 親は観測済み。その上は観測しておらず、OS 参照も失敗する。
	// **pid は実在しない値を選ぶこと** —— 小さい数字は実機に存在しうるので、
	// OS 参照が成功してしまい「引けない段」を作れない (検査が OS 依存になる)。
	const unknown = uint32(0xFFFFFFF0)
	r.Observe(901, unknown, "sh", "/bin/sh")

	evt := &ProcessEvent{PID: 902, PPID: 901, ProcessName: "curl", ImagePath: "/usr/bin/curl"}
	r.Fill(evt)

	if len(evt.AncestorImages) == 0 {
		t.Fatal("親すら系統に入っていません")
	}
	if got := evt.AncestorImages[0]; got != "/bin/sh" {
		t.Errorf("系統の先頭が %q (期待 /bin/sh)", got)
	}
	for _, a := range evt.AncestorImages {
		if a == "" {
			t.Errorf("空の段を埋めています: %v", evt.AncestorImages)
		}
	}
}

// コレクタが既に系統を持っていれば上書きしない (ParentImage と同じ扱い)。
func TestCollectorSuppliedAncestryIsNotOverwritten(t *testing.T) {
	r := NewParentResolver()
	r.Observe(600, 1, "wrong", "/wrong")

	evt := &ProcessEvent{
		PID: 601, PPID: 600, ProcessName: "sh", ImagePath: "/bin/sh",
		AncestorImages: []string{"/from/kernel"},
	}
	r.Fill(evt)

	if len(evt.AncestorImages) != 1 || evt.AncestorImages[0] != "/from/kernel" {
		t.Errorf("コレクタが設定した系統を上書きしました: %v", evt.AncestorImages)
	}
}

// 同じ親から子が次々生まれるのは常態 (シェルスクリプト 1 本で数百件)。
// 系統は親ごとに覚えるので、2 件目以降は辿り直さない。
func TestAncestryIsMemoizedPerParent(t *testing.T) {
	r := NewParentResolver()
	r.Observe(300, 1, "bash", "/bin/bash")
	r.Observe(301, 300, "sh", "/bin/sh")

	first := &ProcessEvent{PID: 400, PPID: 301, ProcessName: "curl", ImagePath: "/usr/bin/curl"}
	r.Fill(first)

	r.mu.RLock()
	cached := len(r.cache[301].chain)
	r.mu.RUnlock()
	if cached == 0 {
		t.Fatal("親の系統を覚えていません。子 1 件ごとに辿り直します")
	}

	second := &ProcessEvent{PID: 401, PPID: 301, ProcessName: "wget", ImagePath: "/usr/bin/wget"}
	r.Fill(second)
	if len(second.AncestorImages) != len(first.AncestorImages) {
		t.Errorf("2 件目の系統が違います: %v / %v", second.AncestorImages, first.AncestorImages)
	}
}

// 並行に流れてくる process イベントで壊れないこと (-race で回す)。
func TestAncestryUnderConcurrency(t *testing.T) {
	r := NewParentResolver()
	r.Observe(700, 1, "bash", "/bin/bash")
	r.Observe(701, 700, "sh", "/bin/sh")

	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			evt := &ProcessEvent{PID: uint32(1000 + i), PPID: 701, ProcessName: "p", ImagePath: "/p"}
			r.Fill(evt)
			if len(evt.AncestorImages) == 0 {
				t.Error("並行実行で系統が空になりました")
			}
		}(i)
	}
	wg.Wait()
}
