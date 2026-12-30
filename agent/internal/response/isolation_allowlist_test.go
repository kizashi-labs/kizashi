package response

import (
	"strings"
	"testing"
)

// 隔離中もクラウドのメタデータ endpoint に届くこと。
//
// **ここを塞ぐと、隔離を解く手段ごと塞がります。**
//
// クラウドの端末を外から触る最後の手段は User Data / cloud-init で、それは
// 169.254.169.254 から読みます。隔離がここをブロックすると、サーバからの
// unisolate も届かず、User Data も読めず、**EBS を別インスタンスに付け替えて
// レジストリを直接編集する**以外に手が無くなります。
//
// 2026-08-26 に実際に起きました。誤検知を起点に Windows の検証端末が自動隔離
// され、入れた規則はこうでした:
//
//	Action=Block|Dir=In|RA4=0.0.0.0-203.0.113.9|Name=EDR-ISOLATE-BLOCK-RANGE-0-IN
//
// 169.254.169.254 はこの範囲に入ります。復旧に EBS の付け替えが要りました。
func TestIsolationAllowListKeepsMetadataEndpoint(t *testing.T) {
	e := &Executor{edrServer: "https://edr.example.com:9090"}

	got := e.isolationAllowList(nil)
	if !contains(got, cloudMetadataIP) {
		t.Errorf("メタデータ endpoint (%s) が許可リストにありません: %v\n"+
			"**隔離した端末に、外から入る手段が無くなります。**", cloudMetadataIP, got)
	}
}

// EDR サーバも残ること（コマンドチャネルが切れると解除指示が届かない）。
func TestIsolationAllowListKeepsEDRServer(t *testing.T) {
	e := &Executor{edrServer: "https://edr.example.com:9090"}

	got := e.isolationAllowList(nil)
	found := false
	for _, ip := range got {
		if strings.Contains(ip, "edr.example.com") {
			found = true
		}
	}
	if !found {
		t.Errorf("EDR サーバが許可リストにありません: %v", got)
	}
}

// 呼び出し側から渡された分が失われないこと。
func TestIsolationAllowListKeepsCallerEntries(t *testing.T) {
	e := &Executor{edrServer: "https://edr.example.com:9090"}

	got := e.isolationAllowList([]string{"10.0.0.1", "10.0.0.2"})
	for _, want := range []string{"10.0.0.1", "10.0.0.2"} {
		if !contains(got, want) {
			t.Errorf("運用者が指定した %s が落ちています: %v", want, got)
		}
	}
}

// **呼び出し側のスライスを書き換えないこと。**
//
// `append(extra, …)` と書くと、余裕のあるスライスではその裏の配列を上書き
// します。隔離は再適用もあるので、元の AllowedIPs が回を追うごとに伸びたり、
// 別の呼び出しの内容が混ざったりします。
func TestIsolationAllowListDoesNotMutateCaller(t *testing.T) {
	e := &Executor{edrServer: "https://edr.example.com:9090"}

	// 余裕のあるスライスを渡す（append が裏の配列を書き換えられる形）。
	base := make([]string, 1, 8)
	base[0] = "10.0.0.1"

	_ = e.isolationAllowList(base)

	if len(base) != 1 || base[0] != "10.0.0.1" {
		t.Errorf("呼び出し側のスライスが変わりました: %v", base)
	}
	// 裏の配列に書き込まれていないこと。
	grown := base[:cap(base)]
	for i := 1; i < len(grown); i++ {
		if grown[i] != "" {
			t.Errorf("呼び出し側スライスの裏の配列を書き換えています: index %d = %q", i, grown[i])
		}
	}
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

// gRPC の送り先が server.url と別のホストなら、それも残す（server.grpc_address）。
// 同じなら足さない。未設定（空）なら以前と同じリスト。
func TestIsolationAllowListKeepsGRPCHost(t *testing.T) {
	e := &Executor{edrServer: "https://203-0-113-10.nip.io"}
	base := e.isolationAllowList(nil)

	e.SetGRPCHost("10.0.4.192")
	got := e.isolationAllowList(nil)
	if !contains(got, "10.0.4.192") || !contains(got, "203-0-113-10.nip.io") {
		t.Errorf("送り先か server.url が許可リストにありません: %v", got)
	}

	e.SetGRPCHost("203-0-113-10.nip.io")
	if got := e.isolationAllowList(nil); len(got) != len(base) {
		t.Errorf("同じホストを重ねて足しました: %v（未設定 %v）", got, base)
	}
}
