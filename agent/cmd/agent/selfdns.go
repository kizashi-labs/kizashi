package main

import (
	"net"
	"strings"

	"github.com/edr-platform/agent/internal/collector"
	"github.com/edr-platform/agent/internal/transport"
)

// ownServerDNS は「エージェント本体が、自分の接続先の名前を引いた」DNS 問い合わせを見分ける。
//
// ─── なぜ要るか ──────────────────────────────────────────────
//
// エージェントは gRPC で server.url のホストへ繋ぐ。gRPC-Go の DNS リゾルバは
// その名前の A/AAAA と、サービス設定の TXT（`_grpc_config.<host>`）を引く。
// エージェント自身の DNS 収集器はそれを拾ってサーバへ送り、検証 EC2 では
// SigmaHQ 由来の「DNS Query to Wildcard DNS Services - Windows」が
// `203-0-113-10.nip.io` と `_grpc_config.203-0-113-10.nip.io` で鳴っていた
// （2026-11-24 時点で 7 日に 58 件、ENDPOINT-01・ENDPOINT-02、process は edr-agent.exe）。
// **見張りが自分の動作で検知を鳴らす**型（新しい見張りを入れたら自分が検知に
// 映らないか数える、の教訓と同じ）。抑制ルールには DNS の問い合わせ先で
// 絞る条件が無いので、発生源で落とす。
//
// ─── 何を落とさないか ────────────────────────────────────────
//
// **本物の C2 が同じ nip.io を使っても見逃さない形にする。** 落とすのは
// 次の 2 つが**両方**成り立つときだけ:
//
//   - 問い合わせた PID がエージェント本体（os.Getpid()）
//   - 名前が設定上の接続先のホスト、またはその `_grpc_config.` と**完全に一致**
//
// だから、別のプロセスが同じ名前を引けば送る（エージェントの名前を騙る通信を
// 隠さない）。エージェント本体が別の nip.io の名前を引いても送る（接尾辞では
// 一致させない）。
//
// ─── 例外: PID が分からない（0）`_grpc_config.<接続先>` の TXT ───────────
//
// PID が 0 の問い合わせは「誰が引いたか分からない」ので原則は送る。ただし
// **名前が `_grpc_config.<接続先>` にちょうど一致し、種別が TXT のもの**だけは
// PID が 0 でも落とす（pidlessOwnGRPCConfig）。
//
// 実測 (2026-11-30〜12-01、検証 EC2): 1.4.52 で PID 付きの自分宛ては 0 件に
// なったが、pid=0・process_name 空の `_grpc_config.203-0-113-10.nip.io`（TXT）が
// ENDPOINT-01 から 3 件届き、Wildcard DNS が鳴った。1 件は api の再起動の 26 秒後、
// 2 件は ENDPOINT-02 の同じ問い合わせと 1 分以内に重なる ＝ サーバを入れ替えた後の
// つなぎ直しで gRPC が名前を引き直した分と読める（推論）。Windows の DNS
// 収集器で PID が 0 になるのは生ソケットの経路だけ（パケットに PID は無い。
// ETW と 2 秒以内に突き合わなかった分がそのまま出る —— dns_dedupe.go）。
// Linux の AF_PACKET 経路も、ソケットが閉じていれば PID を埋められない。
//
// これを落としても見逃すものはほぼ無い、と読む理由:
//
//   - 名前が**固定の 1 つ**に完全一致するときだけ。データを名前に載せる
//     トンネリング・持ち出しは、この 1 つの名前には載らない
//   - 応答を決めるのは接続先のゾーンの持ち主（運用者、nip.io なら nip.io）で、
//     攻撃者が答えを仕込める問い合わせではない
//   - `_grpc_config.` を付けて TXT を引くのは gRPC の名前解決の作法
//
// **接続先の名前そのもの（A/AAAA）は、PID が 0 なら送る。** 1 つの名前で
// データを運べない点は同じだが、こちらは「接続先へ繋ぎに行く」通信そのもので、
// エージェント以外のプロセスがサーバへ繋ぎに行く（騙り・横取り）ときにも
// 必ず引かれる名前である。PID が分からないまま落とすと、それが見えなくなる。
// しかも 1.4.52 を入れてから鳴った 3 件はどれも TXT で、A/AAAA で鳴った分は
// PID の有無にかかわらず 0 件（落とす必要が実測で無い）。
//
// 検知ルールの側で `edr-agent.exe` を除く形は採らない —— 同じ名前を名乗る
// 偽物まで見えなくなる（プロセス名は騙れるが、PID はエンドポイントでしか
// 突き合わせられない）。
//
// ─── リゾルバが検索ドメインを付けた形 ─────────────────────────
//
// 実測 (2026-12-01、Linux の ip-10-0-0-11): `_grpc_config.203-0-113-10.nip.io.ap-northeast-1.compute.internal`
// が edr-agent 自身の PID で届き続けていた（切り替え前 21 件・後 4 件。gRPC が名前を
// 引き直すときだけ出る）。glibc のリゾルバは、名前そのものが引けないと
// `/etc/resolv.conf` の `search`（`domain`）を後ろに付けて引き直す。完全一致では
// これを拾えないので、**接続先と `_grpc_config.<接続先>` のそれぞれに検索ドメインを
// 1 つ付けた名前**も照合表に足す（resolverSearchDomains。Linux だけ。読めなければ
// 足さない）。足した名前にも同じ規則を当てる —— PID が自分なら名前の集合で、
// PID 0 なら `_grpc_config.` 系の TXT だけ。**一致は完全一致のまま**で、接尾辞や
// 検索ドメイン単体では一致させない（`evil.<接続先>` や、別のホストに検索ドメインを
// 付けた形は送る）。
type ownServerDNS struct {
	selfPID uint32
	names   map[string]struct{}
	// grpcConfig は `_grpc_config.<接続先>` と、その検索ドメイン付きの形（正規化済み）。
	// PID 0 でも落とすのはこの集合の TXT だけ。
	grpcConfig map[string]struct{}
	// search はリゾルバの検索ドメイン（addHost が名前の後ろに付ける形も足す）。
	search []string
}

// newOwnServerDNS は server.url から接続先のホスト名を取り出して照合表を作る。
// ホスト名は gRPC が実際に繋ぐ先と同じ取り出し方（transport.ServerHost）で得る ——
// 別の解釈をすると、照合する名前と引かれる名前がずれる。
// ホストが IP アドレス（名前解決をしない）か空なら何も落とさない。
// 検索ドメインは起動時に 1 回だけ読む（resolverSearchDomains）。
func newOwnServerDNS(serverURL string, selfPID uint32) *ownServerDNS {
	return newOwnServerDNSWithSearch(serverURL, selfPID, resolverSearchDomains())
}

// newOwnServerDNSWithSearch は newOwnServerDNS の本体。search は
// リゾルバが名前の後ろに付ける検索ドメイン（無ければ nil）。
func newOwnServerDNSWithSearch(serverURL string, selfPID uint32, search []string) *ownServerDNS {
	f := &ownServerDNS{selfPID: selfPID, names: map[string]struct{}{}, grpcConfig: map[string]struct{}{}, search: search}
	f.addHost(transport.ServerHost(strings.TrimSpace(serverURL)))
	return f
}

// addHost は接続先のホスト名を照合表に足す。server.url のホストに加えて、
// gRPC の送り先が別の名前（server.grpc_address）のときに使う —— gRPC が
// `_grpc_config.<名前>` を引くのはその名前の方である。規則は server.url の
// ホストと同じ（IP アドレスや空なら何もしない。検索ドメイン付きの形も足す）。
func (f *ownServerDNS) addHost(rawHost string) {
	host := normalizeDNSName(rawHost)
	if host == "" || net.ParseIP(strings.Trim(host, "[]")) != nil {
		return
	}
	grpcConfig := "_grpc_config." + host
	f.names[host] = struct{}{}
	f.names[grpcConfig] = struct{}{}
	f.grpcConfig[grpcConfig] = struct{}{}
	for _, d := range f.search {
		d = normalizeDNSName(d)
		if d == "" {
			continue
		}
		f.names[host+"."+d] = struct{}{}
		f.names[grpcConfig+"."+d] = struct{}{}
		f.grpcConfig[grpcConfig+"."+d] = struct{}{}
	}
}

func normalizeDNSName(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

// drop はこの問い合わせを送らないときに true を返す。
func (f *ownServerDNS) drop(evt *collector.DNSEvent) bool {
	if f == nil || evt == nil || len(f.names) == 0 {
		return false
	}
	if evt.PID == 0 {
		return f.pidlessOwnGRPCConfig(evt)
	}
	if f.selfPID == 0 || evt.PID != f.selfPID {
		return false
	}
	_, ok := f.names[normalizeDNSName(evt.Query)]
	return ok
}

// pidlessOwnGRPCConfig は、PID が分からない問い合わせのうち落とすもの
// （`_grpc_config.<接続先>` の TXT ちょうど）を見分ける。理由は型の注記を参照。
func (f *ownServerDNS) pidlessOwnGRPCConfig(evt *collector.DNSEvent) bool {
	if !strings.EqualFold(strings.TrimSpace(evt.QueryType), "TXT") {
		return false
	}
	_, ok := f.grpcConfig[normalizeDNSName(evt.Query)]
	return ok
}
