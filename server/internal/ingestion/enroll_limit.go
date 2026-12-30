package ingestion

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"time"

	v1 "github.com/edr-platform/proto/agent/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// Enroll の上限（レビュー #1291 の 13）。
//
// mTLS 構成でも Enroll だけは証明書なしで呼べる（証明書を配る RPC なので）。
// 1 回ごとに DB を引き、CA の鍵をディスクから読んで署名するので、誰でも
// 何度でも呼べるままだと、トークンを持たない者でも ingestion と DB に負荷を
// 掛け続けられる。そこで 2 つの上限を置く。
//
//   - 同時に処理する Enroll の数（enrollMaxConcurrent）。超えた分は空くまで
//     待ち、待てなければ Unavailable。エージェントはバックオフしてやり直す。
//   - 送信元アドレスごとの、拒否されたトークン（PermissionDenied）の回数
//     （enrollRefusalWindow に enrollMaxRefusals 回まで）。超えたら窓が明ける
//     まで ResourceExhausted を返し、トークンを確かめもしない。
//
// **成功する登録は送信元ごとに数えない。** 一斉導入では、NAT の内側の
// 数百台が 1 つのアドレスから同時に登録してくる。それを止めると導入が
// 失敗するので、アドレス単位で絞るのは「通らないトークンを送ってくる相手」
// だけにしている。
//
// 返すコードは PermissionDenied にしない。エージェントは PermissionDenied を
// 「トークンが拒否された」と読んでトークンを退避し、以後登録しなくなる
// （agent/internal/enrollment）。上限に当たっただけの端末に、それをさせない。
const (
	enrollMaxConcurrent = 16
	enrollMaxRefusals   = 10
	enrollRefusalWindow = 10 * time.Minute
	// refusals の表がこれを超えたら、窓の明けた項目を掃除する。
	enrollRefusalPruneAt = 4096
)

type enrollGate struct {
	slots chan struct{}

	maxRefusals int
	window      time.Duration
	now         func() time.Time

	mu       sync.Mutex
	refusals map[string]*refusalCount
}

type refusalCount struct {
	n     int
	since time.Time
}

func newEnrollGate(maxConcurrent, maxRefusals int, window time.Duration) *enrollGate {
	return &enrollGate{
		slots:       make(chan struct{}, maxConcurrent),
		maxRefusals: maxRefusals,
		window:      window,
		now:         time.Now,
		refusals:    map[string]*refusalCount{},
	}
}

// guard runs enroll within the limits and counts a PermissionDenied from it
// against the caller's address.
func (g *enrollGate) guard(ctx context.Context, enroll func(context.Context) (*v1.EnrollResponse, error)) (*v1.EnrollResponse, error) {
	addr := peerAddr(ctx)
	if g.refused(addr) {
		return nil, status.Error(codes.ResourceExhausted,
			"登録トークンの拒否が続いたため、このアドレスからの登録を一時的に受け付けません")
	}

	select {
	case g.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, status.Error(codes.Unavailable, "登録の処理が混み合っています。しばらくしてやり直してください")
	}
	defer func() { <-g.slots }()

	resp, err := enroll(ctx)
	if status.Code(err) == codes.PermissionDenied {
		if g.recordRefusal(addr) {
			// 1 回だけ出す。止めている間の要求は数えも記録もしない。
			slog.Warn("登録トークンの拒否が続いたため、このアドレスからの登録を一時的に止めます",
				"peer", addr, "refusals", g.maxRefusals, "window", g.window)
		}
	}
	return resp, err
}

func (g *enrollGate) refused(addr string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	c, ok := g.refusals[addr]
	if !ok {
		return false
	}
	if g.now().Sub(c.since) >= g.window {
		delete(g.refusals, addr)
		return false
	}
	return c.n >= g.maxRefusals
}

// recordRefusal counts one refusal for addr and reports whether this one
// reached the limit (the address is refused from now until the window ends).
func (g *enrollGate) recordRefusal(addr string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	c, ok := g.refusals[addr]
	if !ok || now.Sub(c.since) >= g.window {
		if len(g.refusals) >= enrollRefusalPruneAt {
			for a, old := range g.refusals {
				if now.Sub(old.since) >= g.window {
					delete(g.refusals, a)
				}
			}
		}
		g.refusals[addr] = &refusalCount{n: 1, since: now}
		return g.maxRefusals == 1
	}
	c.n++
	return c.n == g.maxRefusals
}

// peerAddr is the caller's IP without the port (each connection has its own
// source port). gRPC over TCP gives a *net.TCPAddr; any other address is keyed
// as a whole. A caller with no peer information shares the "" bucket.
func peerAddr(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok || p.Addr == nil {
		return ""
	}
	if tcp, ok := p.Addr.(*net.TCPAddr); ok {
		return tcp.IP.String()
	}
	return p.Addr.String()
}
