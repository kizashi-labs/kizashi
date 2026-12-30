package ingestion

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/edr-platform/proto/agent/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/edr-platform/server/internal/srcscan"
)

func fromAddr(ip string) context.Context {
	return peer.NewContext(context.Background(), &peer.Peer{
		Addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 40000 + int(time.Now().UnixNano()%1000)},
	})
}

// Refused tokens are counted per source address: after enrollMaxRefusals the
// address is turned away (without the token being looked at) until the window
// passes. Other addresses are not affected.
func TestEnrollGate_TurnsAwayAnAddressThatKeepsSendingBadTokens(t *testing.T) {
	st := newEnrollStore()
	st.badToken = true
	srv := &Server{store: st, enrollGate: newEnrollGate(4, 3, time.Minute)}
	now := time.Unix(1_000_000, 0)
	srv.enrollGate.now = func() time.Time { return now }

	req := func(ip string) error {
		_, err := srv.Enroll(fromAddr(ip), &v1.EnrollRequest{EnrollmentToken: "wrong", Csr: testCSR(t)})
		return err
	}
	for i := 0; i < 3; i++ {
		if err := req("198.51.100.7"); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("attempt %d: %v, want PermissionDenied", i+1, err)
		}
	}
	calls := st.verifies
	if err := req("198.51.100.7"); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("after 3 refusals: %v, want ResourceExhausted", err)
	}
	if st.verifies != calls {
		t.Error("a turned-away request still reached the store")
	}
	if err := req("198.51.100.8"); status.Code(err) != codes.PermissionDenied {
		t.Errorf("another address: %v, want PermissionDenied (not limited)", err)
	}

	now = now.Add(time.Minute)
	if err := req("198.51.100.7"); status.Code(err) != codes.PermissionDenied {
		t.Errorf("after the window: %v, want the token checked again", err)
	}
}

// A NAT with hundreds of endpoints enrolling at once is one address. Successful
// enrollments are not counted, or a mass rollout would lock itself out.
func TestEnrollGate_SuccessesFromOneAddressAreNotLimited(t *testing.T) {
	st := newEnrollStore()
	srv := &Server{store: st, enrollGate: newEnrollGate(4, 3, time.Minute)}
	for i := 0; i < 50; i++ {
		if _, err := srv.Enroll(fromAddr("203.0.113.1"), &v1.EnrollRequest{EnrollmentToken: "tok", Csr: testCSR(t)}); err != nil {
			t.Fatalf("enrollment %d from the NAT address: %v", i+1, err)
		}
	}
}

// Only PermissionDenied counts: a server-side failure (DB down → Unavailable)
// is not the caller's fault.
func TestEnrollGate_ServerFailuresAreNotCountedAgainstTheCaller(t *testing.T) {
	g := newEnrollGate(4, 2, time.Minute)
	fail := func(context.Context) (*v1.EnrollResponse, error) {
		return nil, status.Error(codes.Unavailable, "db down")
	}
	for i := 0; i < 5; i++ {
		if _, err := g.guard(fromAddr("192.0.2.1"), fail); status.Code(err) != codes.Unavailable {
			t.Fatalf("attempt %d: %v, want the enroll error passed through", i+1, err)
		}
	}
}

// At most maxConcurrent enrollments run at once; the next waits for a slot and
// gives up with Unavailable when its context ends first. Neither outcome may be
// PermissionDenied (the agent would discard a good token).
func TestEnrollGate_BoundsConcurrentEnrollments(t *testing.T) {
	g := newEnrollGate(2, 10, time.Minute)
	release := make(chan struct{})
	var running, peak atomic.Int32
	slow := func(context.Context) (*v1.EnrollResponse, error) {
		n := running.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		<-release
		running.Add(-1)
		return &v1.EnrollResponse{}, nil
	}
	done := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { _, err := g.guard(fromAddr("192.0.2.2"), slow); done <- err }()
	}
	for running.Load() < 2 {
		time.Sleep(time.Millisecond)
	}

	ctx, cancel := context.WithTimeout(fromAddr("192.0.2.3"), 50*time.Millisecond)
	defer cancel()
	if _, err := g.guard(ctx, slow); status.Code(err) != codes.Unavailable {
		t.Errorf("third enrollment while two run: %v, want Unavailable", err)
	}

	close(release)
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Errorf("enrollment: %v", err)
		}
	}
	if p := peak.Load(); p != 2 {
		t.Errorf("peak concurrent enrollments = %d, want 2", p)
	}
}

// NewServer must install the gate; a Server without one enrolls unbounded.
func TestNewServer_InstallsTheEnrollGate(t *testing.T) {
	src, err := srcscan.ReadCode("handler.go")
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(src, "func NewServer(")
	if i < 0 {
		t.Fatal("NewServer not found")
	}
	end := strings.Index(src[i:], "\n}\n")
	if end < 0 {
		t.Fatal("NewServer の終わりが見つかりません")
	}
	body := srcscan.Code([]byte(src[i : i+end]))
	if !strings.Contains(body, "enrollGate: newEnrollGate(enrollMaxConcurrent, enrollMaxRefusals, enrollRefusalWindow)") {
		t.Error("NewServer does not install the Enroll gate; Enroll would be unbounded")
	}
}
