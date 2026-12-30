package ingestion

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	v1 "github.com/edr-platform/proto/agent/v1"
	"github.com/edr-platform/server/internal/cert"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

// testCA is a throwaway CA in the PEM shape cmd/ingestion reads from
// CA_CERT_FILE / CA_KEY_FILE.
func testCA(t *testing.T) (*cert.CAManager, *x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(der)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	ca, err := cert.ParseCA(caPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatal(err)
	}
	return ca, caCert, key, caPEM
}

// clientCert is what an enrolled agent holds: CN = its agent ID, signed by the CA.
// pinCert records the certificate's public key in the store the way the real
// store does at issuance (ClaimAgentCert). **これを呼ばないと接続時の指紋照合で
// 落ちる。** テストは Enroll を通さず自分で証明書を作るので、発行の記録が
// 生まれない —— 実際の運用では証明書を持つ端末には必ず記録がある。
func pinCert(t *testing.T, st *enrollStore, agentID string, cert tls.Certificate) {
	t.Helper()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("証明書の解析: %v", err)
	}
	if _, err := st.ClaimAgentCert(context.Background(), agentID,
		spkiSHA256(leaf.RawSubjectPublicKeyInfo), "", "linux"); err != nil {
		t.Fatalf("ClaimAgentCert: %v", err)
	}
}

func clientCert(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, cn string) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// serveMTLS runs the ingestion service the way cmd/ingestion does with
// TLS_ENABLED=true: ingestion.ClientAuth on the listener, the certificate rule
// in the interceptors, the server certificate issued by the agents' CA.
func serveMTLS(t *testing.T, st AgentStore) (addr string, caCert *x509.Certificate, caKey *ecdsa.PrivateKey) {
	t.Helper()
	ca, caCert, caKey, caPEM := testCA(t)
	srvCert, err := ca.IssueServerCert([]string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	s := &Server{store: st}
	s.SetRequireClientCert(true)
	gs := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{
			Certificates: []tls.Certificate{srvCert},
			ClientCAs:    pool,
			ClientAuth:   ClientAuth,
			MinVersion:   tls.VersionTLS13,
		})),
		grpc.ChainUnaryInterceptor(s.clientCertUnaryInterceptor),
		grpc.ChainStreamInterceptor(s.clientCertStreamInterceptor),
	)
	v1.RegisterIngestionServiceServer(gs, s)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gs.Serve(ln) }()
	t.Cleanup(gs.Stop)
	return ln.Addr().String(), caCert, caKey
}

// dial connects the way the agent does: trusting only the platform CA
// (the ca.crt the installer and Enroll hand out), with or without its own cert.
func dial(t *testing.T, addr string, caCert *x509.Certificate, own *tls.Certificate) v1.IngestionServiceClient {
	t.Helper()
	return v1.NewIngestionServiceClient(dialConn(t, addr, caCert, own))
}

func dialConn(t *testing.T, addr string, caCert *x509.Certificate, own *tls.Certificate) *grpc.ClientConn {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
	if own != nil {
		// **Certificates ではなく GetClientCertificate で渡す。** Go のクライアントは
		// Certificates のうち、サーバが示す受理可能 CA に合わないものを送らない。
		// そのままだと別の CA の証明書は「提示されなかった」ことになり、
		// TestMTLS_ForeignCertificateIsRejected はリスナの検証を外しても緑だった
		// （変異試験で確認）。ここでは必ず送らせる。
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return own, nil
		}
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// P1-13 残 1: under TLS_ENABLED=true the listener used RequireAndVerifyClientCert,
// so Enroll — the RPC that hands out the certificate — was unreachable too.
// A fresh agent (CA only, no certificate) must now be able to enroll.
func TestMTLS_EnrollWorksWithoutAClientCertificate(t *testing.T) {
	st := newEnrollStore()
	addr, caCert, _ := serveMTLS(t, st)
	c := dial(t, addr, caCert, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := c.Enroll(ctx, &v1.EnrollRequest{EnrollmentToken: "tok", Hostname: "WIN-1", Csr: testCSR(t)})
	if err != nil {
		t.Fatalf("Enroll over TLS without a client certificate: %v", err)
	}
	if resp.GetSignedCert() == "" {
		t.Error("no certificate returned")
	}
}

// Everything else still needs the certificate; loosening the listener must not
// loosen the service.
func TestMTLS_OtherRPCsRequireAClientCertificate(t *testing.T) {
	st := newEnrollStore()
	addr, caCert, _ := serveMTLS(t, st)
	c := dial(t, addr, caCert, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := c.Heartbeat(ctx, &v1.HeartbeatRequest{AgentId: installerID})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("Heartbeat without a certificate: err = %v, want Unauthenticated", err)
	}
	if len(st.lastSeen) != 0 {
		t.Error("the heartbeat reached the store")
	}

	stream, err := c.EventStream(ctx)
	if err == nil {
		_, err = stream.Recv()
	}
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("EventStream without a certificate: err = %v, want Unauthenticated", err)
	}
}

// EventStream は extractAgentIDFromCert で ID を取り、証明書が無ければ
// x-agent-id（平文 gRPC 用のフォールバック）を読む。mTLS 構成でこの経路を
// 塞いでいるのはストリームインターセプタだけなので、証明書なし＋x-agent-id で
// 他の端末を名乗ってイベントを送れないことをここで固定する。
func TestMTLS_EventStreamIgnoresXAgentIDWithoutACertificate(t *testing.T) {
	st := newEnrollStore()
	addr, caCert, _ := serveMTLS(t, st)
	c := dial(t, addr, caCert, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "x-agent-id", installerID)
	stream, err := c.EventStream(ctx)
	if err == nil {
		_, err = stream.Recv()
	}
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("EventStream without a certificate but with x-agent-id: err = %v, want Unauthenticated", err)
	}
}

func TestMTLS_EnrolledAgentSpeaksOnlyForItself(t *testing.T) {
	st := newEnrollStore()
	addr, caCert, caKey := serveMTLS(t, st)
	own := clientCert(t, caCert, caKey, installerID)
	pinCert(t, st, installerID, own)
	c := dial(t, addr, caCert, &own)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := c.Heartbeat(ctx, &v1.HeartbeatRequest{AgentId: installerID}); err != nil {
		t.Fatalf("Heartbeat as itself: %v", err)
	}

	const other = "7d3e2a51-1111-4c4e-9d9b-6f2f7d1c6a11"
	_, err := c.Heartbeat(ctx, &v1.HeartbeatRequest{AgentId: other})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("Heartbeat for another agent: err = %v, want PermissionDenied", err)
	}
	if len(st.lastSeen) != 1 || st.lastSeen[0] != installerID {
		t.Errorf("store saw heartbeats for %v, want only [%s]", st.lastSeen, installerID)
	}
}

// A certificate from some other CA is rejected at the handshake: the listener
// verifies whatever is presented, so "if given" is not "anything goes".
func TestMTLS_ForeignCertificateIsRejected(t *testing.T) {
	st := newEnrollStore()
	addr, caCert, _ := serveMTLS(t, st)
	_, otherCA, otherKey, _ := testCA(t)
	foreign := clientCert(t, otherCA, otherKey, installerID)
	c := dial(t, addr, caCert, &foreign)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// **拒否の種類まで見る。** 単に err != nil だと、リスナの検証を外しても
	// 後ろのインターセプタや指紋照合が Unauthenticated / PermissionDenied で
	// 止めるので緑のまま（変異試験で確認）。握手で落ちたなら Unavailable。
	_, err := c.Heartbeat(ctx, &v1.HeartbeatRequest{AgentId: installerID})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("Heartbeat with a foreign-CA certificate: err = %v, want a handshake failure (Unavailable)", err)
	}
	if len(st.lastSeen) != 0 {
		t.Error("the heartbeat reached the store")
	}

	// Enroll はインターセプタの除外なので、偽の証明書を止めるのはリスナの
	// 検証だけ。ここが緩むと、別の CA の証明書を出したまま登録が通る。
	_, err = c.Enroll(ctx, &v1.EnrollRequest{EnrollmentToken: "tok", Hostname: "WIN-1", Csr: testCSR(t)})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("Enroll with a foreign-CA certificate: err = %v, want a handshake failure (Unavailable)", err)
	}
}

// With plaintext gRPC (TLS_ENABLED=false) there is no certificate to demand.
func TestCheckClientCert_OffWhenNotRequired(t *testing.T) {
	s := &Server{}
	if err := s.checkClientCert(context.Background(), "/x/Heartbeat", nil); err != nil {
		t.Errorf("err = %v", err)
	}
}

// The tests above build their own gRPC server; this one checks that the real
// one (ListenAndServe) carries the certificate check too.
func TestClientCertInterceptorsAreWired(t *testing.T) {
	src := productionSource(t)
	for _, want := range []string{
		"grpc.ChainUnaryInterceptor(s.clientCertUnaryInterceptor)",
		"grpc.ChainStreamInterceptor(s.clientCertStreamInterceptor)",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("ListenAndServe does not register %s; with TLS_ENABLED=true every RPC would run without a client certificate", want)
		}
	}
}

// otherAgentID is a second enrolled agent, for the "someone else's certificate" cases.
const otherAgentID = "7d3e2a51-2222-4c4e-9d9b-6f2f7d1c6a11"

func renew(t *testing.T, c v1.IngestionServiceClient, xAgentID string) (*v1.EnrollResponse, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	if xAgentID != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "x-agent-id", xAgentID)
	}
	return c.Enroll(ctx, &v1.EnrollRequest{EnrollmentToken: "renew:abc", Hostname: "WIN-1", Csr: testCSR(t)})
}

// Enroll is exempt from the interceptor, so a renewal used to go through on the
// renewal token alone. It must present the agent's current certificate.
func TestMTLS_RenewalRequiresTheCurrentCertificate(t *testing.T) {
	st := newEnrollStore()
	st.renewalOwner = installerID
	addr, caCert, _ := serveMTLS(t, st)

	_, err := renew(t, dial(t, addr, caCert, nil), installerID)
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("renewal without a certificate: err = %v, want Unauthenticated", err)
	}
	if len(st.signedAs) != 0 {
		t.Errorf("renewal token was consumed without a certificate (signed %v)", st.signedAs)
	}
}

func TestMTLS_RenewalWithOwnCertificateSucceeds(t *testing.T) {
	st := newEnrollStore()
	st.renewalOwner = installerID
	addr, caCert, caKey := serveMTLS(t, st)
	own := clientCert(t, caCert, caKey, installerID)
	pinCert(t, st, installerID, own)

	for _, x := range []string{installerID, ""} { // current agents send x-agent-id, older ones do not
		resp, err := renew(t, dial(t, addr, caCert, &own), x)
		if err != nil {
			t.Fatalf("renewal with its own certificate (x-agent-id %q): %v", x, err)
		}
		if resp.GetAgentId() != installerID || resp.GetSignedCert() == "" {
			t.Errorf("renewal returned agent %q cert %q", resp.GetAgentId(), resp.GetSignedCert())
		}
	}
}

// Another agent's valid certificate plus a leaked renewal token must not yield a
// certificate for the token's agent. Naming the other ID is refused before the
// token is spent; not naming one is refused once SignCSR reveals the owner.
func TestMTLS_RenewalWithAnotherAgentsCertificateIsRefused(t *testing.T) {
	t.Run("named ID differs from CN", func(t *testing.T) {
		st := newEnrollStore()
		st.renewalOwner = installerID
		addr, caCert, caKey := serveMTLS(t, st)
		other := clientCert(t, caCert, caKey, otherAgentID)

		_, err := renew(t, dial(t, addr, caCert, &other), installerID)
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("err = %v, want PermissionDenied", err)
		}
		if len(st.signedAs) != 0 {
			t.Errorf("renewal token was consumed (signed %v)", st.signedAs)
		}
	})
	t.Run("token belongs to another agent", func(t *testing.T) {
		st := newEnrollStore()
		st.renewalOwner = installerID
		addr, caCert, caKey := serveMTLS(t, st)
		other := clientCert(t, caCert, caKey, otherAgentID)

		resp, err := renew(t, dial(t, addr, caCert, &other), "")
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("err = %v, want PermissionDenied", err)
		}
		if resp.GetSignedCert() != "" {
			t.Error("a certificate was handed out")
		}
		if len(st.upserted) != 0 {
			t.Errorf("agent row touched: %v", st.upserted)
		}
	})
}

// With plaintext gRPC there is no certificate to present; renewal keeps working
// on the token alone, as before.
func TestRenewalCertCN_OffWhenNotRequired(t *testing.T) {
	s := &Server{}
	if cn, err := s.renewalCertCN(context.Background()); cn != "" || err != nil {
		t.Errorf("cn = %q, err = %v", cn, err)
	}
}

// 証明書なしで届くのは Enroll だけであること。**RPC は proto の ServiceDesc から
// 列挙する。** 手で並べると、足された RPC も、並べ忘れた RPC（以前の検査は
// GetConfig を見ておらず、GetConfig を除外に足しても緑だった）も検査から漏れる。
func TestMTLS_EveryRPCButEnrollRequiresACertificate(t *testing.T) {
	st := newEnrollStore()
	addr, caCert, _ := serveMTLS(t, st)
	conn := dialConn(t, addr, caCert, nil)

	desc := v1.IngestionService_ServiceDesc
	checked := 0
	call := func(full string, stream bool) error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		// 平文用の身元 (x-agent-id) を載せても通らないことを同時に見る。
		ctx = metadata.AppendToOutgoingContext(ctx, "x-agent-id", installerID)
		if !stream {
			return conn.Invoke(ctx, full, &emptypb.Empty{}, &emptypb.Empty{})
		}
		cs, err := conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, full)
		if err != nil {
			return err
		}
		_ = cs.CloseSend()
		return cs.RecvMsg(&emptypb.Empty{})
	}
	check := func(name string, stream bool) {
		full := "/" + desc.ServiceName + "/" + name
		if full == enrollMethod {
			return
		}
		checked++
		if err := call(full, stream); status.Code(err) != codes.Unauthenticated {
			t.Errorf("%s without a certificate: err = %v, want Unauthenticated", name, err)
		}
	}
	for _, m := range desc.Methods {
		check(m.MethodName, false)
	}
	for _, sd := range desc.Streams {
		check(sd.StreamName, true)
	}
	if checked == 0 {
		t.Fatal("ServiceDesc から Enroll 以外の RPC を 1 つも列挙できませんでした（検査が空回りしています）")
	}
	if len(st.lastSeen) != 0 {
		t.Errorf("a call without a certificate reached the store: %v", st.lastSeen)
	}
}

// 除外の判定は完全なメソッド名の一致だけであること。前方一致・部分一致・
// 大小無視に崩れると、似た名前の RPC が証明書なしで通る。
func TestCheckClientCert_ExemptsOnlyTheExactEnrollMethod(t *testing.T) {
	s := &Server{}
	s.SetRequireClientCert(true)
	ctx := context.Background() // 証明書の無い呼び出し
	if err := s.checkClientCert(ctx, enrollMethod, nil); err != nil {
		t.Fatalf("Enroll must not require a certificate: %v", err)
	}
	svc := "/" + v1.IngestionService_ServiceDesc.ServiceName + "/"
	for _, m := range []string{
		svc,
		svc + "EnrollX",
		svc + "Enroll/",
		svc + "enroll",
		svc + "Enrol",
		"/other.v1.IngestionService/Enroll",
		strings.TrimPrefix(enrollMethod, "/"),
		svc + "GetConfig",
		"",
	} {
		if status.Code(s.checkClientCert(ctx, m, nil)) != codes.Unauthenticated {
			t.Errorf("checkClientCert(%q) without a certificate did not refuse", m)
		}
	}
}
