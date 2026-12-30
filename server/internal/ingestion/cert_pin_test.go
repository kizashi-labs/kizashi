package ingestion

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// これらのテストは **DB も TLS ハンドシェイクも要らない**。CI が
// `go test ./...` で必ず走らせる場所に置くのが目的で、`internal/store` 側の
// DB 付きテストのように TEST_DATABASE_URL が無いと skip する形にはしない。
//
// 守っている不変条件: **CN が一致するだけの証明書を通さない。** 同じ CN の別の
// 証明書（過去に別の箱で取ったもの、配ったあと消し忘れたもの）は CN しか見て
// いなければそのまま同じ端末として通る。CA は失効リストを持たないので、
// 記録した公開鍵と照合する以外に止める手立てが無い。

// pinStore is a stub AgentStore that only implements the pin methods; the rest
// comes from covStubStore.
type pinStore struct {
	covStubStore
	mu        sync.Mutex
	pin       AgentCertPin
	found     bool
	lookups   int
	pinned    []string // PinAgentCertKey で記録された指紋
	cleared   []string // ClearPrevCertKey が呼ばれた agent
	pinTaken  bool     // true なら PinAgentCertKey は「他が先に記録した」を返す
	lookupErr error
}

func (s *pinStore) AgentCertPins(ctx context.Context, agentID string) (AgentCertPin, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lookups++
	if s.lookupErr != nil {
		return AgentCertPin{}, false, s.lookupErr
	}
	return s.pin, s.found, nil
}

func (s *pinStore) PinAgentCertKey(ctx context.Context, agentID, keyHash string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pinTaken {
		return false, nil
	}
	s.pinned = append(s.pinned, keyHash)
	s.pin.Current = keyHash
	return true, nil
}

func (s *pinStore) ClearPrevCertKey(ctx context.Context, agentID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleared = append(s.cleared, agentID)
	s.pin.Previous = ""
	return nil
}

// issueLeaf makes a self-signed certificate with the given CN and NotAfter, and
// returns it with the SHA-256 of its SubjectPublicKeyInfo — the same value the
// server records at issuance.
func issueLeaf(t *testing.T, cn string, notAfter time.Time) (*x509.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("鍵の生成: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("証明書の作成: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("証明書の解析: %v", err)
	}
	return leaf, spkiSHA256(leaf.RawSubjectPublicKeyInfo)
}

// ctxWithVerifiedCert builds the context gRPC would hand a handler after a
// successful mTLS handshake, without doing a handshake.
func ctxWithVerifiedCert(leaf *x509.Certificate) context.Context {
	return peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
			VerifiedChains: [][]*x509.Certificate{{leaf}},
		}},
	})
}

const streamMethod = "/edr.agent.v1.IngestionService/EventStream"

func newPinServer(st *pinStore) *Server {
	s := &Server{store: st}
	s.SetRequireClientCert(true)
	return s
}

func codeOf(err error) codes.Code {
	if err == nil {
		return codes.OK
	}
	return status.Code(err)
}

func TestCertPin_AcceptsRecordedKey(t *testing.T) {
	leaf, fp := issueLeaf(t, "agent-1", time.Now().Add(24*time.Hour))
	st := &pinStore{pin: AgentCertPin{Current: fp}, found: true}
	s := newPinServer(st)

	if err := s.checkClientCert(ctxWithVerifiedCert(leaf), streamMethod, nil); err != nil {
		t.Fatalf("記録済みの鍵と一致する証明書を拒否した: %v", err)
	}
	if len(st.cleared) != 0 {
		t.Errorf("前の鍵が無いのに ClearPrevCertKey を呼んだ: %v", st.cleared)
	}
}

func TestCertPin_RejectsDifferentKeyForSameCN(t *testing.T) {
	// これがこの変更の要点。CN は正しいが鍵が違う証明書。
	_, recorded := issueLeaf(t, "agent-1", time.Now().Add(24*time.Hour))
	other, otherFP := issueLeaf(t, "agent-1", time.Now().Add(24*time.Hour))
	if recorded == otherFP {
		t.Fatal("2 枚の証明書が同じ指紋になった。テストが成立していない")
	}
	st := &pinStore{pin: AgentCertPin{Current: recorded}, found: true}
	s := newPinServer(st)

	err := s.checkClientCert(ctxWithVerifiedCert(other), streamMethod, nil)
	if codeOf(err) != codes.PermissionDenied {
		t.Fatalf("CN が同じで鍵が違う証明書を通した: err=%v code=%v, want PermissionDenied", err, codeOf(err))
	}
}

func TestCertPin_AcceptsPreviousKeyUntilTheNewOneIsUsed(t *testing.T) {
	// 更新の応答を受け取ったのに証明書を保存できなかった端末を締め出さない。
	oldLeaf, oldFP := issueLeaf(t, "agent-1", time.Now().Add(24*time.Hour))
	newLeaf, newFP := issueLeaf(t, "agent-1", time.Now().Add(48*time.Hour))
	st := &pinStore{pin: AgentCertPin{Current: newFP, Previous: oldFP}, found: true}
	s := newPinServer(st)

	if err := s.checkClientCert(ctxWithVerifiedCert(oldLeaf), streamMethod, nil); err != nil {
		t.Fatalf("更新前の証明書を拒否した（端末が新しい証明書を保存できていない場合に締め出す）: %v", err)
	}
	if len(st.cleared) != 0 {
		t.Errorf("前の鍵で繋いだのに前の鍵を消した: %v", st.cleared)
	}

	// 新しい鍵で繋がった時点で前の鍵は落ちる。
	if err := s.checkClientCert(ctxWithVerifiedCert(newLeaf), streamMethod, nil); err != nil {
		t.Fatalf("新しい鍵を拒否した: %v", err)
	}
	if len(st.cleared) != 1 {
		t.Fatalf("新しい鍵で繋がったのに前の鍵を消していない: cleared=%v", st.cleared)
	}
	// 落ちたあとは古い証明書（=配ったあと残っているコピー）は通らない。
	if err := s.checkClientCert(ctxWithVerifiedCert(oldLeaf), streamMethod, nil); codeOf(err) != codes.PermissionDenied {
		t.Fatalf("前の鍵を落としたのに古い証明書がまだ通る: err=%v code=%v", err, codeOf(err))
	}
}

func TestCertPin_FirstUseRequiresTheRecordedExpiry(t *testing.T) {
	// 493 より前に発行された端末は指紋の記録が無い。記録済みの期限と一致する
	// ときだけ記録して通す。
	notAfter := time.Now().Add(365 * 24 * time.Hour).Truncate(time.Second)
	leaf, fp := issueLeaf(t, "agent-1", notAfter)

	t.Run("期限が一致すれば記録して通す", func(t *testing.T) {
		recorded := notAfter
		st := &pinStore{pin: AgentCertPin{NotAfter: &recorded}, found: true}
		s := newPinServer(st)
		if err := s.checkClientCert(ctxWithVerifiedCert(leaf), streamMethod, nil); err != nil {
			t.Fatalf("記録済みの期限と一致する証明書を拒否した: %v", err)
		}
		if len(st.pinned) != 1 || st.pinned[0] != fp {
			t.Errorf("初回の指紋を記録していない: pinned=%v want=[%s]", st.pinned, fp)
		}
	})

	t.Run("期限が違えば拒否する", func(t *testing.T) {
		// 同じ CN で別に発行された証明書は期限が違う。
		other := notAfter.Add(-time.Hour)
		st := &pinStore{pin: AgentCertPin{NotAfter: &other}, found: true}
		s := newPinServer(st)
		err := s.checkClientCert(ctxWithVerifiedCert(leaf), streamMethod, nil)
		if codeOf(err) != codes.PermissionDenied {
			t.Fatalf("記録済みの期限と違う証明書を通した: err=%v code=%v", err, codeOf(err))
		}
		if len(st.pinned) != 0 {
			t.Errorf("拒否したのに指紋を記録した: %v", st.pinned)
		}
	})

	t.Run("期限の記録も無ければ拒否する", func(t *testing.T) {
		// 照合の根拠が何も無い。ここで通すと「先に繋いだ者勝ち」になる。
		st := &pinStore{pin: AgentCertPin{}, found: true}
		s := newPinServer(st)
		err := s.checkClientCert(ctxWithVerifiedCert(leaf), streamMethod, nil)
		if codeOf(err) != codes.PermissionDenied {
			t.Fatalf("照合の根拠が無い証明書を通した: err=%v code=%v", err, codeOf(err))
		}
		if len(st.pinned) != 0 {
			t.Errorf("拒否したのに指紋を記録した: %v", st.pinned)
		}
	})

	t.Run("競合で他が先に別の鍵を記録したら拒否する", func(t *testing.T) {
		recorded := notAfter
		_, otherFP := issueLeaf(t, "agent-1", notAfter)
		st := &pinStore{pin: AgentCertPin{NotAfter: &recorded}, found: true, pinTaken: true}
		s := newPinServer(st)
		// PinAgentCertKey が false を返したあとの読み直しで、別の鍵が入っている。
		st.pin.Current = otherFP
		err := s.checkClientCert(ctxWithVerifiedCert(leaf), streamMethod, nil)
		if codeOf(err) != codes.PermissionDenied {
			t.Fatalf("先に記録された別の鍵と違うのに通した: err=%v code=%v", err, codeOf(err))
		}
	})
}

func TestCertPin_RejectsUnknownAgentRow(t *testing.T) {
	leaf, _ := issueLeaf(t, "agent-ghost", time.Now().Add(24*time.Hour))
	st := &pinStore{found: false}
	s := newPinServer(st)
	if err := s.checkClientCert(ctxWithVerifiedCert(leaf), streamMethod, nil); codeOf(err) != codes.PermissionDenied {
		t.Fatalf("行の無い CN の証明書を通した: err=%v code=%v", err, codeOf(err))
	}
}

func TestCertPin_DBFailureRefusesRatherThanAllows(t *testing.T) {
	// 読めないことを「照合できた」に倒すと、DB を落とせる者が照合を無効化できる。
	leaf, _ := issueLeaf(t, "agent-1", time.Now().Add(24*time.Hour))
	st := &pinStore{lookupErr: context.DeadlineExceeded}
	s := newPinServer(st)
	if err := s.checkClientCert(ctxWithVerifiedCert(leaf), streamMethod, nil); codeOf(err) != codes.Unavailable {
		t.Fatalf("指紋を読めないのに通した: err=%v code=%v, want Unavailable", err, codeOf(err))
	}
}

func TestCertPin_NotCheckedForEnrollOrPlaintext(t *testing.T) {
	leaf, _ := issueLeaf(t, "agent-1", time.Now().Add(24*time.Hour))

	// Enroll は証明書を配る RPC なので除外されたまま。
	st := &pinStore{found: false}
	s := newPinServer(st)
	if err := s.checkClientCert(ctxWithVerifiedCert(leaf), enrollMethod, nil); err != nil {
		t.Errorf("Enroll に指紋の照合を課した: %v", err)
	}
	if st.lookups != 0 {
		t.Errorf("Enroll で指紋を引いた: lookups=%d", st.lookups)
	}

	// 平文構成（requireClientCert=false）では照合そのものが走らない。
	plain := &Server{store: st}
	plain.SetRequireClientCert(false)
	if err := plain.checkClientCert(context.Background(), streamMethod, nil); err != nil {
		t.Errorf("平文構成で証明書を要求した: %v", err)
	}
	if st.lookups != 0 {
		t.Errorf("平文構成で指紋を引いた: lookups=%d", st.lookups)
	}
}

func TestCertPin_RenewalEnforcesThePin(t *testing.T) {
	// Enroll はインターセプタの除外なので、更新経路で見ないと「記録と違う鍵の
	// 証明書」で更新を要求でき、新しい正規の証明書を得て照合を抜けられる。
	_, recorded := issueLeaf(t, "agent-1", time.Now().Add(24*time.Hour))
	other, _ := issueLeaf(t, "agent-1", time.Now().Add(24*time.Hour))
	st := &pinStore{pin: AgentCertPin{Current: recorded}, found: true}
	s := newPinServer(st)

	if _, err := s.renewalCertCN(ctxWithVerifiedCert(other)); codeOf(err) != codes.PermissionDenied {
		t.Fatalf("記録と違う鍵の証明書で更新を要求できた: err=%v code=%v", err, codeOf(err))
	}

	good, goodFP := issueLeaf(t, "agent-1", time.Now().Add(24*time.Hour))
	st2 := &pinStore{pin: AgentCertPin{Current: goodFP}, found: true}
	s2 := newPinServer(st2)
	cn, err := s2.renewalCertCN(ctxWithVerifiedCert(good))
	if err != nil {
		t.Fatalf("記録済みの鍵での更新を拒否した: %v", err)
	}
	if cn != "agent-1" {
		t.Errorf("renewalCertCN = %q, want agent-1", cn)
	}
}

func TestCertPin_BodyAgentIDStillMustMatchCN(t *testing.T) {
	// 既存の振る舞い（#1291 で入った）を指紋の追加で壊していないこと。
	leaf, fp := issueLeaf(t, "agent-1", time.Now().Add(24*time.Hour))
	st := &pinStore{pin: AgentCertPin{Current: fp}, found: true}
	s := newPinServer(st)
	err := s.checkClientCert(ctxWithVerifiedCert(leaf), "/edr.agent.v1.IngestionService/Heartbeat", stubAgentIDReq{"agent-2"})
	if codeOf(err) != codes.PermissionDenied {
		t.Fatalf("本文の agent_id が CN と違うのに通した: err=%v code=%v", err, codeOf(err))
	}
}

type stubAgentIDReq struct{ id string }

func (r stubAgentIDReq) GetAgentId() string { return r.id }
