package ingestion

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"time"

	v1 "github.com/edr-platform/proto/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// enrollMethod is the one RPC a caller may make without a client certificate:
// it is how the certificate is obtained in the first place.
var enrollMethod = "/" + v1.IngestionService_ServiceDesc.ServiceName + "/Enroll"

// ClientAuth is the tls.ClientAuth the ingestion listener must use together
// with SetRequireClientCert(true).
//
// **リスナで RequireAndVerifyClientCert にしてはいけない。** 以前はそうして
// いたため、証明書を配る Enroll 自身が同じリスナの上でハンドシェイクごと
// 拒否され、mTLS 構成では**どの経路でも初回登録が成立しなかった**
// （台帳 P1-13 残 1）。リスナは「証明書が出されたら検証する」までに留め、
// 「Enroll 以外は検証済みの証明書が必須」はインターセプタで課す。
// 出された証明書は検証されるので、偽の証明書で入れることはない。
const ClientAuth = tls.VerifyClientCertIfGiven

// SetRequireClientCert turns on the per-RPC client-certificate check. main
// calls it when TLS_ENABLED=true; with plaintext gRPC there is no certificate
// to check and agents identify themselves by x-agent-id.
func (s *Server) SetRequireClientCert(on bool) { s.requireClientCert = on }

// verifiedPeerLeaf returns the caller's verified client certificate.
//
// 呼び出し側は CN だけでなく証明書そのものを要る（公開鍵の指紋を照合する）ので、
// CN だけを返す薄い関数は置いていない。
//
// **VerifiedChains を見る（PeerCertificates ではない）。** PeerCertificates は
// 相手が送ってきたものそのままで、検証を通ったかどうかを表さない。
func verifiedPeerLeaf(ctx context.Context) (*x509.Certificate, bool) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return nil, false
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.VerifiedChains) == 0 || len(info.State.VerifiedChains[0]) == 0 {
		return nil, false
	}
	return info.State.VerifiedChains[0][0], true
}

// agentIDRequest is every request message that names the calling agent
// (HeartbeatRequest, ConfigRequest, …).
type agentIDRequest interface{ GetAgentId() string }

// checkClientCert enforces the certificate rule for one call.
//
// 証明書があるだけでは足りない。Heartbeat などは本文の agent_id で端末を
// 名乗るので、**証明書の CN と本文の agent_id が違えば拒否する**。これを
// しないと、正規の証明書を 1 枚持つ端末が他の端末のハートビートを送れる
// （EventStream は元から CN だけを見ている）。
func (s *Server) checkClientCert(ctx context.Context, method string, req any) error {
	if !s.requireClientCert || method == enrollMethod {
		return nil
	}
	leaf, ok := verifiedPeerLeaf(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated,
			"client certificate required; enroll first (edr-agent reads enrollment.token on start)")
	}
	cn := leaf.Subject.CommonName
	if r, ok := req.(agentIDRequest); ok && r.GetAgentId() != "" && r.GetAgentId() != cn {
		return status.Errorf(codes.PermissionDenied,
			"agent_id %q does not match the client certificate (CN %q)", r.GetAgentId(), cn)
	}
	return s.checkCertPin(ctx, cn, leaf)
}

// checkCertPin refuses a certificate whose public key is not the one recorded
// for this agent.
//
// **CN の一致だけでは、同じ CN の別の証明書を止められない。** CA が過去に発行した
// 証明書（別の箱で取ったもの、配ったあと消し忘れたもの）は CN が同じなので、
// CN しか見ていなければそのまま同じ端末として通る。失効リストが無いので、
// 「記録した公開鍵と合わなければ断る」以外に止める手立てが無い。
//
// 受け付けるのは 2 つだけ:
//
//	current   発行時に記録した鍵
//	previous  更新で置き換えられた鍵。**新しい鍵で一度でも繋がるまで**受ける
//	          （更新の応答を受け取ったのに証明書をファイルに書けなかった端末を
//	          締め出さないため。read-only のデータディレクトリで実際に起きる）
//
// 記録がまだ無い行（493 より前に発行された端末）は、**記録済みの期限と提示された
// 証明書の期限が一致するときに限って**その鍵を記録して通す。別の証明書は発行
// 時刻が違うので期限も違い、ここで落ちる。期限の記録も無ければ照合の根拠が
// 何も無いので断る（黙って最初に繋いだ者を記録すると、照合が「先に繋いだ者勝ち」
// に退化する）。
//
// **同じ証明書がファイルごとコピーされている場合は、これでも区別できない**
// （鍵も期限も同一なので、原理的にどんな照合でも区別できない）。その場合の
// 対処は鍵の入れ替えで、更新後に previous が落ちた時点でコピーは通らなくなる。
func (s *Server) checkCertPin(ctx context.Context, agentID string, leaf *x509.Certificate) error {
	presented := spkiSHA256(leaf.RawSubjectPublicKeyInfo)

	pin, found, err := s.store.AgentCertPins(ctx, agentID)
	if err != nil {
		// DB が読めないことを「照合できたことにする」のも「全端末を落とす」のも
		// 危ない。ここは落とす側に倒す —— 通してしまうと、DB を落とせる者が
		// 照合を無効化できる。Unavailable なので端末は再接続を続ける。
		slog.Error("証明書の指紋を照合できませんでした（DBを読めません）", "agent_id", agentID, "error", err)
		return status.Error(codes.Unavailable, "certificate pin lookup failed; retry")
	}
	if !found {
		return status.Errorf(codes.PermissionDenied,
			"no agent row for certificate CN %q", agentID)
	}

	switch {
	case pin.Current == presented:
		// 新しい鍵で繋がった。置き換えられた鍵はもう要らないので落とす
		// （落とすまでは古い証明書が通り続ける）。
		if pin.Previous != "" {
			if err := s.store.ClearPrevCertKey(ctx, agentID); err != nil {
				slog.Warn("置き換え前の指紋を消せませんでした。古い証明書がまだ通ります",
					"agent_id", agentID, "error", err)
			}
		}
		return nil

	case pin.Previous != "" && pin.Previous == presented:
		slog.Warn("更新前の証明書で接続しています。新しい証明書を保存できていない可能性があります",
			"agent_id", agentID)
		return nil

	case pin.Current == "":
		return s.pinOnFirstUse(ctx, agentID, presented, pin, leaf)

	default:
		slog.Warn("記録と違う公開鍵の証明書を拒否しました",
			"agent_id", agentID,
			"presented", presented,
			"recorded", pin.Current)
		return status.Errorf(codes.PermissionDenied,
			"certificate for %q was not issued to this agent's recorded key", agentID)
	}
}

// pinOnFirstUse records the fingerprint of a certificate issued before the
// fingerprint column existed, but only when the expiry the server recorded at
// issuance matches the certificate presented.
func (s *Server) pinOnFirstUse(ctx context.Context, agentID, presented string, pin AgentCertPin, leaf *x509.Certificate) error {
	if pin.NotAfter == nil {
		slog.Warn("公開鍵も期限も記録が無い端末の証明書を拒否しました。照合の根拠がありません",
			"agent_id", agentID)
		return status.Errorf(codes.PermissionDenied,
			"agent %q has no recorded certificate key or expiry; re-enroll to obtain a certificate", agentID)
	}
	// 秒まで一致を求める。DB は timestamptz、証明書は秒精度なので UTC の
	// Unix 秒で比べる（場所による表現の違いで落とさないため）。
	if pin.NotAfter.UTC().Unix() != leaf.NotAfter.UTC().Unix() {
		slog.Warn("記録された期限と合わない証明書を拒否しました",
			"agent_id", agentID,
			"recorded_not_after", pin.NotAfter.UTC().Format(time.RFC3339),
			"presented_not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
		return status.Errorf(codes.PermissionDenied,
			"certificate for %q does not match the expiry recorded when it was issued", agentID)
	}

	pinned, err := s.store.PinAgentCertKey(ctx, agentID, presented)
	if err != nil {
		slog.Error("初回の指紋を記録できませんでした", "agent_id", agentID, "error", err)
		return status.Error(codes.Unavailable, "recording the certificate pin failed; retry")
	}
	if pinned {
		slog.Info("発行時に記録が無かった端末の公開鍵を、記録済みの期限と一致したので記録しました",
			"agent_id", agentID, "pubkey_sha256", presented)
		return nil
	}
	// 競合して他の接続が先に記録した。記録された値と照合し直す
	// （自分の鍵とは限らない）。
	again, found, err := s.store.AgentCertPins(ctx, agentID)
	if err != nil {
		// **読めなかったことと「行が無い」を同じ返し方にしない。** 一緒にすると
		// 原因が分からないまま端末が再接続を繰り返す。
		slog.Error("競合後の指紋を読み直せませんでした", "agent_id", agentID, "error", err)
		return status.Error(codes.Unavailable, "certificate pin lookup failed; retry")
	}
	if !found {
		slog.Warn("照合の最中に端末の行が消えました", "agent_id", agentID)
		return status.Errorf(codes.PermissionDenied, "no agent row for certificate CN %q", agentID)
	}
	if again.Current == presented {
		return nil
	}
	slog.Warn("同時に別の公開鍵が記録されたため拒否しました",
		"agent_id", agentID, "presented", presented, "recorded", again.Current)
	return status.Errorf(codes.PermissionDenied,
		"certificate for %q was not issued to this agent's recorded key", agentID)
}

func (s *Server) clientCertUnaryInterceptor(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	if err := s.checkClientCert(ctx, info.FullMethod, req); err != nil {
		return nil, err
	}
	return handler(ctx, req)
}

func (s *Server) clientCertStreamInterceptor(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	if err := s.checkClientCert(ss.Context(), info.FullMethod, nil); err != nil {
		return err
	}
	return handler(srv, ss)
}

// renewalCertCN returns the CN of the verified client certificate a renewal
// (renew: トークンの Enroll) must present, or "" when certificates are not
// required (plaintext listener).
//
// **更新は証明書を必須にする。** Enroll はインターセプタの除外に入っているので、
// ここで見ないと更新は更新トークンだけで通る。更新トークンは端末の mTLS の
// EventStream でしか配られず、受け取った端末は必ず有効な証明書を持っている
// ので、提示を求めても正規の端末は困らない。求めれば、トークンが漏れても証明書の
// 無い者は端末の身元を名乗れず、CN との一致まで見れば別の端末の証明書でも
// 名乗れない。期限切れの証明書は握手で落ちるので、その端末は登録トークンで
// 登録し直す（期限が切れる前に更新を配るのがスケジューラの役目）。
// **更新も指紋を照合する。** Enroll はインターセプタの除外に入っているので、
// ここで見ないと「記録と違う鍵の証明書」でも更新を要求できてしまい、そこで
// 新しい正規の証明書が発行されて照合を一度きりで抜けられる。
func (s *Server) renewalCertCN(ctx context.Context) (string, error) {
	if !s.requireClientCert {
		return "", nil
	}
	leaf, ok := verifiedPeerLeaf(ctx)
	if !ok {
		return "", status.Error(codes.Unauthenticated,
			"certificate renewal requires presenting the current client certificate")
	}
	cn := leaf.Subject.CommonName
	if cn == "" {
		return "", status.Error(codes.PermissionDenied, "client certificate has no CN")
	}
	if err := s.checkCertPin(ctx, cn, leaf); err != nil {
		return "", err
	}
	return cn, nil
}
