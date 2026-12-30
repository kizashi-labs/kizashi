package ingestion

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"unicode/utf8"

	v1 "github.com/edr-platform/proto/agent/v1"

	"github.com/edr-platform/server/internal/store"
)

// 断った登録をログに残す。
//
// 以前は Enroll の入口の「新しいエージェントを登録中」しか出ず、トークンで
// 断った登録は何も残らなかった。共通トークンを止めた後（2026-10-28、検証
// サーバ）、「止まったトークンで登録しようとしている端末がまだ無いか」を
// ログで確かめようとして、受け付けた行と断った行を区別できなかった。
// 断られた登録は agents にも行を作らないので、ほかに跡は残らない。
//
// **トークンの値は出さない。** 出すのは種類（発行した edr_et_ / 共通 / 空）と、
// 断った理由だけ。端末名などは名乗りなので長さを切って載せる（9091 は
// 証明書なしで届く口で、誰でも好きな文字列を送れる）。量は enrollGate が
// 送信元ごとに 10 分あたり enrollMaxRefusals 回までに抑えている。
func logRefusedEnrollment(ctx context.Context, req *v1.EnrollRequest, token, requestedID string, err error) {
	slog.Warn("登録を断りました（登録トークンが通りません）",
		"reason", enrollRefusalReason(err),
		"token_kind", enrollTokenKind(token),
		"hostname", clipForLog(req.GetHostname()),
		"os", clipForLog(req.GetOsType()),
		"requested_id", requestedID,
		"peer", peerAddr(ctx),
	)
}

// enrollRefusalReason names why the store refused the token. The more specific
// errors wrap store.ErrInvalidEnrollmentToken, so they are checked first.
func enrollRefusalReason(err error) string {
	switch {
	case errors.Is(err, store.ErrLegacyEnrollmentDisabled):
		return "legacy_disabled"
	case errors.Is(err, store.ErrEnrollmentTokenExpired):
		return "expired"
	case errors.Is(err, store.ErrEnrollmentTokenExhausted):
		return "exhausted"
	case errors.Is(err, store.ErrEnrollmentTokenRevoked):
		return "revoked"
	default:
		return "invalid"
	}
}

// enrollTokenKind says which kind of token was presented, never the token.
func enrollTokenKind(token string) string {
	switch {
	case token == "":
		return "empty"
	case strings.HasPrefix(token, store.EnrollmentTokenPrefix):
		return "issued"
	default:
		return "legacy"
	}
}

// logFieldMax bounds a caller-supplied value in the log (bytes, cut on a rune
// boundary).
const logFieldMax = 128

func clipForLog(s string) string {
	if len(s) <= logFieldMax {
		return s
	}
	cut := logFieldMax
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}
