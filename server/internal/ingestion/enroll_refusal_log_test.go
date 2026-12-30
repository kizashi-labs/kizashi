package ingestion

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	v1 "github.com/edr-platform/proto/agent/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/edr-platform/server/internal/store"
)

// captureLog sends the default slog logger to a buffer for the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

func enrollFrom(t *testing.T, srv *Server, ip, hostname, token string) error {
	t.Helper()
	ctx := peer.NewContext(context.Background(), &peer.Peer{Addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 51234}})
	ctx = metadata.NewIncomingContext(ctx, metadata.Pairs("x-agent-id", installerID))
	_, err := srv.Enroll(ctx, &v1.EnrollRequest{
		EnrollmentToken: token, Hostname: hostname, OsType: "windows", Csr: testCSR(t),
	})
	return err
}

const refusalLine = "登録を断りました"

// 断った登録はログに残す。理由・トークンの種類・端末名・送信元を載せ、
// トークンの値は載せない。
func TestEnroll_RefusalIsLoggedWithoutTheToken(t *testing.T) {
	cases := []struct {
		name, token, reason, kind string
		err                       error
	}{
		{"共通トークンの停止", "legacy-secret-value-1234", "legacy_disabled", "legacy", store.ErrLegacyEnrollmentDisabled},
		{"期限切れ", store.EnrollmentTokenPrefix + "expired-secret-5678", "expired", "issued", store.ErrEnrollmentTokenExpired},
		{"使い切り", store.EnrollmentTokenPrefix + "used-secret-0000", "exhausted", "issued", store.ErrEnrollmentTokenExhausted},
		{"失効", store.EnrollmentTokenPrefix + "revoked-secret-9999", "revoked", "issued", store.ErrEnrollmentTokenRevoked},
		{"一致しない", "wrong-secret-4321", "invalid", "legacy", store.ErrInvalidEnrollmentToken},
		{"空", "", "invalid", "empty", store.ErrInvalidEnrollmentToken},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			buf := captureLog(t)
			st := newEnrollStore()
			st.tokenErr = c.err
			err := enrollFrom(t, &Server{store: st}, "198.51.100.7", "WIN-OLD01", c.token)
			if status.Code(err) != codes.PermissionDenied {
				t.Fatalf("code = %v, want PermissionDenied (err=%v)", status.Code(err), err)
			}
			out := buf.String()
			if !strings.Contains(out, refusalLine) {
				t.Fatalf("断った登録がログに無い:\n%s", out)
			}
			for _, want := range []string{
				"reason=" + c.reason, "token_kind=" + c.kind,
				"hostname=WIN-OLD01", "os=windows", "peer=198.51.100.7", "requested_id=" + installerID,
			} {
				if !strings.Contains(out, want) {
					t.Errorf("ログに %q が無い:\n%s", want, out)
				}
			}
			if c.token != "" && strings.Contains(out, c.token) {
				t.Errorf("ログにトークンの値が出ている:\n%s", out)
			}
			if strings.Contains(out, "secret") {
				t.Errorf("ログにトークンの一部が出ている:\n%s", out)
			}
		})
	}
}

// 通った登録と、確かめられなかった登録（DB に届かない）は「断った」と書かない。
// 後者を断ったと書くと、有効なトークンの端末を探しに行かせてしまう。
func TestEnroll_RefusalLogOnlyForRefusedTokens(t *testing.T) {
	t.Run("通った", func(t *testing.T) {
		buf := captureLog(t)
		if err := enrollFrom(t, &Server{store: newEnrollStore()}, "198.51.100.8", "WIN-OK", "tok"); err != nil {
			t.Fatalf("Enroll: %v", err)
		}
		if strings.Contains(buf.String(), refusalLine) {
			t.Errorf("通った登録を断ったと書いた:\n%s", buf.String())
		}
	})
	t.Run("確かめられない", func(t *testing.T) {
		buf := captureLog(t)
		st := newEnrollStore()
		st.tokenErr = errors.New("db down")
		err := enrollFrom(t, &Server{store: st}, "198.51.100.9", "WIN-DB", "tok")
		if status.Code(err) != codes.Unavailable {
			t.Fatalf("code = %v, want Unavailable", status.Code(err))
		}
		if strings.Contains(buf.String(), refusalLine) {
			t.Errorf("確かめられなかった登録を断ったと書いた:\n%s", buf.String())
		}
	})
}

// 名乗りの端末名は長さを切って載せる（9091 には証明書なしで誰でも届く）。
// 入口の「登録中」の行も同じ（トークンを確かめる前に出るので、こちらが先に溢れる）。
func TestEnroll_RefusalLogClipsTheHostname(t *testing.T) {
	buf := captureLog(t)
	st := newEnrollStore()
	st.badToken = true
	long := strings.Repeat("端", 200) // 600 バイト
	if err := enrollFrom(t, &Server{store: st}, "198.51.100.10", long, "x"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("code = %v", status.Code(err))
	}
	out := buf.String()
	if strings.Contains(out, long) {
		t.Fatalf("端末名が切られていない")
	}
	if !strings.Contains(out, strings.Repeat("端", 42)+"…") {
		t.Errorf("端末名が文字の境目で切られていない:\n%s", out)
	}
}

// 送信元が上限に達したら 1 回だけ「止めます」と書く。止めている間の要求は
// 登録の処理まで行かないので、断った行も止めた行も増えない。
func TestEnrollGate_LogsTheBlockOnce(t *testing.T) {
	buf := captureLog(t)
	st := newEnrollStore()
	st.badToken = true
	srv := &Server{store: st, enrollGate: newEnrollGate(4, 3, time.Hour)}
	for i := 0; i < 6; i++ {
		_ = enrollFrom(t, srv, "203.0.113.50", "WIN-BAD", "x")
	}
	out := buf.String()
	if n := strings.Count(out, "このアドレスからの登録を一時的に止めます"); n != 1 {
		t.Errorf("止めた行 = %d, want 1:\n%s", n, out)
	}
	if n := strings.Count(out, refusalLine); n != 3 {
		t.Errorf("断った行 = %d, want 3（上限まで）:\n%s", n, out)
	}
	if !strings.Contains(out, "peer=203.0.113.50") {
		t.Errorf("止めた行に送信元が無い:\n%s", out)
	}
}
