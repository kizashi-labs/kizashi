package natsstream

import (
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/nats-io/nats.go"
)

// AuthOptions は NATS へ認証して繋ぐための接続オプションを返す。
//
// 資格は環境変数 NATS_USER と、NATS_PASSWORD_FILE（compose の secrets。優先）
// または NATS_PASSWORD から読む。compose はサービスごとに
// 別の資格を渡し、NATS 側（deploy/nats/auth.conf）が subject ごとの
// publish／subscribe を絞る —— **commands.> に publish できるのは api だけ**。
//
// 2026-12-18 の見直し A1 まで NATS は無認証で、内部網の 1 コンテナ（frontend・
// grafana・各 exporter）かホスト上で 127.0.0.1:4222 に届く者が、commands.> へ
// 1 通 publish するだけで全端末へ isolate・kill_process・live response を流せた。
//
// NATS_USER が空なら資格を付けない（手元で素の nats-server に繋ぐ開発用）。
// そのときは警告を 1 行出す。認証を入れた NATS は資格の無い接続を断るので、
// 本番相当の構成で空のまま起動すれば Connect が失敗して止まる（黙って通らない）。
//
// service は接続名（NATS の /connz に出る）にも使う。
func AuthOptions(service string) []nats.Option {
	// 受信箱（要求の応答と JetStream の push 配送先）の接頭辞をサービスごとに分ける。
	// 既定の `_INBOX.` を全員で共有すると、`_INBOX.>` を購読できる資格が他人の応答と
	// ingestion の commands の配送（ingestion-bridge）を受け取れる。auth.conf は
	// 他人の接頭辞の購読を断る。
	opts := []nats.Option{nats.Name("kizashi-" + service), nats.CustomInboxPrefix(InboxPrefix(service))}
	user := strings.TrimSpace(os.Getenv("NATS_USER"))
	if user == "" {
		slog.Warn("NATS_USER が未設定です。資格なしで NATS に繋ぎます"+
			"（認証を入れた NATS では接続が拒否されます。docs/ops/NATSの認証の移行手順.md）",
			"service", service)
		return opts
	}
	pass, err := password()
	if err != nil {
		// 読めないまま空のパスワードで繋ぐと「認証に失敗しました」としか出ず、
		// 原因（ファイルが無い・権限）が消える。ここで止める。
		slog.Error("NATS のパスワードを読めません", "service", service, "error", err)
		os.Exit(1)
	}
	return append(opts, nats.UserInfo(user, pass))
}

// password は NATS_PASSWORD_FILE（compose の secrets）を優先し、無ければ
// NATS_PASSWORD を読む。ファイルの末尾の改行は落とす。
func password() (string, error) {
	if path := strings.TrimSpace(os.Getenv("NATS_PASSWORD_FILE")); path != "" {
		b, err := os.ReadFile(path) // #nosec G304 G703 -- 運用者が compose で渡す固定のパス（/run/secrets/…）
		if err != nil {
			return "", fmt.Errorf("NATS_PASSWORD_FILE=%s: %w", path, err)
		}
		p := strings.TrimRight(string(b), "\r\n")
		if p == "" {
			return "", fmt.Errorf("NATS_PASSWORD_FILE=%s が空です", path)
		}
		return p, nil
	}
	return os.Getenv("NATS_PASSWORD"), nil
}

// InboxPrefix はサービスの受信箱の接頭辞（deploy/nats/auth.conf と揃えること）。
func InboxPrefix(service string) string { return "_INBOX_" + service }
