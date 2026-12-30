package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/edr-platform/server/internal/casigner"
	"github.com/edr-platform/server/internal/cert"
	"github.com/edr-platform/server/internal/safego"
	"github.com/edr-platform/server/internal/store"
)

// startCASigner opens the internal-only signing endpoint ingestion asks for
// agent and server certificates (internal/casigner). **CA の秘密鍵を持つのは
// api だけ**で、ingestion（インターネットに面している）には渡さない。
//
// CA_SIGNER_ADDR（既定 :8092）は compose で `ports:` に書かないこと —— ホストに
// 公開すると、共有鍵だけが守りになる。契約テスト（casigner）が固定している。
// "off" で起動しない（ingestion を動かさない構成向け）。
func startCASigner(ctx context.Context, agentStore *store.AgentStore) {
	addr := getEnv("CA_SIGNER_ADDR", casigner.DefaultAddr)
	if addr == "off" {
		slog.Warn("CA 署名口を起動しません（CA_SIGNER_ADDR=off）。端末の登録と証明書の更新はできません")
		return
	}
	// 署名に使う CA は、エージェントに配る ca.crt（CERT_DIR、NewCAManager が
	// 無ければ作る）と同じもの。CA_CERT_FILE / CA_KEY_FILE があればそちら。
	certDir := getEnv("CERT_DIR", "./certs")
	caCertFile := getEnv("CA_CERT_FILE", filepath.Join(certDir, "ca.crt"))
	caKeyFile := getEnv("CA_KEY_FILE", filepath.Join(certDir, "ca.key"))

	// **CA が無ければここで作る。** 署名口は CA が在ることを前提にするので、作るのを
	// ほかの配線に頼らない（以前は wire_noncore.go だけが作り、その中身を持たない公開版の
	// 新しい配備では、署名口が 500 を返し続けて ingestion が起動できなかった）。
	// 既にあれば読むだけ。場所を明示された CA（CA_CERT_FILE / CA_KEY_FILE）は運用者の
	// 物なので作らない。
	if os.Getenv("CA_CERT_FILE") == "" && os.Getenv("CA_KEY_FILE") == "" {
		if _, err := cert.NewCAManager(certDir); err != nil {
			slog.Error("端末証明書の CA を用意できません。端末の登録と証明書の更新はできません", "error", err)
		}
	}

	token, err := casigner.ServerToken()
	if err != nil {
		slog.Error("CA 署名口の共有鍵を用意できません。署名口を起動しないため、端末の登録と証明書の更新はできません",
			"error", err)
		return
	}
	hosts, err := cert.ParseTLSHosts(os.Getenv("INGESTION_TLS_HOSTS"))
	if err != nil {
		// 取り込み口のサーバ証明書を発行しないだけで、端末証明書の署名は続ける。
		slog.Error("INGESTION_TLS_HOSTS を読めません。取り込み口のサーバ証明書は発行しません", "error", err)
		hosts = nil
	}
	signer, err := casigner.NewServer(token,
		casigner.StoreSigner(agentStore, caCertFile, caKeyFile),
		casigner.StoreCALoader(caCertFile, caKeyFile),
		hosts)
	if err != nil {
		slog.Error("CA 署名口を起動できません", "error", err)
		return
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           signer.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
	safego.Go("api.casigner-shutdown", func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	})
	go func() {
		slog.Info("CA 署名口を起動しました（内部ネットワーク専用）", "addr", addr, "server_cert_hosts", hosts)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("CA 署名口が停止しました。端末の登録と証明書の更新はできません", "error", err)
		}
	}()
}
