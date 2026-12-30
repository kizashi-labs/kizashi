package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/edr-platform/server/internal/store"
)

// defaultIngestDBPasswordFile: where the api leaves edr_ingest's password
// (cmd/api/ingestrole.go), on the ca_signer volume ingestion mounts read-only.
const defaultIngestDBPasswordFile = "/run/edr-signer/ingest-db-password"

// ingestDBPasswordWait bounds how long startup waits for the api to write the
// password (the api starts alongside ingestion). After that ingestion exits
// and compose restarts it.
var ingestDBPasswordWait = 2 * time.Minute

// ingestionDatabaseURL decides what ingestion connects as.
//
// **INGEST_DATABASE_URL があれば、専用の最小権限ロール edr_ingest で繋ぐ**
// （migration 560）。パスワードは DSN にも環境変数にも置かず、api が共有ボリュームに
// 置いたファイルから読む。この経路では DATABASE_URL（所有者）も PGPASSWORD も要らない
// —— compose はこの 2 つを ingestion に渡さない（envcheck の契約テストが固定）。
//
// INGEST_DATABASE_URL が無ければ以前の挙動（APP_DATABASE_URL、無ければ DATABASE_URL）
// で繋ぎ、**広い権限で動いていることを起動時に言う**。k8s など、まだ共有ボリュームで
// パスワードを受け取れない配備のための後方互換で、黙ってそうはしない。
func ingestionDatabaseURL(ctx context.Context) (string, error) {
	if dsn := os.Getenv("INGEST_DATABASE_URL"); dsn != "" {
		path := getEnv("INGEST_DB_PASSWORD_FILE", defaultIngestDBPasswordFile)
		u, err := store.RoleDSN(ctx, dsn, store.IngestRole, path, "INGEST_DATABASE_URL", ingestDBPasswordWait)
		if err != nil {
			return "", err
		}
		slog.Info("取り込みサービスは専用の最小権限ロールで DB に繋ぎます", "role", store.IngestRole)
		return u, nil
	}

	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		return "", fmt.Errorf("INGEST_DATABASE_URL も DATABASE_URL も設定されていません")
	}
	slog.Warn("取り込みサービスが、最小権限ロール（edr_ingest）ではなく広い権限で DB に繋いでいます。"+
		"INGEST_DATABASE_URL を設定し、ingestion に DATABASE_URL / PGPASSWORD（所有者）を渡さないこと",
		"using", map[bool]string{true: "APP_DATABASE_URL", false: "DATABASE_URL（所有者）"}[os.Getenv("APP_DATABASE_URL") != ""])
	return getEnv("APP_DATABASE_URL", dbURL), nil
}
