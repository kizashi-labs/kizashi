package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/edr-platform/server/internal/store"
)

// defaultDetectDBPasswordFile: where the api leaves edr_detect's password
// (cmd/api/servicerole.go), on the detect_db volume detection mounts read-only.
const defaultDetectDBPasswordFile = "/run/edr-detect-db/detect-db-password"

// detectDBPasswordWait bounds how long startup waits for the api to write the
// password (the api starts alongside detection). After that detection exits
// and compose restarts it.
var detectDBPasswordWait = 2 * time.Minute

// detectionDatabaseURL decides what the detection engine connects as.
//
// **DETECT_DATABASE_URL があれば、専用ロール edr_detect で繋ぐ**（migration 562。
// 認証・資格情報の表に届かない）。パスワードは DSN にも環境変数にも置かず、api が
// 共有ボリュームに置いたファイルから読む。この経路では DATABASE_URL（所有者）も
// PGPASSWORD も要らない —— compose はこの 2 つを detection に渡さない（envcheck の
// 契約テストが固定）。
//
// DETECT_DATABASE_URL が無ければ以前の挙動（APP_DATABASE_URL、無ければ
// DATABASE_URL）で繋ぎ、**広い権限で動いていることを起動時に言う**。k8s など、
// まだ共有ボリュームでパスワードを受け取れない配備のための後方互換。
func detectionDatabaseURL(ctx context.Context) (string, error) {
	if dsn := os.Getenv("DETECT_DATABASE_URL"); dsn != "" {
		path := getEnv("DETECT_DB_PASSWORD_FILE", defaultDetectDBPasswordFile)
		u, err := store.RoleDSN(ctx, dsn, store.DetectRole, path, "DETECT_DATABASE_URL", detectDBPasswordWait)
		if err != nil {
			return "", err
		}
		slog.Info("検知エンジンは専用ロールで DB に繋ぎます（認証・資格情報の表には届きません）", "role", store.DetectRole)
		return u, nil
	}

	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		return "", fmt.Errorf("DETECT_DATABASE_URL も DATABASE_URL も設定されていません")
	}
	slog.Warn("検知エンジンが、専用ロール（edr_detect）ではなく広い権限で DB に繋いでいます。"+
		"DETECT_DATABASE_URL を設定し、detection に DATABASE_URL / PGPASSWORD（所有者）を渡さないこと",
		"using", map[bool]string{true: "APP_DATABASE_URL", false: "DATABASE_URL（所有者）"}[os.Getenv("APP_DATABASE_URL") != ""])
	return getEnv("APP_DATABASE_URL", dbURL), nil
}
