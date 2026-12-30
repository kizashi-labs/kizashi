package main

import (
	"context"
	"log/slog"

	"github.com/edr-platform/server/internal/store"
)

// defaultIngestDBPasswordFile is on the ca_signer volume, which only the api
// (read-write) and ingestion (read-only) mount.
const defaultIngestDBPasswordFile = "/run/edr-signer/ingest-db-password"

// defaultDetectDBPasswordFile is on the detect_db volume, which only the api
// (read-write) and detection (read-only) mount. It is deliberately not
// ca_signer: that volume also holds the CA signer's shared token, which
// detection has no business reaching.
const defaultDetectDBPasswordFile = "/run/edr-detect-db/detect-db-password"

// serviceRole is one service's own database login that the api provisions.
type serviceRole struct {
	role, envVar, defaultFile, label, migration string
}

var serviceRoles = []serviceRole{
	{store.IngestRole, "INGEST_DB_PASSWORD_FILE", defaultIngestDBPasswordFile, "取り込みサービス", "560"},
	{store.DetectRole, "DETECT_DB_PASSWORD_FILE", defaultDetectDBPasswordFile, "検知エンジン", "562"},
}

// provisionServiceRoles gives ingestion (edr_ingest, migration 560) and
// detection (edr_detect, migration 562) their own database logins, so that
// neither holds the owner's credentials. ownerURL is DATABASE_URL (the
// owner); appDB is reused when the two are the same connection.
//
// 失敗しても api は止めない。困るのはそのサービスで、繋がらないことを起動時に
// 大きく言って止まる（黙って所有者で繋ぎ直しはしない）。
func provisionServiceRoles(ctx context.Context, ownerURL, appURL string, appDB *store.DB) {
	var todo []serviceRole
	for _, r := range serviceRoles {
		if path := getEnv(r.envVar, r.defaultFile); path == "off" {
			slog.Info(r.label+"の専用 DB ロールは用意しません（"+r.envVar+"=off）", "role", r.role)
			continue
		}
		todo = append(todo, r)
	}
	if len(todo) == 0 {
		return
	}
	owner := appDB
	if appURL != ownerURL {
		o, err := store.Connect(ctx, ownerURL)
		if err != nil {
			slog.Error("専用 DB ロールを用意する所有者接続に失敗しました。ingestion / detection は専用ロールで繋げません",
				"error", err)
			return
		}
		defer o.Close()
		owner = o
	}
	for _, r := range todo {
		path := getEnv(r.envVar, r.defaultFile)
		ok, err := store.ProvisionRoleLogin(ctx, owner.Pool(), r.role, path)
		switch {
		case err != nil:
			slog.Error(r.label+"の DB ロールにパスワードを付けられません。専用ロールで繋げません",
				"role", r.role, "file", path, "error", err)
		case !ok:
			slog.Warn(r.label+"の DB ロールがまだありません（migration "+r.migration+" が未適用）", "role", r.role)
		default:
			slog.Info(r.label+"の DB ロールを用意しました（パスワードは共有ボリュームへ）",
				"role", r.role, "file", path)
		}
	}
}
