package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// IngestRole is the least-privilege role the ingestion service connects as
// (migration 560).
const IngestRole = "edr_ingest"

// DetectRole is the role the detection engine connects as (migration 562):
// edr_app's reach minus the authentication and credential tables.
const DetectRole = "edr_detect"

// loginRoles: the only roles ProvisionRoleLogin will ALTER. The name goes into
// ALTER ROLE unquoted, so it is never taken from outside this package.
var loginRoles = map[string]bool{IngestRole: true, DetectRole: true}

// ingestPasswordRe: the only shape ProvisionRoleLogin writes and accepts. It
// is embedded in ALTER ROLE (which takes no parameters), so anything else is
// refused rather than quoted.
var ingestPasswordRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ProvisionRoleLogin gives role (a NOLOGIN role a migration created: edr_ingest
// 560, edr_detect 562) a password and LOGIN, and leaves the password in
// passwordFile for the service that connects as it. role must be one of the
// constants in this package.
//
// **ingestion / detection には所有者の資格情報を渡さない。** 以前の compose は両方に
// スーパーユーザ edr のパスワード（PGPASSWORD）を渡していた。いまは api（所有者の
// 接続を持つ）が起動のたびにここで各ロールのパスワードを付け、ロールごとの共有
// ボリューム（相手のサービスは読み取りのみ）に置く。運用者の手作業は要らない。
//
//   - パスワードはファイルが正。無ければ作る（一時ファイルに書いて link で置く
//     ので、同時に 2 つ起動しても片方の値だけが残り、書きかけは読まれない）
//   - 毎回 ALTER ROLE で付け直す。DB をバックアップから戻した・ロールを作り直した
//     ときも、次の起動でサービスが繋がる状態に戻る
//   - ロールが無い（その migration より前）なら何もしない（false を返す）
//
// owner は所有者（CREATEROLE を持つ）の接続であること。
func ProvisionRoleLogin(ctx context.Context, owner *pgxpool.Pool, role, passwordFile string) (bool, error) {
	if !loginRoles[role] {
		return false, fmt.Errorf("%q は配布の対象のロールではありません", role)
	}
	var exists bool
	if err := owner.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, role).
		Scan(&exists); err != nil {
		return false, fmt.Errorf("%s の有無を確かめられません: %w", role, err)
	}
	if !exists {
		return false, nil
	}
	pw, err := loadOrCreateRolePassword(role, passwordFile)
	if err != nil {
		return false, err
	}
	// ALTER ROLE は引数を取らない。値は上の正規表現で 16 進 64 文字に限っている。
	if _, err := owner.Exec(ctx, fmt.Sprintf(`ALTER ROLE %s WITH LOGIN PASSWORD '%s'`, role, pw)); err != nil {
		return false, fmt.Errorf("%s にパスワードを付けられません: %w", role, err)
	}
	return true, nil
}

// ReadRolePassword is the connecting service's side: the password
// ProvisionRoleLogin left in passwordFile for role.
func ReadRolePassword(role, passwordFile string) (string, error) {
	// #nosec G304 -- 運用者が compose / 環境変数で指定するパス。
	b, err := os.ReadFile(passwordFile)
	if err != nil {
		return "", err
	}
	pw := strings.TrimSpace(string(b))
	if !ingestPasswordRe.MatchString(pw) {
		return "", fmt.Errorf("%s: %s のパスワードの形ではありません（16 進 64 文字）", passwordFile, role)
	}
	return pw, nil
}

func loadOrCreateRolePassword(role, path string) (string, error) {
	if pw, err := ReadRolePassword(role, path); err == nil {
		return pw, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	pw := hex.EncodeToString(buf)

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", fmt.Errorf("%s のパスワードの置き場を作れません: %w", role, err)
	}
	tmp, err := os.CreateTemp(dir, ".role-db-*")
	if err != nil {
		return "", fmt.Errorf("%s のパスワードを書けません: %w", role, err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	// 0644: ingestion / detection のイメージは nobody で動くことがある。
	// ボリュームはロールごとに分け、載せるのは api とそのサービスだけ
	// （compose 契約テストが固定している）。
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if _, err := tmp.WriteString(pw + "\n"); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ReadRolePassword(role, path)
		}
		return "", fmt.Errorf("%s のパスワードを置けません: %w", role, err)
	}
	return pw, nil
}

// RoleDSN turns dsn (postgres://<role>@host/db, no password) into a usable
// DSN for role by reading the password ProvisionRoleLogin leaves in
// passwordFile. The api writes that file as it starts alongside the service,
// so a missing file is waited for up to wait; any other problem is returned at
// once. A password written into dsn itself is refused: it would sit in the
// container's environment, which is what the file exists to avoid.
func RoleDSN(ctx context.Context, dsn, role, passwordFile, envName string, wait time.Duration) (string, error) {
	u, err := url.Parse(dsn)
	if err != nil || u.User == nil || u.User.Username() == "" {
		return "", fmt.Errorf("%s を読めません（postgres://<ユーザー>@<ホスト>/<DB> の形）", envName)
	}
	if _, has := u.User.Password(); has {
		return "", fmt.Errorf("%s にパスワードを書かないでください（%s から読みます）", envName, passwordFile)
	}
	if u.User.Username() != role {
		return "", fmt.Errorf("%s のユーザーが %s です。%s で繋いでください", envName, u.User.Username(), role)
	}
	deadline := time.Now().Add(wait)
	step := time.Second
	for {
		pw, err := ReadRolePassword(role, passwordFile)
		if err == nil {
			u.User = url.UserPassword(role, pw)
			return u.String(), nil
		}
		if !errors.Is(err, os.ErrNotExist) || time.Now().After(deadline) {
			return "", fmt.Errorf("%s のパスワードを読めません（api が %s に置く）: %w", role, passwordFile, err)
		}
		slog.Info("api が DB パスワードを置くのを待っています", "role", role, "file", passwordFile, "retry_in", step)
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(step):
		}
		if step < 10*time.Second {
			step *= 2
		}
	}
}
