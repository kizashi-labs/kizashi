package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// SoftwareEntry represents one installed application on an endpoint.
type SoftwareEntry struct {
	ID          string    `json:"id"`
	AgentID     string    `json:"agent_id"`
	Name        string    `json:"name"`
	Version     string    `json:"version,omitempty"`
	Vendor      string    `json:"vendor,omitempty"`
	InstallDate string    `json:"install_date,omitempty"`
	InstallPath string    `json:"install_path,omitempty"`
	ReportedAt  time.Time `json:"reported_at"`
}

// SoftwareInventoryStore manages endpoint software inventory.
type SoftwareInventoryStore struct {
	pool *pgxpool.Pool
}

func NewSoftwareInventoryStore(db *DB) *SoftwareInventoryStore {
	return &SoftwareInventoryStore{pool: db.Pool()}
}

// ListByAgent returns all software entries for the given agent.
//
// **分離の本体は endpoint_software 自身の方針です** (migration 462:
// tenant_id + ENABLE/FORCE ROW LEVEL SECURITY)。agents との JOIN は
// #937 で「agents の方針から借りる」ために入れたもので、いまは 2 つ目の
// 独立した門として残しています —— 片方が消えても、もう片方が残ります。
// 実際に migration の内容が別の migration に静かに巻き戻された例があるので
// (460/461)、方針が 1 つ消えただけで全テナントに開くのは避けます。
func (s *SoftwareInventoryStore) ListByAgent(ctx context.Context, agentID string) ([]*SoftwareEntry, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT sw.id, sw.agent_id::text, sw.name,
		       COALESCE(sw.version,''), COALESCE(sw.vendor,''),
		       COALESCE(sw.install_date,''), COALESCE(sw.install_path,''),
		       sw.reported_at
		FROM endpoint_software sw
		JOIN agents a ON a.id = sw.agent_id
		WHERE sw.agent_id = $1::uuid
		ORDER BY sw.name ASC`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var items []*SoftwareEntry
	for rows.Next() {
		sw := &SoftwareEntry{}
		if err := rows.Scan(
			&sw.ID, &sw.AgentID, &sw.Name,
			&sw.Version, &sw.Vendor,
			&sw.InstallDate, &sw.InstallPath, &sw.ReportedAt,
		); err != nil {
			continue
		}
		items = append(items, sw)
	}
	// 部分結果を完全な一覧として返さない（scan_truncation_guard_test.go 参照）
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if items == nil {
		items = []*SoftwareEntry{}
	}
	return items, nil
}

// SoftwareSearchMaxLimit は 1 リクエストで返す上限です。
const SoftwareSearchMaxLimit = 5000

// SearchAcrossAgents returns software entries across endpoints, optionally
// filtered by name.
//
// **q が空のときは絞り込みを行わず全件（limit まで）を返します。** 「古い
// ソフトウェア」「ライセンス追跡」のように一覧そのものが必要な画面があり、
// 検索語を要求すると成立しません。
//
// **テナント分離は 2 段です。** endpoint_software 自身が tenant_id と
// 方針を持ち (migration 462)、そのうえで agents と JOIN しています。
// #937 の時点では前者が無く、JOIN だけが唯一の門でした（016 で作られた
// まま 027 の multi-tenant 化から漏れていたため）。どちらか片方でも
// 分離は成立しますが、両方残すことで「方針が 1 つ消えた」ときに
// 全テナントへ開かないようにしています。
func (s *SoftwareInventoryStore) SearchAcrossAgents(ctx context.Context, q string, limit int) ([]*SoftwareEntry, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > SoftwareSearchMaxLimit {
		limit = SoftwareSearchMaxLimit
	}
	rows, err := s.pool.Query(ctx, `
		SELECT sw.id, sw.agent_id::text, sw.name,
		       COALESCE(sw.version,''), COALESCE(sw.vendor,''),
		       COALESCE(sw.install_date,''), COALESCE(sw.install_path,''),
		       sw.reported_at
		FROM endpoint_software sw
		JOIN agents a ON a.id = sw.agent_id
		WHERE $1::text = '' OR sw.name ILIKE '%' || $1::text || '%'
		ORDER BY sw.name, sw.reported_at DESC
		LIMIT $2`, q, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var items []*SoftwareEntry
	for rows.Next() {
		sw := &SoftwareEntry{}
		if err := rows.Scan(
			&sw.ID, &sw.AgentID, &sw.Name,
			&sw.Version, &sw.Vendor,
			&sw.InstallDate, &sw.InstallPath, &sw.ReportedAt,
		); err != nil {
			continue
		}
		items = append(items, sw)
	}
	// 部分結果を完全な一覧として返さない（scan_truncation_guard_test.go 参照）
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if items == nil {
		items = []*SoftwareEntry{}
	}
	return items, nil
}

// UpsertBatch replaces all software for an agent (full refresh from agent report).
func (s *SoftwareInventoryStore) UpsertBatch(ctx context.Context, agentID string, items []*SoftwareEntry) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	// Record what this report contains. The refresh below is destructive — every
	// row for the agent is deleted and re-inserted — so without a snapshot there
	// is nothing left of yesterday to compare tomorrow's report against, and the
	// software diff endpoint can only ever answer "nothing changed".
	//
	// Inside the transaction on purpose: a snapshot that survived a failed
	// refresh would describe an inventory the database does not hold. Its
	// position relative to the DELETE is immaterial — the contents come from
	// items, not from the rows being replaced.
	snapshot := make([]SoftwareItem, 0, len(items))
	for _, sw := range items {
		if sw == nil {
			continue
		}
		snapshot = append(snapshot, SoftwareItem{Name: sw.Name, Version: sw.Version})
	}
	if err := RecordSoftwareSnapshot(ctx, tx, agentID, snapshot); err != nil {
		return err
	}

	// Remove old entries for this agent
	if _, err := tx.Exec(ctx,
		"DELETE FROM endpoint_software WHERE agent_id = $1::uuid", agentID,
	); err != nil {
		return err
	}

	// **tenant_id は agents から引きます** (migration 462)。値を引数で受けると、
	// 呼び出し側がどこかで取り違えたときに他テナントの行が作れます。端末が
	// どのテナントのものかは agents が持っているので、そこから写します。
	//
	// **0 行 INSERT を成功と読みません。** SELECT が 1 行も返さないのは
	// 「その端末を引けなかった」ときで、RLS 下では *他テナントの端末* や
	// *テナントを名乗っていない接続* がこれに当たります。エラーを返さないと、
	// この関数は「記録しました」と答えたまま 1 件も書いていないことになります
	// —— ソフトウェア一覧は脆弱性の突き合わせ元なので、そのぶんが丸ごと
	// 「入っていないソフト」になります。
	for _, sw := range items {
		ct, err := tx.Exec(ctx, `
			INSERT INTO endpoint_software
			  (agent_id, tenant_id, name, version, vendor, install_date, install_path)
			SELECT a.id, a.tenant_id, $2::text, $3::text, $4::text, $5::text, $6::text
			  FROM agents a
			 WHERE a.id = $1::uuid
			ON CONFLICT (agent_id, name, version) DO UPDATE
			SET vendor=EXCLUDED.vendor, install_date=EXCLUDED.install_date,
			    install_path=EXCLUDED.install_path, reported_at=NOW()`,
			agentID, sw.Name, sw.Version, sw.Vendor, sw.InstallDate, sw.InstallPath,
		)
		if err != nil {
			return fmt.Errorf("ソフトウェア %s %s を記録できませんでした: %w", sw.Name, sw.Version, err)
		}
		if ct.RowsAffected() == 0 {
			return fmt.Errorf(
				"ソフトウェア %s %s を記録できませんでした: 端末 %s を引けません"+
					"（テナントを名乗っていないか、他テナントの端末です）",
				sw.Name, sw.Version, agentID)
		}
	}
	return tx.Commit(ctx)
}

// DeleteEntry removes a single software entry.
func (s *SoftwareInventoryStore) DeleteEntry(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, "DELETE FROM endpoint_software WHERE id=$1", id)
	return err
}
