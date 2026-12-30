package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// SIEMTarget represents one SIEM forwarding destination.
type SIEMTarget struct {
	ID              string    `json:"id"`
	Name            string    `json:"name" binding:"required"`
	Type            string    `json:"type" binding:"required"`
	Host            string    `json:"host" binding:"required"`
	Port            int       `json:"port"`
	Protocol        string    `json:"protocol"`
	Token           string    `json:"token,omitempty"`
	TLSEnabled      bool      `json:"tls_enabled"`
	IndexName       string    `json:"index_name"`
	Enabled         bool      `json:"enabled"`
	MinSeverity     int       `json:"min_severity"`
	FilterRules     []string  `json:"filter_rules"`     // 空=全ルール対象、非空=ホワイトリスト
	FilterHostnames []string  `json:"filter_hostnames"` // 空=全端末対象、非空=ホワイトリスト
	FilterMitre     []string  `json:"filter_mitre"`     // 空=全MITREテクニック対象、非空=ホワイトリスト
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
	// TenantID is the owner (migration 500). Empty means the default tenant.
	TenantID string `json:"-"`
	// sentinel_logs だけが使う（migration 581）。Host は DCE、Token はシークレット。
	AzureTenantID  string `json:"azure_tenant_id"`
	AzureClientID  string `json:"azure_client_id"`
	DCRImmutableID string `json:"dcr_immutable_id"`
	StreamName     string `json:"stream_name"`
}

// SIEMStore handles SIEM target persistence.
type SIEMStore struct {
	pool *pgxpool.Pool
}

// NewSIEMStore creates a new SIEMStore.
func NewSIEMStore(db *DB) *SIEMStore {
	return &SIEMStore{pool: db.Pool()}
}

// List returns all SIEM targets.
func (s *SIEMStore) List(ctx context.Context) ([]*SIEMTarget, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, name, type, host, port, protocol, token,
		       tls_enabled, index_name, enabled, min_severity,
		       filter_rules, filter_hostnames, filter_mitre,
		       created_at, updated_at, COALESCE(tenant_id::text, ''),
		       azure_tenant_id, azure_client_id, dcr_immutable_id, stream_name
		FROM siem_targets ORDER BY name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var targets []*SIEMTarget
	for rows.Next() {
		t := &SIEMTarget{}
		if err := rows.Scan(
			&t.ID, &t.Name, &t.Type, &t.Host, &t.Port, &t.Protocol,
			&t.Token, &t.TLSEnabled, &t.IndexName, &t.Enabled, &t.MinSeverity,
			&t.FilterRules, &t.FilterHostnames, &t.FilterMitre,
			&t.CreatedAt, &t.UpdatedAt, &t.TenantID,
			&t.AzureTenantID, &t.AzureClientID, &t.DCRImmutableID, &t.StreamName,
		); err != nil {
			continue
		}
		targets = append(targets, t)
	}
	if targets == nil {
		targets = []*SIEMTarget{}
	}
	return targets, rows.Err()
}

// Create inserts a new SIEM target.
func (s *SIEMStore) Create(ctx context.Context, t *SIEMTarget) (*SIEMTarget, error) {
	out := &SIEMTarget{}
	if t.FilterRules == nil {
		t.FilterRules = []string{}
	}
	if t.FilterHostnames == nil {
		t.FilterHostnames = []string{}
	}
	if t.FilterMitre == nil {
		t.FilterMitre = []string{}
	}
	err := s.pool.QueryRow(ctx, `
		INSERT INTO siem_targets (name, type, host, port, protocol, token, tls_enabled, index_name, enabled, min_severity, filter_rules, filter_hostnames, filter_mitre, tenant_id,
		                          azure_tenant_id, azure_client_id, dcr_immutable_id, stream_name)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13, NULLIF($14, '')::uuid, $15,$16,$17,$18)
		RETURNING id, name, type, host, port, protocol, token, tls_enabled, index_name, enabled, min_severity, filter_rules, filter_hostnames, filter_mitre, created_at, updated_at,
		          azure_tenant_id, azure_client_id, dcr_immutable_id, stream_name`,
		t.Name, t.Type, t.Host, t.Port, t.Protocol, t.Token,
		t.TLSEnabled, t.IndexName, t.Enabled, t.MinSeverity,
		t.FilterRules, t.FilterHostnames, t.FilterMitre, t.TenantID,
		t.AzureTenantID, t.AzureClientID, t.DCRImmutableID, t.StreamName,
	).Scan(
		&out.ID, &out.Name, &out.Type, &out.Host, &out.Port, &out.Protocol,
		&out.Token, &out.TLSEnabled, &out.IndexName, &out.Enabled, &out.MinSeverity,
		&out.FilterRules, &out.FilterHostnames, &out.FilterMitre,
		&out.CreatedAt, &out.UpdatedAt,
		&out.AzureTenantID, &out.AzureClientID, &out.DCRImmutableID, &out.StreamName,
	)
	return out, err
}

// Update modifies an existing SIEM target.
func (s *SIEMStore) Update(ctx context.Context, id string, t *SIEMTarget) (*SIEMTarget, error) {
	out := &SIEMTarget{}
	if t.FilterRules == nil {
		t.FilterRules = []string{}
	}
	if t.FilterHostnames == nil {
		t.FilterHostnames = []string{}
	}
	if t.FilterMitre == nil {
		t.FilterMitre = []string{}
	}
	err := s.pool.QueryRow(ctx, `
		UPDATE siem_targets SET
		    name=$1, type=$2, host=$3, port=$4, protocol=$5, token=$6,
		    tls_enabled=$7, index_name=$8, enabled=$9, min_severity=$10,
		    filter_rules=$11, filter_hostnames=$12, filter_mitre=$13,
		    azure_tenant_id=$15, azure_client_id=$16, dcr_immutable_id=$17, stream_name=$18,
		    updated_at=NOW()
		WHERE id=$14::uuid
		RETURNING id, name, type, host, port, protocol, token, tls_enabled, index_name, enabled, min_severity, filter_rules, filter_hostnames, filter_mitre, created_at, updated_at,
		          azure_tenant_id, azure_client_id, dcr_immutable_id, stream_name`,
		t.Name, t.Type, t.Host, t.Port, t.Protocol, t.Token,
		t.TLSEnabled, t.IndexName, t.Enabled, t.MinSeverity,
		t.FilterRules, t.FilterHostnames, t.FilterMitre, id,
		t.AzureTenantID, t.AzureClientID, t.DCRImmutableID, t.StreamName,
	).Scan(
		&out.ID, &out.Name, &out.Type, &out.Host, &out.Port, &out.Protocol,
		&out.Token, &out.TLSEnabled, &out.IndexName, &out.Enabled, &out.MinSeverity,
		&out.FilterRules, &out.FilterHostnames, &out.FilterMitre,
		&out.CreatedAt, &out.UpdatedAt,
		&out.AzureTenantID, &out.AzureClientID, &out.DCRImmutableID, &out.StreamName,
	)
	return out, err
}

// ListForTenant returns one tenant's SIEM targets. siem_targets had no tenant
// column before migration 500, and List's callers returned every tenant's
// targets (host and HEC token).
func (s *SIEMStore) ListForTenant(ctx context.Context, tenantID string) ([]*SIEMTarget, error) {
	all, err := s.List(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*SIEMTarget, 0, len(all))
	for _, t := range all {
		if SameTenant(t.TenantID, tenantID) {
			out = append(out, t)
		}
	}
	return out, nil
}

// OwnedBy reports whether SIEM target id belongs to tenantID.
func (s *SIEMStore) OwnedBy(ctx context.Context, id, tenantID string) bool {
	var tenant string
	err := s.pool.QueryRow(ctx,
		`SELECT COALESCE(tenant_id::text, '') FROM siem_targets WHERE id::text = $1`, id).Scan(&tenant)
	return err == nil && SameTenant(tenant, tenantID)
}

// Delete removes a SIEM target.
func (s *SIEMStore) Delete(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM siem_targets WHERE id=$1::uuid`, id)
	return err
}
