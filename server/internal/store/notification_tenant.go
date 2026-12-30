package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// NotificationTenantOf returns the lookup notification.Dispatcher uses to send
// an alert only to channels of the alert's tenant (migration 497).
//
// The alert's tenant is its endpoint's tenant where it has one: alerts written
// by background workers can carry the column default rather than the agent's
// tenant. "cspm-<account>" notifications take the cloud account's tenant.
// Anything unresolved returns "" — the default tenant's channels — rather than
// every channel.
//
// The lookup runs as the system: it is called from background goroutines that
// name no tenant, and alerts' RLS is fail-closed.
func NotificationTenantOf(pool *pgxpool.Pool) func(ctx context.Context, alertID string) string {
	return func(ctx context.Context, alertID string) string {
		if pool == nil || alertID == "" {
			return ""
		}
		ctx = WithSystemAccess(ctx)
		var tenant string
		if acct, ok := strings.CutPrefix(alertID, "cspm-"); ok {
			if err := pool.QueryRow(ctx,
				`SELECT COALESCE(tenant_id::text, '') FROM cspm_accounts WHERE id::text = $1`, acct).Scan(&tenant); err != nil {
				return ""
			}
			return tenant
		}
		// ★主キーで引く。`a.id::text = $1` と書くと索引が使えず、alerts を
		// 毎回全部読む（検証 EC2 で 0.69〜0.84s・約 16 万バッファ。uuid で
		// 比べると 0.197ms・9 バッファ。台帳 P4-39）。これはアラートごとに
		// 呼ばれる。UUID として読めない値は、以前と同じく 0 行＝空のテナント。
		id, isUUID := AlertIDAsUUID(alertID)
		if !isUUID {
			return ""
		}
		if err := pool.QueryRow(ctx, `
			SELECT COALESCE(ag.tenant_id::text, a.tenant_id::text, '')
			  FROM alerts a LEFT JOIN agents ag ON ag.id = a.agent_id
			 WHERE a.id = $1::uuid`, id.String()).Scan(&tenant); err != nil {
			return ""
		}
		return tenant
	}
}

// EventTenantOf returns the lookup EventForwarder uses to deliver a NATS event
// only to webhooks of the event's tenant (migration 498).
//
// The payloads on alerts.new / agent.* / incident.* are not uniform; the lookup
// takes, in order, an explicit tenant_id, the endpoint (agent_id, or id on
// agent.*), the alert (alert_id, or id on alerts.*) and the incident
// (incident_id, or id on incident.*). Unresolved returns "" — the default
// tenant's webhooks only, never every webhook.
func EventTenantOf(pool *pgxpool.Pool) func(ctx context.Context, subject string, payload []byte) string {
	alertTenant := NotificationTenantOf(pool)
	return func(ctx context.Context, subject string, payload []byte) string {
		if pool == nil {
			return ""
		}
		var m map[string]any
		if json.Unmarshal(payload, &m) != nil {
			return ""
		}
		str := func(k string) string {
			s, _ := m[k].(string)
			return s
		}
		if t := str("tenant_id"); t != "" {
			return t
		}
		ctx = WithSystemAccess(ctx)
		lookup := func(q, id string) string {
			var t string
			if err := pool.QueryRow(ctx, q, id).Scan(&t); err != nil {
				return ""
			}
			return t
		}
		const agentQ = `SELECT COALESCE(tenant_id::text, '') FROM agents WHERE id::text = $1`
		const incidentQ = `SELECT COALESCE(tenant_id::text, '') FROM incidents WHERE id::text = $1`
		switch {
		case str("agent_id") != "":
			return lookup(agentQ, str("agent_id"))
		case str("alert_id") != "":
			return alertTenant(ctx, str("alert_id"))
		case str("incident_id") != "":
			return lookup(incidentQ, str("incident_id"))
		case str("id") != "" && strings.HasPrefix(subject, "agent."):
			return lookup(agentQ, str("id"))
		case str("id") != "" && strings.HasPrefix(subject, "alerts."):
			return alertTenant(ctx, str("id"))
		case str("id") != "" && strings.HasPrefix(subject, "incident."):
			return lookup(incidentQ, str("id"))
		}
		return ""
	}
}

// AlertIDAsUUID は、alerts を主キーで引くために ID を UUID として読む。
// 読めなければ false —— **失敗ではなく「その ID のアラートは無い」という答え**で、
// 以前の `id::text = $1` が返していた 0 行と同じ意味になる。
//
// alerts を `id::text = $1` で引くと主キーの索引が使えず、毎回全部読む
// （台帳 P4-39。検証 EC2 の alerts 79 万行で 0.7s・16 万バッファ）。
// `uuid.Parse` の誤りをその場で捨てる代わりに、ここで「無い」を明示する。
func AlertIDAsUUID(id string) (uuid.UUID, bool) {
	u, err := uuid.Parse(id)
	return u, err == nil
}

// DefaultTenantID is the tenant migration 027 creates. An owner or an event
// with no known tenant belongs to it.
const DefaultTenantID = "00000000-0000-0000-0000-000000000001"

// errTenantRequired は、テナントで絞る store の操作にテナントが渡らなかったときの
// 失敗。空を「絞らない」と読むと全テナントの行が出るので、黙って進めない。
var errTenantRequired = errors.New("tenant_id is required")

// SameTenant compares two tenant IDs, reading "" as the default tenant: rows
// from before a tenant column existed, and events whose tenant could not be
// resolved. An unresolved event therefore matches the default tenant only.
func SameTenant(a, b string) bool {
	norm := func(t string) string {
		if t == "" {
			return DefaultTenantID
		}
		return strings.ToLower(t)
	}
	return norm(a) == norm(b)
}
