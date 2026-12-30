package store

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ネットワークフォレンジクス（/forensics/network の画面）。
//
// 材料は events の network と dns だけで、**新しく集めるものは無い**。
// 端末が送る接続のイベント（宛先・ポート・プロセス・利用者・時刻）を、端末・
// 宛先・プロセスで絞って並べる。
//
// ★**通信量・継続時間・パケットは無い。** 検証 EC2 で 24 時間ぶん（約 5.2 万件、
// 4 台）を測ったところ、bytes_sent / bytes_recv は**全件 0** だった
// （2026-12-08）。端末は接続の開始を 1 件として送るだけで、量を数えていない。
// だから量で並べる・量で「持ち出し」を判定する、はしない（0 を並べると
// 「通信が無かった」と読まれる）。
//
// ★**宛先が分からない接続がある。** Linux の 1 台では 53% が宛先 `::`・ポート 0
// だった（同日）。行は消さずに返し、件数を `unknown_destination` で別に出す。
// 上位の宛先からは外す（`::` が 1 位になると、それが一番の通信先に見える）。

// NetworkForensicsRanges は受け付ける期間。上限を 7 日にするのは、1 日 5 万件の
// 規模で数える件数を抑えるため。
var NetworkForensicsRanges = map[string]time.Duration{
	"1h":  time.Hour,
	"6h":  6 * time.Hour,
	"24h": 24 * time.Hour,
	"7d":  7 * 24 * time.Hour,
}

const (
	NetworkForensicsDefaultLimit = 500
	NetworkForensicsMaxLimit     = 2000
)

// ip の絞りは前方一致。IP に現れる文字だけを通すので、LIKE の % や _ は
// 入らない（エスケープの要らない形に閉じる）。
var netForensicsIPRe = regexp.MustCompile(`^[0-9A-Fa-f.:]{1,45}$`)

// NetworkForensicsFilter は画面から来る絞り。空の項目は絞らない。
type NetworkForensicsFilter struct {
	Range   string
	AgentID string
	IP      string // 送信元か宛先の前方一致
	// DstIP は宛先の完全一致。「同じ宛先への接続」をたどるときに使う（IP の前方一致だと
	// 10.0.0.1 が 10.0.0.10 や、送信元が一致しただけの接続まで拾う）。
	DstIP   string
	Port    int    // 宛先ポート。0 は絞らない
	Process string // プロセス名の完全一致（大文字小文字は区別しない）
	Query   string // DNS の問い合わせ名の部分一致
	Limit   int
}

// NetworkForensicsInputError は利用者が直せる誤り（400 にする）。
type NetworkForensicsInputError struct{ Msg string }

func (e *NetworkForensicsInputError) Error() string { return e.Msg }

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// Normalize は絞りを検査し、期間の長さを返す。DB に届く前に断る分。
func (f *NetworkForensicsFilter) Normalize() (time.Duration, error) {
	if f.Range == "" {
		f.Range = "24h"
	}
	d, ok := NetworkForensicsRanges[f.Range]
	if !ok {
		return 0, &NetworkForensicsInputError{Msg: "range は 1h・6h・24h・7d のどれかです"}
	}
	f.AgentID = strings.TrimSpace(f.AgentID)
	if f.AgentID != "" && !uuidRe.MatchString(f.AgentID) {
		return 0, &NetworkForensicsInputError{Msg: "agent_id は端末の ID（UUID）です"}
	}
	f.IP = strings.TrimSpace(f.IP)
	if f.IP != "" && !netForensicsIPRe.MatchString(f.IP) {
		return 0, &NetworkForensicsInputError{Msg: "ip は IP アドレスか、その先頭部分です（数字・英字 a〜f・. と : だけ）"}
	}
	f.DstIP = strings.TrimSpace(f.DstIP)
	if f.DstIP != "" && !netForensicsIPRe.MatchString(f.DstIP) {
		return 0, &NetworkForensicsInputError{Msg: "dst_ip は IP アドレスです（数字・英字 a〜f・. と : だけ）"}
	}
	if f.Port < 0 || f.Port > 65535 {
		return 0, &NetworkForensicsInputError{Msg: "port は 1〜65535 です"}
	}
	f.Process = strings.TrimSpace(f.Process)
	if len(f.Process) > 260 {
		return 0, &NetworkForensicsInputError{Msg: "process が長すぎます"}
	}
	f.Query = strings.TrimSpace(f.Query)
	if len(f.Query) > 253 {
		return 0, &NetworkForensicsInputError{Msg: "q が長すぎます"}
	}
	switch {
	case f.Limit == 0:
		f.Limit = NetworkForensicsDefaultLimit
	case f.Limit < 0 || f.Limit > NetworkForensicsMaxLimit:
		return 0, &NetworkForensicsInputError{Msg: fmt.Sprintf("limit は 1〜%d です", NetworkForensicsMaxLimit)}
	}
	return d, nil
}

// ParseNetworkForensicsPort は空なら 0、数字でなければ誤り。
func ParseNetworkForensicsPort(s string) (int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, &NetworkForensicsInputError{Msg: "port は 1〜65535 です"}
	}
	return n, nil
}

// ParseNetworkForensicsLimit は空なら 0（既定値）、数字でなければ誤り。
func ParseNetworkForensicsLimit(s string) (int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 {
		return 0, &NetworkForensicsInputError{Msg: fmt.Sprintf("limit は 1〜%d です", NetworkForensicsMaxLimit)}
	}
	return n, nil
}

// unknownDst は宛先が分からない接続の条件（`::`・空・0.0.0.0、またはポート 0）。
const unknownDst = `(COALESCE(e.raw_data->>'dst_ip','') IN ('', '::', '0.0.0.0')
	 OR COALESCE(NULLIF(e.raw_data->>'dst_port',''),'0') = '0')`

// networkWhere は network と dns の共通の WHERE の条件を組む。$1 はテナント、$2 は起点。
//
// ★各 SELECT は FROM 句を文字列の中に直に書き、この条件だけを連結すること。FROM ごと
// 連結すると、SELECT の照合試験（select_contract_test.go）が連結の前半だけを準備して
// 「表 e が無い」と読む（CI で 1 度落ちた）。
func networkWhere(eventType string, f NetworkForensicsFilter, since time.Time, tenant string) (string, []any) {
	args := []any{tenant, since}
	conds := []string{
		"a.tenant_id = $1::uuid",
		"e.time >= $2",
		"e.event_type = '" + eventType + "'", // 呼び手が定数だけを渡す
	}
	add := func(cond string, v any) {
		args = append(args, v)
		conds = append(conds, strings.ReplaceAll(cond, "$n", "$"+strconv.Itoa(len(args))))
	}
	if f.AgentID != "" {
		add("e.agent_id = $n::uuid", f.AgentID)
	}
	if f.Process != "" {
		add("lower(COALESCE(e.raw_data->>'process_name','')) = lower($n::text)", f.Process)
	}
	if eventType == "network" {
		if f.IP != "" {
			// 前方一致。文字は Normalize で IP の文字に閉じてある。
			add("(COALESCE(e.raw_data->>'dst_ip','') LIKE $n::text || '%' OR COALESCE(e.raw_data->>'src_ip','') LIKE $n::text || '%')", f.IP)
		}
		if f.DstIP != "" {
			add("COALESCE(e.raw_data->>'dst_ip','') = $n::text", f.DstIP)
		}
		if f.Port > 0 {
			add("e.raw_data->>'dst_port' = $n::text", strconv.Itoa(f.Port))
		}
	} else if f.Query != "" {
		add("strpos(lower(COALESCE(e.raw_data->>'query','')), lower($n::text)) > 0", f.Query)
	}
	return strings.Join(conds, " AND "), args
}

// NetworkConnection は接続 1 件（events の network 1 行）。
type NetworkConnection struct {
	ID          string    `json:"id"`
	Time        time.Time `json:"time"`
	AgentID     string    `json:"agent_id"`
	Hostname    string    `json:"hostname"`
	SrcIP       string    `json:"src_ip"`
	SrcPort     int       `json:"src_port"`
	DstIP       string    `json:"dst_ip"`
	DstPort     int       `json:"dst_port"`
	Protocol    string    `json:"protocol"`
	Direction   string    `json:"direction"`
	PID         int64     `json:"pid"`
	ProcessName string    `json:"process_name"`
	ImagePath   string    `json:"image_path"`
	Username    string    `json:"username"`
	// ThreatIntelMatched は端末側の脅威情報の照合で当たった接続。
	ThreatIntelMatched bool   `json:"threat_intel_matched"`
	ThreatIntelSource  string `json:"threat_intel_source,omitempty"`
	// DestinationUnknown は宛先が `::`・空・ポート 0 の接続。
	DestinationUnknown bool `json:"destination_unknown"`
}

// NetworkDestination は宛先ごとの接続数。
type NetworkDestination struct {
	DstIP     string    `json:"dst_ip"`
	DstPort   int       `json:"dst_port"`
	Count     int64     `json:"count"`
	Endpoints int64     `json:"endpoints"`
	Processes []string  `json:"processes"`
	LastSeen  time.Time `json:"last_seen"`
}

// NetworkFlowsResult は /forensics/network/flows の応答。
type NetworkFlowsResult struct {
	Flows []NetworkConnection `json:"flows"`
	// Total は絞りに合う接続の総数。Flows は新しい順に Limit 件まで。
	Total     int64 `json:"total"`
	Truncated bool  `json:"truncated"`
	// UnknownDestination は Total のうち宛先が分からない接続の数。
	UnknownDestination int64                `json:"unknown_destination"`
	Endpoints          int64                `json:"endpoints"`
	TopDestinations    []NetworkDestination `json:"top_destinations"`
	Range              string               `json:"range"`
	Since              time.Time            `json:"since"`
}

// NetworkForensicsStore は events を読むだけ（書かない）。
type NetworkForensicsStore struct{ pool *pgxpool.Pool }

func NewNetworkForensicsStore(pool *pgxpool.Pool) *NetworkForensicsStore {
	return &NetworkForensicsStore{pool: pool}
}

// Flows は接続の一覧と宛先の上位を返す。
func (s *NetworkForensicsStore) Flows(ctx context.Context, tenant string, f NetworkForensicsFilter) (*NetworkFlowsResult, error) {
	d, err := f.Normalize()
	if err != nil {
		return nil, err
	}
	since := time.Now().Add(-d)
	ctx = WithTenant(ctx, tenant)
	where, args := networkWhere("network", f, since, tenant)

	res := &NetworkFlowsResult{Flows: []NetworkConnection{}, TopDestinations: []NetworkDestination{}, Range: f.Range, Since: since}

	if err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*), COUNT(*) FILTER (WHERE `+unknownDst+`), COUNT(DISTINCT e.agent_id) FROM events e JOIN agents a ON a.id = e.agent_id WHERE `+where, args...).
		Scan(&res.Total, &res.UnknownDestination, &res.Endpoints); err != nil {
		return nil, fmt.Errorf("接続を数えられませんでした: %w", err)
	}

	limArgs := append(append([]any{}, args...), f.Limit+1)
	rows, err := s.pool.Query(ctx, `
		SELECT e.event_id::text, e.time, e.agent_id::text, COALESCE(a.hostname,''),
		       COALESCE(e.raw_data->>'src_ip',''), COALESCE(NULLIF(e.raw_data->>'src_port',''),'0'),
		       COALESCE(e.raw_data->>'dst_ip',''), COALESCE(NULLIF(e.raw_data->>'dst_port',''),'0'),
		       COALESCE(e.raw_data->>'protocol',''), COALESCE(e.raw_data->>'direction',''),
		       COALESCE(NULLIF(e.raw_data->>'pid',''),'0'),
		       COALESCE(e.raw_data->>'process_name',''), COALESCE(e.raw_data->>'image_path',''),
		       COALESCE(e.raw_data->>'username',''),
		       COALESCE(e.raw_data->>'threat_intel_matched','') = 'true',
		       COALESCE(e.raw_data->>'threat_intel_source','')
		  FROM events e JOIN agents a ON a.id = e.agent_id WHERE `+where+` ORDER BY e.time DESC LIMIT $`+strconv.Itoa(len(limArgs)), limArgs...)
	if err != nil {
		return nil, fmt.Errorf("接続を読めませんでした: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var c NetworkConnection
		var sp, dp, pid string
		if err := rows.Scan(&c.ID, &c.Time, &c.AgentID, &c.Hostname, &c.SrcIP, &sp, &c.DstIP, &dp,
			&c.Protocol, &c.Direction, &pid, &c.ProcessName, &c.ImagePath, &c.Username,
			&c.ThreatIntelMatched, &c.ThreatIntelSource); err != nil {
			return nil, fmt.Errorf("接続を読めませんでした: %w", err)
		}
		c.SrcPort, _ = strconv.Atoi(sp)
		c.DstPort, _ = strconv.Atoi(dp)
		c.PID, _ = strconv.ParseInt(pid, 10, 64)
		c.DestinationUnknown = DestinationUnknown(c.DstIP, c.DstPort)
		res.Flows = append(res.Flows, c)
	}
	// 途中で切れた一覧を全部として返さない。
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("接続の読み出しが途中で失敗しました: %w", err)
	}
	if len(res.Flows) > f.Limit {
		res.Flows = res.Flows[:f.Limit]
		res.Truncated = true
	}

	trows, err := s.pool.Query(ctx, `
		SELECT e.raw_data->>'dst_ip', e.raw_data->>'dst_port', COUNT(*), COUNT(DISTINCT e.agent_id),
		       (array_agg(DISTINCT COALESCE(NULLIF(e.raw_data->>'process_name',''),'?')))[1:5], MAX(e.time)
		  FROM events e JOIN agents a ON a.id = e.agent_id WHERE `+where+` AND NOT `+unknownDst+`
		 GROUP BY 1, 2 ORDER BY 3 DESC, 1 LIMIT 10`, args...)
	if err != nil {
		return nil, fmt.Errorf("宛先を集計できませんでした: %w", err)
	}
	defer trows.Close()
	for trows.Next() {
		var t NetworkDestination
		var dp string
		if err := trows.Scan(&t.DstIP, &dp, &t.Count, &t.Endpoints, &t.Processes, &t.LastSeen); err != nil {
			return nil, fmt.Errorf("宛先を集計できませんでした: %w", err)
		}
		t.DstPort, _ = strconv.Atoi(dp)
		res.TopDestinations = append(res.TopDestinations, t)
	}
	if err := trows.Err(); err != nil {
		return nil, fmt.Errorf("宛先の集計が途中で失敗しました: %w", err)
	}
	return res, nil
}

// DestinationUnknown は unknownDst と同じ判定（画面に印を付けるため）。
func DestinationUnknown(ip string, port int) bool {
	return ip == "" || ip == "::" || ip == "0.0.0.0" || port == 0
}

// DNSQuery は DNS の問い合わせ 1 件（events の dns 1 行）。
type DNSQuery struct {
	ID          string    `json:"id"`
	Time        time.Time `json:"time"`
	AgentID     string    `json:"agent_id"`
	Hostname    string    `json:"hostname"`
	Query       string    `json:"query"`
	QueryType   string    `json:"query_type"`
	Answers     []string  `json:"answers"`
	PID         int64     `json:"pid"`
	ProcessName string    `json:"process_name"`
	Username    string    `json:"username"`
}

// DNSQueryCount は問い合わせ名ごとの件数。
type DNSQueryCount struct {
	Query     string `json:"query"`
	Count     int64  `json:"count"`
	Endpoints int64  `json:"endpoints"`
}

// NetworkDNSResult は /forensics/network/dns の応答。
type NetworkDNSResult struct {
	Queries    []DNSQuery      `json:"queries"`
	Total      int64           `json:"total"`
	Truncated  bool            `json:"truncated"`
	TopQueries []DNSQueryCount `json:"top_queries"`
	Range      string          `json:"range"`
	Since      time.Time       `json:"since"`
}

// DNS は DNS の問い合わせの一覧と上位を返す。
func (s *NetworkForensicsStore) DNS(ctx context.Context, tenant string, f NetworkForensicsFilter) (*NetworkDNSResult, error) {
	d, err := f.Normalize()
	if err != nil {
		return nil, err
	}
	since := time.Now().Add(-d)
	ctx = WithTenant(ctx, tenant)
	where, args := networkWhere("dns", f, since, tenant)

	res := &NetworkDNSResult{Queries: []DNSQuery{}, TopQueries: []DNSQueryCount{}, Range: f.Range, Since: since}
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM events e JOIN agents a ON a.id = e.agent_id WHERE `+where, args...).Scan(&res.Total); err != nil {
		return nil, fmt.Errorf("DNS の問い合わせを数えられませんでした: %w", err)
	}

	limArgs := append(append([]any{}, args...), f.Limit+1)
	rows, err := s.pool.Query(ctx, `
		SELECT e.event_id::text, e.time, e.agent_id::text, COALESCE(a.hostname,''),
		       COALESCE(e.raw_data->>'query',''), COALESCE(e.raw_data->>'query_type',''),
		       CASE WHEN jsonb_typeof(e.raw_data->'answers') = 'array'
		            THEN ARRAY(SELECT jsonb_array_elements_text(e.raw_data->'answers'))
		            ELSE ARRAY[]::text[] END,
		       COALESCE(NULLIF(e.raw_data->>'pid',''),'0'),
		       COALESCE(e.raw_data->>'process_name',''), COALESCE(e.raw_data->>'username','')
		  FROM events e JOIN agents a ON a.id = e.agent_id WHERE `+where+` ORDER BY e.time DESC LIMIT $`+strconv.Itoa(len(limArgs)), limArgs...)
	if err != nil {
		return nil, fmt.Errorf("DNS の問い合わせを読めませんでした: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var q DNSQuery
		var pid string
		if err := rows.Scan(&q.ID, &q.Time, &q.AgentID, &q.Hostname, &q.Query, &q.QueryType,
			&q.Answers, &pid, &q.ProcessName, &q.Username); err != nil {
			return nil, fmt.Errorf("DNS の問い合わせを読めませんでした: %w", err)
		}
		q.PID, _ = strconv.ParseInt(pid, 10, 64)
		if q.Answers == nil {
			q.Answers = []string{}
		}
		res.Queries = append(res.Queries, q)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("DNS の問い合わせの読み出しが途中で失敗しました: %w", err)
	}
	if len(res.Queries) > f.Limit {
		res.Queries = res.Queries[:f.Limit]
		res.Truncated = true
	}

	trows, err := s.pool.Query(ctx, `
		SELECT e.raw_data->>'query', COUNT(*), COUNT(DISTINCT e.agent_id)
		  FROM events e JOIN agents a ON a.id = e.agent_id WHERE `+where+` AND COALESCE(e.raw_data->>'query','') <> ''
		 GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10`, args...)
	if err != nil {
		return nil, fmt.Errorf("DNS の問い合わせを集計できませんでした: %w", err)
	}
	defer trows.Close()
	for trows.Next() {
		var t DNSQueryCount
		if err := trows.Scan(&t.Query, &t.Count, &t.Endpoints); err != nil {
			return nil, fmt.Errorf("DNS の問い合わせを集計できませんでした: %w", err)
		}
		res.TopQueries = append(res.TopQueries, t)
	}
	if err := trows.Err(); err != nil {
		return nil, fmt.Errorf("DNS の問い合わせの集計が途中で失敗しました: %w", err)
	}
	return res, nil
}
