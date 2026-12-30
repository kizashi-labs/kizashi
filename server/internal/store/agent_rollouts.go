package store

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/agentstatus"
)

// ─── エージェント更新の段階配布（migration 505） ─────────────────────────
//
// 版ごとに「いま誰に配ってよいか」を持つ。update-check が見る。
// 設計は docs/design/エージェント更新のカナリア配布.md。

const (
	RolloutCanary = "canary" // canary_hosts の端末だけ
	RolloutAll    = "all"    // 全端末
	RolloutHalted = "halted" // 誰にも配らない
)

// AgentHealthResourceTitleSuffix は「リソース圧迫（CPU/メモリ）」の健全性アラートの
// 題の末尾。**`AgentHealthAlerter` が題を組むときと、カナリアのゲートが数えから
// 除くときの、両方がこの 1 つを使う。** 定数を 2 つに分けると、片方を直したときに
// もう片方が黙って外れる（ゲートが数え続ける／全部を除外する、どちらにも転ぶ）。
//
// ここ（store）に置いてあるのは層の向きのため: scheduler → store は普通の向きで、
// 逆は通らない。
//
// ★**空文字列にしてはいけない。** ゲートは `title NOT LIKE '%' || $3` で除くので、
// 空にすると全ての健全性アラートが除外され、**どんな壊れた版も全台へ出る**。
// `agent_rollouts_pure_test.go` がこれを見ている。
const AgentHealthResourceTitleSuffix = " リソース警告"

// ErrRolloutTransition は許されない段の移り方。
var ErrRolloutTransition = errors.New("その段へは移せません")

// ErrRolloutNotFound はその版の段階配布がまだ無い。
var ErrRolloutNotFound = errors.New("その版の段階配布はありません")

// rolloutTransitions は許される移り方。
//
// **all → canary は無い。** 全台に出した版は既に届いた端末があり、段を戻しても
// 届いた端末は戻らない。止めたいなら halted、戻したいなら降格許可付きの
// manifest（docs/ops/リリース署名手順.md）。
var rolloutTransitions = map[string][]string{
	RolloutCanary: {RolloutAll, RolloutHalted},
	RolloutAll:    {RolloutHalted},
	RolloutHalted: {RolloutCanary},
}

// AgentRollout は 1 版分の段階配布。
type AgentRollout struct {
	Version        string    `json:"version"`
	Stage          string    `json:"stage"`
	CanaryHosts    []string  `json:"canary_hosts"`
	StartedAt      time.Time `json:"started_at"`
	StageChangedAt time.Time `json:"stage_changed_at"`
	StageChangedBy string    `json:"stage_changed_by"`
	HaltedReason   string    `json:"halted_reason"`
}

// Allows は、この段でその端末（ホスト名）に配ってよいかを答える。
//
// nil は「段階配布が無い」ではなく「読めなかった」なので false。呼び出し側が
// 読めなかったことを別に扱う（UpdateHandler は 503 を返す）。
func (r *AgentRollout) Allows(hostname string) bool {
	if r == nil {
		return false
	}
	switch r.Stage {
	case RolloutAll:
		return true
	case RolloutCanary:
		h := strings.ToLower(strings.TrimSpace(hostname))
		if h == "" {
			return false
		}
		for _, c := range r.CanaryHosts {
			if c == h {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// NormalizeRolloutHosts は小文字・前後空白除去・空と重複の除去・整列をする。
func NormalizeRolloutHosts(hosts []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// ParseRolloutHosts は "a, b,c" の形（環境変数）を読む。
func ParseRolloutHosts(s string) []string {
	return NormalizeRolloutHosts(strings.Split(s, ","))
}

// AgentRolloutStore は agent_rollouts を読み書きする。
type AgentRolloutStore struct {
	pool *pgxpool.Pool
}

func NewAgentRolloutStore(pool *pgxpool.Pool) *AgentRolloutStore {
	return &AgentRolloutStore{pool: pool}
}

const agentRolloutCols = `version, stage, canary_hosts, started_at, stage_changed_at, stage_changed_by, halted_reason`

func scanAgentRollout(row pgx.Row) (*AgentRollout, error) {
	var r AgentRollout
	if err := row.Scan(&r.Version, &r.Stage, &r.CanaryHosts, &r.StartedAt,
		&r.StageChangedAt, &r.StageChangedBy, &r.HaltedReason); err != nil {
		return nil, err
	}
	if r.CanaryHosts == nil {
		r.CanaryHosts = []string{}
	}
	return &r, nil
}

// EnsureAgentRollout はその版の行を返す。無ければ start（canary か all）と
// hosts で作る。**既にある行は書き換えない** —— 人が昇格・停止した後に api を
// 作り直しても、環境変数の既定で巻き戻らないように。
func (s *AgentRolloutStore) EnsureAgentRollout(ctx context.Context, version, start string, hosts []string) (*AgentRollout, error) {
	if version == "" {
		return nil, fmt.Errorf("版が空です")
	}
	if start != RolloutCanary && start != RolloutAll {
		return nil, fmt.Errorf("始める段は canary か all です: %q", start)
	}
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO agent_rollouts (version, stage, canary_hosts, stage_changed_by)
		VALUES ($1, $2, $3, 'default')
		ON CONFLICT (version) DO NOTHING`,
		version, start, NormalizeRolloutHosts(hosts)); err != nil {
		return nil, fmt.Errorf("段階配布の作成（%s）: %w", version, err)
	}
	return s.GetAgentRollout(ctx, version)
}

// GetAgentRollout はその版の行を返す。無ければ ErrRolloutNotFound。
func (s *AgentRolloutStore) GetAgentRollout(ctx context.Context, version string) (*AgentRollout, error) {
	r, err := scanAgentRollout(s.pool.QueryRow(ctx,
		`SELECT `+agentRolloutCols+` FROM agent_rollouts WHERE version = $1`, version))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrRolloutNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("段階配布の読み取り（%s）: %w", version, err)
	}
	return r, nil
}

// ListAgentRollouts は新しい順に返す。
func (s *AgentRolloutStore) ListAgentRollouts(ctx context.Context, limit int) ([]AgentRollout, error) {
	if limit <= 0 || limit > 200 {
		limit = 20
	}
	rows, err := s.pool.Query(ctx,
		`SELECT `+agentRolloutCols+` FROM agent_rollouts ORDER BY started_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("段階配布の一覧: %w", err)
	}
	defer rows.Close()
	out := []AgentRollout{}
	for rows.Next() {
		r, err := scanAgentRollout(rows)
		if err != nil {
			return nil, fmt.Errorf("段階配布の一覧の読み取り: %w", err)
		}
		out = append(out, *r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("段階配布の一覧の走査: %w", err)
	}
	return out, nil
}

// SetAgentRolloutStage は段を移す。許されない移り方は ErrRolloutTransition。
//
// 移り元を WHERE に入れて 1 文で書く。読んでから書くと、2 人が同時に押したとき
// 片方の判断（例: 停止）をもう片方（昇格）が黙って上書きする。
func (s *AgentRolloutStore) SetAgentRolloutStage(ctx context.Context, version, stage, by, reason string) (*AgentRollout, error) {
	var from []string
	for f, tos := range rolloutTransitions {
		for _, t := range tos {
			if t == stage {
				from = append(from, f)
			}
		}
	}
	if len(from) == 0 {
		return nil, fmt.Errorf("%w: %q", ErrRolloutTransition, stage)
	}
	if stage != RolloutHalted {
		reason = ""
	}
	r, err := scanAgentRollout(s.pool.QueryRow(ctx, `
		UPDATE agent_rollouts
		   SET stage = $2, stage_changed_at = NOW(), stage_changed_by = $3, halted_reason = $4
		 WHERE version = $1 AND stage = ANY($5::text[])
		RETURNING `+agentRolloutCols, version, stage, by, reason, from))
	if errors.Is(err, pgx.ErrNoRows) {
		// 行が無いのか、移れない段にいるのかを分けて返す。
		cur, gerr := s.GetAgentRollout(ctx, version)
		if gerr != nil {
			return nil, gerr
		}
		return nil, fmt.Errorf("%w: %s → %s", ErrRolloutTransition, cur.Stage, stage)
	}
	if err != nil {
		return nil, fmt.Errorf("段階配布の段の変更（%s）: %w", version, err)
	}
	return r, nil
}

// SetAgentRolloutCanaryHosts はカナリアの端末を差し替える。
func (s *AgentRolloutStore) SetAgentRolloutCanaryHosts(ctx context.Context, version string, hosts []string, by string) (*AgentRollout, error) {
	r, err := scanAgentRollout(s.pool.QueryRow(ctx, `
		UPDATE agent_rollouts SET canary_hosts = $2, stage_changed_by = $3
		 WHERE version = $1
		RETURNING `+agentRolloutCols, version, NormalizeRolloutHosts(hosts), by))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrRolloutNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("カナリアの端末の変更（%s）: %w", version, err)
	}
	return r, nil
}

// CountCanaryHealthAlerts は hosts のどれかに対して since 以降に立った
// 健全性アラート（`AgentHealthAlerter` が書く `source='agent_health'`）の
// 数を返す。自動昇格（migration 520）がカナリアを見るための材料。
//
// ★**新しい健全性の判定は作りません。** 既存のアラート
// `EDRAgentRolloutAwaitingPromotion` は「カナリアの端末で EDREndpoint* が
// 鳴っていなければ昇格」と案内しています。その名前のアラートは #1371 で
// 入りましたが、Prometheus のアラートなので DB の alerts には書かれず、
// ここからは数えられません。DB にあるのは `AgentHealthAlerter`
// （CPU/メモリ・停止・センサー降格）なので、それを材料にします。台帳 P1-18。
//
// hosts はホスト名。`agents.hostname` で引くので、**端末名を変えた直後は
// 前の名前で立ったアラートを数えません**（カナリアの指定もホスト名なので、
// 同じ前提で動きます）。
//
// ★**リソース圧迫（CPU/メモリ）は数えません**（`AgentHealthResourceTitleSuffix`）。
// あれは「箱が忙しい」であって「配った版が壊した」ではないからです。
//
// 実測 (2026-11-02): 1.4.36 のカナリアは `win-endpoint-01` 1 台で、soak 6 時間の
// あいだに `CPU使用率 97.5% が閾値 90% を超えています` が 1 件立ち、それだけで
// `halted` になった。この端末はドライバ開発・PoC 用の箱で CPU が張り付くのが
// 普通の使い方（10-22 に 10 件、10-23・10-28・10-29・10-31・11-02 に各 1 件）。
// 版の中身とは無関係に、**どの版でも 6 時間のうちに 1 件拾ってほぼ確実に止まる**
// 状態だった。実際 1.4.36 は 15 時間止まり、その間に直したはずの誤検知
// （#1721 #1722）が端末に届かなかった。
//
// **除く側を名指しし、知らない種類は数え続けます。** 逆（数える種類を列挙する）に
// すると、今後足された健全性アラートが黙って無視され、壊れた版が全台へ出ます。
// 止まる側に転ぶのが安全な向きなので、ここは除外リストで書いてあります。
//
// `title NOT LIKE` が NULL で素通りする心配は無い: `alerts.title` は
// `TEXT NOT NULL`（migration 001、以降 ALTER なし）。
// UncoveredCanaryOSFamilies は、**稼働中の端末が形づくる OS 系統のうち、
// カナリアに 1 台も入っていないもの**を返します（並びは安定）。
//
// ## なぜ要るか
//
// 昇格の材料は「カナリアの端末に健全性アラートが無いこと」だけで、
// **カナリアがどの OS を覆っているかは誰も見ていません。** 2026-11-02 から
// 12-02 まで、カナリアは `{win-endpoint-01}` の Windows 1 台でした。その間
// Linux 端末 2 台は soak を一度も通らずに新しい版を受け取っており、
// **promoter は「カナリアは健全」と言って全台へ広げていました。**
// 1 か月、誰も気づきませんでした（設計書は 11-02 に 2 台目を推奨と書いて
// いたのに、既定値に当たっていなかった）。
//
// ## 何を信じているか
//
// **`agents.os_type` だけ**。これは登録時に入る値で、未認証の経路からは
// 書き換えられません（#1430 で、未認証のハートビートが申告した身元は
// 捨てるようにした）。
//
// ★**`-ebpf` 変種（LSM 予防入り）と通常の build を区別しません。** 変種は
// 更新確認のクエリ `?variant=` でしか届かず、その経路は**認証なし**です
// （`routes_commercial.go`）。そこから書いた値を門の材料にすると、
// 覆い具合を外から形づくれます。#1430 と同じ理由で、ここでは信じません。
// つまりこの検査は「Linux を 1 台も覆っていない」は捕まえますが、
// 「Linux は覆っているが `-ebpf` 変種は覆っていない」は捕まえません。
// 変種まで見るには、認証済みの経路（mTLS gRPC）で変種を名乗らせる必要が
// あります（2026-12-02 時点で proto に欄は無い）。
//
// 返り値が空でも「覆えている」以上のことは言いません —— 端末が 1 台も
// 居なければ、覆うものが無いので空になります。
func (s *AgentRolloutStore) UncoveredCanaryOSFamilies(ctx context.Context, hosts []string) ([]string, error) {
	norm := NormalizeRolloutHosts(hosts)
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT lower(os_type)
		  FROM agents
		 WHERE status = 'online'
		   AND COALESCE(os_type, '') <> ''
		   AND lower(os_type) NOT IN (
		         SELECT lower(os_type) FROM agents
		          WHERE status = 'online'
		            AND lower(hostname) = ANY($1::text[])
		       )
		 ORDER BY 1`, norm)
	if err != nil {
		return nil, fmt.Errorf("カナリアが覆っていない OS 系統を数えられませんでした: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var os string
		if err := rows.Scan(&os); err != nil {
			return nil, fmt.Errorf("カナリアが覆っていない OS 系統を読めませんでした: %w", err)
		}
		out = append(out, os)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("カナリアが覆っていない OS 系統を読み切れませんでした: %w", err)
	}
	return out, nil
}

func (s *AgentRolloutStore) CountCanaryHealthAlerts(ctx context.Context, hosts []string, since time.Time) (int, error) {
	if len(hosts) == 0 {
		// **0 を返しません。** 「カナリアが居ない」を「健全」と読み替えると、
		// 誰も見ていない版が全台へ出ます。
		return 0, fmt.Errorf("カナリアの端末が指定されていません")
	}
	norm := NormalizeRolloutHosts(hosts)
	var n int
	err := s.pool.QueryRow(ctx, `
		SELECT count(*)
		  FROM alerts a
		  JOIN agents g ON g.id = a.agent_id
		 WHERE a.source = 'agent_health'
		   AND a.created_at >= $2
		   AND a.title NOT LIKE '%' || $3
		   AND lower(g.hostname) = ANY($1::text[])`,
		norm, since, AgentHealthResourceTitleSuffix).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("カナリアの健全性アラートを数えられませんでした: %w", err)
	}
	return n, nil
}

// CountCanaryHostsOnVersion は hosts のうち、**version を稼働していて**、かつ
// seenSince 以降に端末から届いている（`agents.last_seen`）ものの台数を返す。
// 自動昇格が「カナリアが新しい版を実際に浸した」と言うための材料。
//
// ★健全性アラートが 0 件なだけでは、カナリアが新しい版を動かしたとは
// 言えない。次の 3 つはどれもアラート 0 件のまま soak が明ける:
//
//	更新に 3 回失敗して中止した    agent_version は前の版のまま
//	1.4.99 で手で固定している      降格ガードが提示を拒み続ける
//	オフライン                     何も起きないので何も鳴らない
//
// 以前はこのどれでも「健全」と読んで全台へ広げていた（2026-12-11 の見直し）。
//
// 版の照合は `agents.agent_version` との完全一致（先頭の v は無視）。
// 版の遅れの計測（ComputeVersionLag）と同じ突き合わせ方にしている。
// agent_version は認証済みの経路でしか書き換わらない（#1430）ので、
// 未認証の申告で門を開けることはできない。
func (s *AgentRolloutStore) CountCanaryHostsOnVersion(ctx context.Context, hosts []string, version string, seenSince time.Time) (int, error) {
	if len(hosts) == 0 {
		return 0, fmt.Errorf("カナリアの端末が指定されていません")
	}
	if strings.TrimSpace(version) == "" {
		return 0, fmt.Errorf("照合する版が空です")
	}
	norm := NormalizeRolloutHosts(hosts)
	var n int
	err := s.pool.QueryRow(ctx, `
		SELECT count(DISTINCT lower(hostname))
		  FROM agents
		 WHERE `+agentstatus.NotGoneSQL+`
		   AND lower(hostname) = ANY($1::text[])
		   AND ltrim(COALESCE(agent_version, ''), 'v') = ltrim($2, 'v')
		   AND last_seen >= $3`,
		norm, strings.TrimSpace(version), seenSince).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("カナリアの稼働版を数えられませんでした: %w", err)
	}
	return n, nil
}
