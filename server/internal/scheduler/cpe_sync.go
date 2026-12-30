package scheduler

// 在庫のソフトを CPE で照会し、そのバージョンに実際に影響する CVE を求める。
//
// 照会は 1 製品につき 1 リクエスト（CVE が 200 件を超える製品はページの数だけ）。
// 版は手元で判定するので、版が複数あっても増えない。在庫は検証環境で 775 種あり、NVD のレート制限では API キー
// 無しで 1 周回 20 リクエストしか引けない。だから
// **結果を cpe_matches に残して再照会しない**。在庫が変わらなければ、
// 初回に一巡したあとは新しく入ったソフトだけを引く。

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/edr-platform/server/internal/agentstatus"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/store"
)

const (
	// 1 周回に投げるリクエストの上限（ページも 1 つずつ数える）。NVD のレート制限は cve_catalog_sync と共有なので、
	// あちらより控えめにする（台帳の取り込みを飢えさせない）。
	cpeMaxPerRunNoKey   = 20
	cpeMaxPerRunWithKey = 200

	// 一度引いた結果を引き直すまでの間隔。CVE は後から生えるので、
	// **一度 0 件だったからといって永久に 0 件ではない**。
	cpeRefreshAfter = 14 * 24 * time.Hour

	// 1 ページの件数。NVD の上限は 2,000 だが、configurations が大きい
	// （firefox は 500 件で 9.5MB・48 秒。2026-12-22 実測）ので、60 秒の
	// 時間切れに余裕を持たせる。
	cpeNVDPageSize = 200
)

// CPEMatcher は endpoint_software を CPE で照合し、cpe_matches を埋める。
type CPEMatcher struct {
	pool     *pgxpool.Pool
	interval time.Duration
	client   *http.Client
	nvdURL   string
	// 差し替え可能にしてあるのは検査が本物の判定を呼べるようにするため。
	dictURL string

	// NVD への照会の間隔と、これまでに投げた数（pace）。sync は 1 つの
	// goroutine からしか呼ばれない。
	minGap      time.Duration
	lastRequest time.Time
	requests    int
}

func NewCPEMatcher(pool *pgxpool.Pool) *CPEMatcher {
	return &CPEMatcher{
		pool:     pool,
		interval: 6 * time.Hour,
		client:   &http.Client{Timeout: 60 * time.Second},
		nvdURL:   nvdCVEURL,
		dictURL:  nvdCPEURL,
	}
}

func (m *CPEMatcher) Run(ctx context.Context) {
	// cve_catalog_sync（起動 5 分後）と重ならないようずらす。同じ宛先へ
	// 同時に投げるとレート制限に一緒に当たる。
	timer := time.NewTimer(12 * time.Minute)
	defer timer.Stop()
	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			trackRun(ctx, "cpe_sync", m.sync)
		case <-ticker.C:
			trackRun(ctx, "cpe_sync", m.sync)
		}
	}
}

// softwareTarget は照会すべき 1 件。
type softwareTarget struct {
	Product    string // 正規化済み
	Version    string // 正規化済み（上流バージョン）
	Confidence MatchConfidence
	// Recheck は、古い世代の判定で CVE が付いていた製品か。先に引き直す。
	Recheck bool
}

func (m *CPEMatcher) sync(ctx context.Context) {
	// **キルスイッチを最初に見る。** 止めた環境では DB にも触れずに返る
	// （止まっているのに表の有無を問い合わせる理由が無い）。
	if !NVDLookupEnabled(os.Getenv("NVD_LOOKUP_ENABLED")) {
		slog.Debug("CPE照合: NVD_LOOKUP_ENABLED=false のため照会しません")
		return
	}
	if !store.TableIsThere(ctx, m.pool, "cpe_matches") {
		slog.Debug("CPE照合: cpe_matches がまだありません。マイグレーション待ちです")
		return
	}

	apiKey := strings.TrimSpace(os.Getenv("NVD_API_KEY"))
	interval, maxPerRun := nvdIntervalNoKey, cpeMaxPerRunNoKey
	if apiKey != "" {
		interval, maxPerRun = nvdIntervalWithKey, cpeMaxPerRunWithKey
	}

	targets, skipped, err := m.pendingTargets(ctx)
	if err != nil {
		fail(ctx, err, "CPE照合: 照会対象を数えられませんでした")
		return
	}
	total := len(targets)
	if len(targets) == 0 {
		m.dropOldJudgements(ctx)
		slog.Debug("CPE照合: 新たに照会すべきソフトはありません", "正規化できず除外", skipped)
		return
	}

	m.minGap = interval
	startedAt := m.requests
	attempted, recheck := 0, 0
	queried, failed, withCVE, unverified, rateLimited := 0, 0, 0, 0, 0
	for _, t := range targets {
		if t.Recheck {
			recheck++
		}
	}
	for _, group := range groupByProduct(targets) {
		// **製品の数ではなくリクエストの数で止める。** CVE が何千件もある製品
		// （chrome は 8,503 件）は 1 つで数十回かかる。始めた製品は最後の
		// ページまで引く。
		if m.requests-startedAt >= maxPerRun {
			break
		}
		attempted += len(group)
		results, err := m.queryNVD(ctx, group, apiKey)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			failed += len(group)
			// 持ち越してよい失敗は、この回の判定に効かせない
			// （理由は nvd_ratelimit.go）。
			if reportNVDItemFailure(ctx, "cpe_sync", err,
				"CPE照合: NVD へ照会できませんでした",
				"product", group[0].Product, "版の数", len(group)) {
				rateLimited += len(group)
			}
			continue
		}
		for i, t := range group {
			if err := m.saveMatch(ctx, t, results[i]); err != nil {
				failed++
				fail(ctx, err, "CPE照合: 結果を書けませんでした",
					"product", t.Product, "version", t.Version)
				continue
			}
			queried++
			if len(results[i].CVEIDs) > 0 {
				withCVE++
			}
			unverified += len(results[i].Unverified)
		}
	}
	if attempted == total && failed == 0 {
		m.dropOldJudgements(ctx)
	}

	// **全滅した回は今まで通り赤にする。** 429 を個別には持ち越し扱いに
	// しましたが、1 件も取れなかったのは「持ち越し」ではなく「この回は
	// 何もできなかった」です。ここを書かないと、NVD が完全に落ちている
	// 状態が緑で通ります。
	// **CVE が 0 件だった製品について、辞書に載っているかを確かめる。**
	// これが無いと「脆弱性なし」と「判定できていない」が同じ顔で並ぶ。
	cveRequests := m.requests - startedAt
	m.syncDictionary(ctx, apiKey, interval)

	if queried == 0 && rateLimited > 0 {
		fail(ctx, errNVDRateLimited, "CPE照合: この回は 1 件も照会できませんでした",
			"レート制限", rateLimited, "対象", attempted)
	}

	slog.Info("CPE照合: 照会しました",
		// **「失敗」の内訳を出す。** レート制限で次に回したぶんと、
		// 本当に引けなかったぶんは別の事実で、混ぜると前者の多さが
		// 後者を隠す。
		"照会", queried, "失敗", failed, "うちレート制限", rateLimited,
		"CVEあり", withCVE, "リクエスト", cveRequests,
		// 該当するか確かめられなかった CVE。0 件に数えない。
		"確かめられないCVE", unverified,
		// **持ち越しと除外を必ず出す。** どちらも黙ると「全部照合した」に見える。
		"次回に持ち越し", total-attempted, "うち引き直しを急ぐもの", max(0, recheck-attempted),
		"正規化できず除外", skipped)
}

// pendingTargets は、まだ照会していない（または古くなった）(製品, バージョン) を返す。
// 第 2 戻り値は正規化できずに除外した在庫の件数。
func (m *CPEMatcher) pendingTargets(ctx context.Context) ([]softwareTarget, int, error) {
	// **退役した端末は除く。** vulnerability_scanner と同じ理由で、
	// もう無い端末のために NVD を叩くのは無駄。
	rows, err := m.pool.Query(ctx, `
		SELECT DISTINCT es.name, es.version
		  FROM endpoint_software es
		  JOIN agents ag ON ag.id = es.agent_id
		 WHERE ag.status NOT IN (`+agentstatus.GoneSQL+`)
		   AND es.version IS NOT NULL AND es.version <> ''
	`)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	seen := map[string]softwareTarget{}
	skipped := 0
	for rows.Next() {
		var name, version string
		if err := rows.Scan(&name, &version); err != nil {
			return nil, 0, err
		}
		product := NormalizeProduct(name)
		normVer, isDistro := NormalizeVersion(version)
		if product == "" || normVer == "" {
			// 当てずっぽうの名前で引くと無関係な CVE が付く。引かない。
			skipped++
			continue
		}
		conf := MatchExact
		if isDistro {
			conf = MatchUpstreamDistro
		}
		seen[product+"\x00"+normVer] = softwareTarget{
			Product: product, Version: normVer, Confidence: conf,
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	// 既に引いてあって、まだ新しいものを落とす。
	known, err := m.knownFresh(ctx)
	if err != nil {
		return nil, 0, err
	}
	wrong, err := m.productsJudgedDifferently(ctx)
	if err != nil {
		return nil, 0, err
	}
	var targets []softwareTarget
	for k, t := range seen {
		if known[k] {
			continue
		}
		t.Recheck = wrong[t.Product]
		targets = append(targets, t)
	}
	// 並びを決めておく（同じ順で進むので、持ち越しが公平に消化される）。
	sortTargets(targets)
	return targets, skipped, nil
}

func (m *CPEMatcher) knownFresh(ctx context.Context) (map[string]bool, error) {
	rows, err := m.pool.Query(ctx,
		`SELECT product, version FROM cpe_matches WHERE queried_at > $1 AND judged_by = $2`,
		time.Now().Add(-cpeRefreshAfter), store.CPEJudgeVersion)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var p, v string
		if err := rows.Scan(&p, &v); err != nil {
			return nil, err
		}
		out[p+"\x00"+v] = true
	}
	return out, rows.Err()
}

// productsJudgedDifferently は、違う世代の判定で CVE が付いている製品を返す。
//
// 判定の世代が変わると全製品が引き直しになり、API キーが無ければ一巡に 10 日ほど
// かかる。そのあいだ該当 CVE の検出が止まるのは CVE のある製品なので、先に引く。
func (m *CPEMatcher) productsJudgedDifferently(ctx context.Context) (map[string]bool, error) {
	rows, err := m.pool.Query(ctx, `
		SELECT DISTINCT product FROM cpe_matches
		 WHERE judged_by <> $1 AND array_length(cve_ids, 1) > 0`, store.CPEJudgeVersion)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		out[p] = true
	}
	return out, rows.Err()
}

// dropOldJudgements は、在庫に照会待ちが残っていないときに、違う世代の判定の行を
// 消す。残っているのは、もう在庫に無い版の行だけ。誰も引き直さないので、置いて
// おくと「照会し直し待ち」が 0 に戻らない。
//
// 消すのは照合のキャッシュだけで、vulnerabilities とアラートには触らない。
func (m *CPEMatcher) dropOldJudgements(ctx context.Context) {
	tag, err := m.pool.Exec(ctx, `DELETE FROM cpe_matches WHERE judged_by <> $1`, store.CPEJudgeVersion)
	if err != nil {
		fail(ctx, err, "CPE照合: 古い世代の照合結果を片付けられませんでした")
		return
	}
	if n := tag.RowsAffected(); n > 0 {
		slog.Info("CPE照合: 在庫に無い版の、古い世代の照合結果を片付けました", "件数", n)
	}
}

func sortTargets(ts []softwareTarget) {
	for i := 1; i < len(ts); i++ {
		for j := i; j > 0; j-- {
			a, b := ts[j-1], ts[j]
			if a.Recheck != b.Recheck {
				if a.Recheck {
					break
				}
			} else if a.Product < b.Product || (a.Product == b.Product && a.Version <= b.Version) {
				break
			}
			ts[j-1], ts[j] = b, a
		}
	}
}

// queryNVD は、1 つの製品の版それぞれに該当する CVE を求める（targets と同じ順）。
//
// targets の Product はすべて同じであること。NVD には製品の全件を出させ、版の判定は
// 手元で行う（cpe_judge.go）ので、版がいくつあっても照会は 1 回で済む。
//
// **全ページを受け取れたときだけ結果を返す。** 途中で失敗したら err を返し、
// 呼び出し側は保存しない —— 一部だけを「照合済み」にすると、残りの CVE は
// 次の鮮度切れ（14 日）まで誰も見ない。
//
// CVEIDs が空で err が nil なら「影響する CVE は無い」という結果。
// **err の場合と区別すること** —— 混ぜると、照会に失敗しただけのものが
// 「脆弱性なし」として保存される。
func (m *CPEMatcher) queryNVD(ctx context.Context, targets []softwareTarget, apiKey string) ([]cpeJudgement, error) {
	product := targets[0].Product
	out := make([]cpeJudgement, len(targets))
	for i := range out {
		out[i] = newCPEJudgement()
	}
	seen := map[string]bool{}
	total := -1
	for start := 0; total < 0 || start < total; {
		if !m.pace(ctx, m.minGap) {
			return nil, ctx.Err()
		}
		page, err := m.fetchNVDPage(ctx, cpeQueryString(product), start, apiKey)
		if err != nil {
			return nil, err
		}
		if total >= 0 && page.TotalResults != total {
			return nil, fmt.Errorf("NVD の全件数がページの途中で %d から %d に変わりました", total, page.TotalResults)
		}
		total = page.TotalResults
		if len(page.Vulnerabilities) == 0 && start < total {
			return nil, fmt.Errorf("NVD が %d 件中 %d 件しか返しませんでした", total, start)
		}
		cves := make([]nvdCVEConfigurations, 0, len(page.Vulnerabilities))
		for _, v := range page.Vulnerabilities {
			if seen[v.CVE.ID] {
				return nil, fmt.Errorf("NVD が同じ CVE を 2 回返しました（%s、%d 件目以降）", v.CVE.ID, start)
			}
			seen[v.CVE.ID] = true
			cves = append(cves, v.CVE)
		}
		// ページごとに判定して捨てる（firefox は全件で 60MB を超える）。
		for i, t := range targets {
			out[i].add(cves, product, t.Version)
		}
		start += len(page.Vulnerabilities)
	}
	return out, nil
}

// groupByProduct は、同じ製品の版をまとめる。並びは変えない（sortTargets が
// 同じ製品を隣どうしに並べている）。
func groupByProduct(ts []softwareTarget) [][]softwareTarget {
	var out [][]softwareTarget
	for i := 0; i < len(ts); {
		k := i + 1
		for k < len(ts) && ts[k].Product == ts[i].Product {
			k++
		}
		out = append(out, ts[i:k])
		i = k
	}
	return out
}

type nvdCVEPage struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVEConfigurations `json:"cve"`
	} `json:"vulnerabilities"`
}

func (m *CPEMatcher) fetchNVDPage(ctx context.Context, match string, start int, apiKey string) (*nvdCVEPage, error) {
	params := url.Values{}
	params.Set("virtualMatchString", match)
	params.Set("resultsPerPage", strconv.Itoa(cpeNVDPageSize))
	params.Set("startIndex", strconv.Itoa(start))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.nvdURL+"?"+params.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if apiKey != "" {
		req.Header.Set("apiKey", apiKey)
	}

	resp, err := m.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, nvdHTTPError(resp.StatusCode)
	}
	var page nvdCVEPage
	if err := json.NewDecoder(resp.Body).Decode(&page); err != nil {
		return nil, err
	}
	return &page, nil
}

// pace は、前の照会から gap だけ空くまで待ち、これから投げる 1 回を数える。
//
// 製品をまたいでも、ページ送りでも、辞書の照会でも同じ間隔を守るため、NVD へ
// 投げる手前で必ず通す。
//
// 返すのは「続けてよいか」。false は待つ間に ctx が終わった（停止・期限）ときだけで、
// 照会の失敗ではない。理由は ctx.Err() にある。
func (m *CPEMatcher) pace(ctx context.Context, gap time.Duration) bool {
	if wait := time.Until(m.lastRequest.Add(gap)); !m.lastRequest.IsZero() && wait > 0 {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(wait):
		}
	}
	m.lastRequest = time.Now()
	m.requests++
	return true
}

func (m *CPEMatcher) saveMatch(ctx context.Context, t softwareTarget, j cpeJudgement) error {
	limited := j.OSLimited
	if limited == nil {
		limited = map[string][]string{}
	}
	limitedJSON, err := json.Marshal(limited)
	if err != nil {
		return err
	}
	_, err = m.pool.Exec(ctx, `
		INSERT INTO cpe_matches (product, version, cve_ids, confidence, queried_at,
		                         os_limited, unverified_cve_ids, judged_by, product_known)
		VALUES ($1, $2, $3, $4, NOW(), $5::jsonb, $6, $7, CASE WHEN $8 THEN TRUE END)
		ON CONFLICT (product, version) DO UPDATE SET
			cve_ids            = EXCLUDED.cve_ids,
			confidence         = EXCLUDED.confidence,
			queried_at         = NOW(),
			os_limited         = EXCLUDED.os_limited,
			unverified_cve_ids = EXCLUDED.unverified_cve_ids,
			judged_by          = EXCLUDED.judged_by,
			-- 応答に製品名があれば辞書にある。無ければ、前に確かめた結果を残す。
			product_known      = COALESCE(EXCLUDED.product_known, cpe_matches.product_known)
	`, t.Product, t.Version, emptySlice(j.CVEIDs), string(t.Confidence),
		string(limitedJSON), emptySlice(j.Unverified), store.CPEJudgeVersion, j.ProductSeen)
	return err
}
