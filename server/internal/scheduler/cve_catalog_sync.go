package scheduler

// CVE 台帳の取り込み。
//
// `vulnerabilities` に積まれるのは「どの端末のどのパッケージが、どの CVE に
// 当たったか」だけで、CVE そのものの中身（説明文・CVSS ベクタ・公開日・
// 野外で悪用されているか）はどこにも無かった。脆弱性インテリジェンス画面が
// CVE ID と点数しか出せなかったのはそのためで、ここがその中身を入れる口。
//
// 取り込み元は 2 つある。**性格が違うので周期も引き方も別**:
//
//   - **CISA KEV** — 野外で実際に悪用が確認された CVE の一覧。1 本の JSON に
//     全件（1,400 件前後）入っていて、認証も要らない。まとめて 1 回引く。
//     まだ自社で検出していない CVE も含めて全部入れておく。後でその CVE を
//     検出したとき、照会を待たずに「野外悪用中」と出せる。
//   - **NVD** — CVE 1 件ずつの詳細。全件は 30 万件あって引ける量ではないので、
//     **自社で実際に検出した CVE だけ**を、レート制限を守って少しずつ引く。
//
// どちらも送るのは CVE ID だけで、自組織の資産情報は送らない。

import (
	"context"
	"encoding/json"
	"fmt"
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
	kevFeedURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	nvdCVEURL  = "https://services.nvd.nist.gov/rest/json/cves/2.0"

	// NVD のレート制限は API キー無しで 5 req / 30s、キー有りで 50 req / 30s。
	// 上限ちょうどを狙うと 403 を食うので、どちらも 2 割の余裕を見る。
	nvdIntervalNoKey   = 7500 * time.Millisecond
	nvdIntervalWithKey = 750 * time.Millisecond

	// 1 周回で引く上限。残りは次の周回に回る。**ここで止めた件数は必ず
	// ログに出す** —— 黙って打ち切ると「全部取り込んだ」に見える。
	nvdMaxPerRunNoKey   = 40
	nvdMaxPerRunWithKey = 400
)

// CVECatalogSync は cve_catalog を NVD と CISA KEV から埋める。
type CVECatalogSync struct {
	pool     *pgxpool.Pool
	interval time.Duration
	client   *http.Client

	// 差し替え可能にしてあるのは、検査が本物の取り込み処理を呼べるように
	// するため。ここを固定にすると、検査できるのは「呼んだかどうか」だけに
	// なって、応答の解釈という肝心なところが検査の外に出る。
	kevURL string
	nvdURL string
}

func NewCVECatalogSync(pool *pgxpool.Pool) *CVECatalogSync {
	return &CVECatalogSync{
		pool:     pool,
		interval: 6 * time.Hour,
		client:   &http.Client{Timeout: 60 * time.Second},
		kevURL:   kevFeedURL,
		nvdURL:   nvdCVEURL,
	}
}

func (s *CVECatalogSync) Run(ctx context.Context) {
	// 起動直後は他の初期化と重ねない。5 分待ってから 1 回目。
	timer := time.NewTimer(5 * time.Minute)
	defer timer.Stop()
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			trackRun(ctx, "cve_catalog_sync", s.sync)
		case <-ticker.C:
			trackRun(ctx, "cve_catalog_sync", s.sync)
		}
	}
}

func (s *CVECatalogSync) sync(ctx context.Context) {
	if !store.TableIsThere(ctx, s.pool, "cve_catalog") {
		slog.Debug("CVE台帳: cve_catalog がまだありません。マイグレーション待ちです")
		return
	}
	if KEVSyncEnabled(os.Getenv("KEV_SYNC_ENABLED")) {
		s.syncKEV(ctx)
	}
	if NVDLookupEnabled(os.Getenv("NVD_LOOKUP_ENABLED")) {
		s.syncNVD(ctx)
	}
}

// ── CISA KEV ─────────────────────────────────────────────────────────────────

type kevCatalog struct {
	CatalogVersion  string `json:"catalogVersion"`
	Count           int    `json:"count"`
	Vulnerabilities []struct {
		CVEID             string `json:"cveID"`
		VendorProject     string `json:"vendorProject"`
		Product           string `json:"product"`
		VulnerabilityName string `json:"vulnerabilityName"`
		DateAdded         string `json:"dateAdded"`
		ShortDescription  string `json:"shortDescription"`
		RequiredAction    string `json:"requiredAction"`
		DueDate           string `json:"dueDate"`
		KnownRansomware   string `json:"knownRansomwareCampaignUse"`
	} `json:"vulnerabilities"`
}

func (s *CVECatalogSync) syncKEV(ctx context.Context) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.kevURL, nil)
	if err != nil {
		fail(ctx, err, "CVE台帳: KEV へのリクエストを作れませんでした")
		return
	}
	resp, err := s.client.Do(req)
	if err != nil {
		fail(ctx, err, "CVE台帳: KEV カタログを取得できませんでした。野外悪用フラグは今回更新されません")
		return
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		fail(ctx, fmt.Errorf("HTTP %d", resp.StatusCode),
			"CVE台帳: KEV カタログが 200 を返しませんでした", "status", resp.StatusCode)
		return
	}

	var cat kevCatalog
	if err := json.NewDecoder(resp.Body).Decode(&cat); err != nil {
		fail(ctx, err, "CVE台帳: KEV カタログを読めませんでした")
		return
	}
	if len(cat.Vulnerabilities) == 0 {
		// 空の応答で既存のフラグを消さない。KEV から CVE が取り下げられる
		// ことは実際にあるが、それは「1 件も無い」応答としては来ない。
		fail(ctx, fmt.Errorf("空のカタログ"),
			"CVE台帳: KEV カタログが 0 件でした。既存の野外悪用フラグは残します")
		return
	}

	written := 0
	for _, v := range cat.Vulnerabilities {
		cveID := strings.TrimSpace(v.CVEID)
		if cveID == "" {
			continue
		}
		_, err := s.pool.Exec(ctx, `
			INSERT INTO cve_catalog (cve_id, description, kev, kev_name, kev_vendor_project,
			                         kev_product, kev_required_action, kev_date_added,
			                         kev_due_date, kev_known_ransomware, kev_synced_at, updated_at)
			VALUES ($1, $2, TRUE, $3, $4, $5, $6, $7::date, $8::date, $9, NOW(), NOW())
			ON CONFLICT (cve_id) DO UPDATE SET
				-- 説明文は NVD の方が詳しいので、まだ空のときだけ KEV の短文で埋める。
				description          = CASE WHEN cve_catalog.description = ''
				                            THEN EXCLUDED.description
				                            ELSE cve_catalog.description END,
				kev                  = TRUE,
				kev_name             = EXCLUDED.kev_name,
				kev_vendor_project   = EXCLUDED.kev_vendor_project,
				kev_product          = EXCLUDED.kev_product,
				kev_required_action  = EXCLUDED.kev_required_action,
				kev_date_added       = EXCLUDED.kev_date_added,
				kev_due_date         = EXCLUDED.kev_due_date,
				kev_known_ransomware = EXCLUDED.kev_known_ransomware,
				kev_synced_at        = NOW(),
				updated_at           = NOW()
		`, cveID, v.ShortDescription, v.VulnerabilityName, v.VendorProject, v.Product,
			v.RequiredAction, nullableDate(v.DateAdded), nullableDate(v.DueDate),
			isKnownRansomware(v.KnownRansomware))
		if err != nil {
			fail(ctx, err, "CVE台帳: KEV の行を書けませんでした", "cve_id", cveID)
			continue
		}
		written++
	}

	// KEV から外れた CVE のフラグを落とす。ここを飛ばすと、一度でも
	// 載った CVE が永久に「野外悪用中」のままになる。
	ids := make([]string, 0, len(cat.Vulnerabilities))
	for _, v := range cat.Vulnerabilities {
		if id := strings.TrimSpace(v.CVEID); id != "" {
			ids = append(ids, id)
		}
	}
	var cleared int64
	tag, err := s.pool.Exec(ctx,
		`UPDATE cve_catalog SET kev = FALSE, kev_known_ransomware = FALSE, updated_at = NOW()
		 WHERE kev = TRUE AND cve_id <> ALL($1)`, ids)
	if err != nil {
		fail(ctx, err, "CVE台帳: KEV から外れた CVE のフラグを落とせませんでした")
	} else {
		cleared = tag.RowsAffected()
	}

	slog.Info("CVE台帳: KEV を取り込みました",
		"カタログ版", cat.CatalogVersion, "受信", len(cat.Vulnerabilities),
		"書き込み", written, "フラグ解除", cleared)
}

// isKnownRansomware は KEV の knownRansomwareCampaignUse を真偽に読み替える。
//
// この項目は **"Known" / "Unknown" という文字列**で来る。値があるかどうかで
// 判定すると "Unknown" まで true になり、ランサムウェアで使われていない CVE が
// 最優先に並ぶ。**"Known" のときだけ true。**
func isKnownRansomware(v string) bool {
	return strings.EqualFold(strings.TrimSpace(v), "known")
}

// ── NVD ──────────────────────────────────────────────────────────────────────

// nvdDetail は cveId 指定で 1 件引いたときの応答。ソフト名検索で使っている
// nvdResponse とは拾う項目が違う（ベクタ・公開日・CWE・参照 URL を足している）。
type nvdDetail struct {
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Published    string `json:"published"`
			LastModified string `json:"lastModified"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Weaknesses []struct {
				Description []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"description"`
			} `json:"weaknesses"`
			References []struct {
				URL string `json:"url"`
			} `json:"references"`
			Metrics struct {
				CvssMetricV31 []nvdCvssV3 `json:"cvssMetricV31"`
				CvssMetricV30 []nvdCvssV3 `json:"cvssMetricV30"`
				CvssMetricV2  []struct {
					BaseSeverity string `json:"baseSeverity"`
					CvssData     struct {
						BaseScore     float64 `json:"baseScore"`
						VectorString  string  `json:"vectorString"`
						AccessVector  string  `json:"accessVector"`
						AccessComplex string  `json:"accessComplexity"`
					} `json:"cvssData"`
				} `json:"cvssMetricV2"`
			} `json:"metrics"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdCvssV3 struct {
	CvssData struct {
		BaseScore        float64 `json:"baseScore"`
		BaseSeverity     string  `json:"baseSeverity"`
		VectorString     string  `json:"vectorString"`
		AttackVector     string  `json:"attackVector"`
		AttackComplexity string  `json:"attackComplexity"`
	} `json:"cvssData"`
}

// cveMeta は 1 件ぶんの、表に書ける形に均した CVE 情報。
type cveMeta struct {
	CVEID            string
	Description      string
	CVSSScore        *float64
	CVSSVector       string
	Severity         string
	AttackVector     string
	AttackComplexity string
	PublishedAt      *time.Time
	LastModifiedAt   *time.Time
	CWEIDs           []string
	References       []string
}

func (s *CVECatalogSync) syncNVD(ctx context.Context) {
	apiKey := strings.TrimSpace(os.Getenv("NVD_API_KEY"))
	interval, maxPerRun := nvdIntervalNoKey, nvdMaxPerRunNoKey
	if apiKey != "" {
		interval, maxPerRun = nvdIntervalWithKey, nvdMaxPerRunWithKey
	}

	pending, total, err := s.pendingCVEIDs(ctx, maxPerRun)
	if err != nil {
		fail(ctx, err, "CVE台帳: 未取得の CVE を数えられませんでした")
		return
	}
	if len(pending) == 0 {
		slog.Debug("CVE台帳: NVD から引くべき CVE はありません")
		return
	}

	fetched, failed, rateLimited := 0, 0, 0
	for i, cveID := range pending {
		if i > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(interval):
			}
		}
		meta, err := s.fetchNVD(ctx, cveID, apiKey)
		if err != nil {
			failed++
			// 持ち越してよい失敗は、この回の判定に効かせない
			// （理由は nvd_ratelimit.go）。
			if reportNVDItemFailure(ctx, "cve_catalog_sync", err,
				"CVE台帳: NVD から引けませんでした", "cve_id", cveID) {
				rateLimited++
			}
			continue
		}
		if meta == nil {
			// NVD に無い CVE（取り下げ・採番のみ）。次の周回で延々引き直さない
			// よう、足跡だけ残す。
			if err := s.markSynced(ctx, cveID); err != nil {
				fail(ctx, err, "CVE台帳: 空振りの足跡を残せませんでした", "cve_id", cveID)
			}
			continue
		}
		if err := s.upsertNVD(ctx, meta); err != nil {
			failed++
			fail(ctx, err, "CVE台帳: NVD の行を書けませんでした", "cve_id", cveID)
			continue
		}
		fetched++
	}

	// **全滅した回は今まで通り赤にする。** 理由は cpe_sync.go の同じ箇所と同じ。
	if fetched == 0 && rateLimited > 0 {
		fail(ctx, errNVDRateLimited, "CVE台帳: この回は 1 件も引けませんでした",
			"レート制限", rateLimited, "今回の対象", len(pending))
	}

	remaining := total - len(pending)
	slog.Info("CVE台帳: NVD を取り込みました",
		// **「失敗」の内訳を出す。** 理由は cpe_sync.go の同じ箇所と同じ。
		"取得", fetched, "失敗", failed, "うちレート制限", rateLimited,
		"今回の対象", len(pending),
		// **打ち切った件数を必ず出す。** ここが黙ると、レート制限で
		// 半分しか引けていない状態が「取り込み完了」と同じ顔で並ぶ。
		"次回に持ち越し", remaining,
		"レート上限", nvdRateLimitNote(apiKey != ""))
}

// pendingCVEIDs は、自社で検出済みなのに NVD をまだ引いていない CVE を返す。
// 第 2 戻り値は上限で切る前の全件数（持ち越しの件数を出すため）。
func (s *CVECatalogSync) pendingCVEIDs(ctx context.Context, limit int) ([]string, int, error) {
	// **cpe_matches からも集める。** CPE 照合で見つかった CVE は、まだ
	// vulnerabilities に入っていない —— scan() が台帳に無い CVE を
	// 「重要度が分からない」として保留するため。ここで vulnerabilities しか
	// 見ないと、**台帳待ちと記録待ちが互いを待って永久に進まない**。
	src := `SELECT v.cve_id FROM vulnerabilities v
			 WHERE v.cve_id IS NOT NULL AND v.cve_id <> ''`
	var args []any
	if store.TableIsThere(ctx, s.pool, "cpe_matches") {
		src += `
			UNION
			SELECT UNNEST(m.cve_ids) AS cve_id FROM cpe_matches m
			 WHERE m.judged_by = $1`
		// 引き直しを待っている行は使わない（該当しない CVE を多く含み、
		// レート枠を食う）。
		args = append(args, store.CPEJudgeVersion)
	}
	q := `
		SELECT DISTINCT src.cve_id FROM (` + src + `) src
		LEFT JOIN cve_catalog c ON c.cve_id = src.cve_id
		WHERE src.cve_id IS NOT NULL AND src.cve_id <> ''
		  AND c.nvd_synced_at IS NULL
		ORDER BY src.cve_id
	`
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var all []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, 0, err
		}
		all = append(all, id)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	total := len(all)
	if limit > 0 && total > limit {
		all = all[:limit]
	}
	return all, total, nil
}

func (s *CVECatalogSync) fetchNVD(ctx context.Context, cveID, apiKey string) (*cveMeta, error) {
	params := url.Values{}
	params.Set("cveId", cveID)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.nvdURL+"?"+params.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if apiKey != "" {
		req.Header.Set("apiKey", apiKey)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nvdHTTPError(resp.StatusCode)
	}

	var d nvdDetail
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		return nil, err
	}
	return parseNVDDetail(cveID, &d), nil
}

// parseNVDDetail は応答を cveMeta に均す。
//
// **切り出してあるのは検査が本物の解釈を呼べるようにするため。** HTTP を
// スタブして「呼んだ」だけ確かめる検査は、この関数の中の取り違え —— v2 の
// accessVector を v3 の語彙のまま入れる類 —— を一切見ない。
func parseNVDDetail(cveID string, d *nvdDetail) *cveMeta {
	if d == nil || len(d.Vulnerabilities) == 0 {
		return nil
	}
	cve := d.Vulnerabilities[0].CVE

	m := &cveMeta{CVEID: cveID}
	if cve.ID != "" {
		m.CVEID = cve.ID
	}

	for _, desc := range cve.Descriptions {
		if desc.Lang == "en" {
			m.Description = desc.Value
			break
		}
	}
	if m.Description == "" && len(cve.Descriptions) > 0 {
		m.Description = cve.Descriptions[0].Value
	}

	switch {
	case len(cve.Metrics.CvssMetricV31) > 0:
		applyCvssV3(m, cve.Metrics.CvssMetricV31[0])
	case len(cve.Metrics.CvssMetricV30) > 0:
		applyCvssV3(m, cve.Metrics.CvssMetricV30[0])
	case len(cve.Metrics.CvssMetricV2) > 0:
		v2 := cve.Metrics.CvssMetricV2[0]
		score := v2.CvssData.BaseScore
		m.CVSSScore = &score
		m.CVSSVector = v2.CvssData.VectorString
		m.Severity = normalizeNVDSeverity(strings.ToLower(v2.BaseSeverity))
		// v2 は語彙が違う（NETWORK / ADJACENT_NETWORK / LOCAL、
		// AccessComplexity は LOW / MEDIUM / HIGH）。v3 の語に寄せる。
		m.AttackVector = normalizeAttackVector(v2.CvssData.AccessVector)
		m.AttackComplexity = normalizeAttackComplexity(v2.CvssData.AccessComplex)
	}

	for _, w := range cve.Weaknesses {
		for _, desc := range w.Description {
			if strings.HasPrefix(desc.Value, "CWE-") {
				m.CWEIDs = appendUnique(m.CWEIDs, desc.Value)
			}
		}
	}
	for _, r := range cve.References {
		if r.URL != "" {
			m.References = appendUnique(m.References, r.URL)
		}
	}

	m.PublishedAt = parseNVDTime(cve.Published)
	m.LastModifiedAt = parseNVDTime(cve.LastModified)
	return m
}

func applyCvssV3(m *cveMeta, c nvdCvssV3) {
	score := c.CvssData.BaseScore
	m.CVSSScore = &score
	m.CVSSVector = c.CvssData.VectorString
	m.Severity = normalizeNVDSeverity(strings.ToLower(c.CvssData.BaseSeverity))
	m.AttackVector = normalizeAttackVector(c.CvssData.AttackVector)
	m.AttackComplexity = normalizeAttackComplexity(c.CvssData.AttackComplexity)
}

// normalizeAttackVector は CVSS v2 / v3 の攻撃元区分を、この製品の語彙に寄せる。
// 知らない語は空にする —— 当てずっぽうで network に倒すと、実際には
// ローカル攻撃しかできない脆弱性が「リモートから攻撃可能」に見える。
func normalizeAttackVector(v string) string {
	switch strings.ToUpper(strings.TrimSpace(v)) {
	case "NETWORK":
		return "network"
	case "ADJACENT_NETWORK", "ADJACENT":
		return "adjacent"
	case "LOCAL":
		return "local"
	case "PHYSICAL":
		return "physical"
	default:
		return ""
	}
}

// normalizeAttackComplexity は v3 の LOW / HIGH と、v2 の LOW / MEDIUM / HIGH を
// 2 値に寄せる。v2 の MEDIUM は **high 側に倒す** —— 「容易に悪用できる」と
// 誤って言う方が、慎重に言うより害が大きい。
func normalizeAttackComplexity(v string) string {
	switch strings.ToUpper(strings.TrimSpace(v)) {
	case "LOW":
		return "low"
	case "MEDIUM", "HIGH":
		return "high"
	default:
		return ""
	}
}

func parseNVDTime(v string) *time.Time {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	// NVD は "2024-02-08T09:15:11.163" のようにタイムゾーンを付けずに返す。
	for _, layout := range []string{
		"2006-01-02T15:04:05.000", "2006-01-02T15:04:05",
		time.RFC3339, "2006-01-02",
	} {
		if t, err := time.Parse(layout, v); err == nil {
			return &t
		}
	}
	return nil
}

func appendUnique(xs []string, v string) []string {
	for _, x := range xs {
		if x == v {
			return xs
		}
	}
	return append(xs, v)
}

// nullableDate は空文字を SQL の NULL にする。"" を ::date にキャストすると
// 22007 で落ちる。
func nullableDate(v string) any {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	return v
}

func (s *CVECatalogSync) upsertNVD(ctx context.Context, m *cveMeta) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO cve_catalog (cve_id, description, cvss_score, cvss_vector, severity,
		                         attack_vector, attack_complexity, published_at,
		                         last_modified_at, cwe_ids, reference_urls,
		                         nvd_synced_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NOW(), NOW())
		ON CONFLICT (cve_id) DO UPDATE SET
			description       = EXCLUDED.description,
			cvss_score        = EXCLUDED.cvss_score,
			cvss_vector       = EXCLUDED.cvss_vector,
			severity          = EXCLUDED.severity,
			attack_vector     = EXCLUDED.attack_vector,
			attack_complexity = EXCLUDED.attack_complexity,
			published_at      = EXCLUDED.published_at,
			last_modified_at  = EXCLUDED.last_modified_at,
			cwe_ids           = EXCLUDED.cwe_ids,
			reference_urls    = EXCLUDED.reference_urls,
			nvd_synced_at     = NOW(),
			updated_at        = NOW()
	`, m.CVEID, m.Description, m.CVSSScore, m.CVSSVector, m.Severity,
		m.AttackVector, m.AttackComplexity, m.PublishedAt, m.LastModifiedAt,
		emptySlice(m.CWEIDs), emptySlice(m.References))
	return err
}

func (s *CVECatalogSync) markSynced(ctx context.Context, cveID string) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO cve_catalog (cve_id, nvd_synced_at, updated_at)
		VALUES ($1, NOW(), NOW())
		ON CONFLICT (cve_id) DO UPDATE SET nvd_synced_at = NOW(), updated_at = NOW()
	`, cveID)
	return err
}

func emptySlice(xs []string) []string {
	if xs == nil {
		return []string{}
	}
	return xs
}

// nvdRateLimitNote は設定画面や運用文書に出すための、いまのレート上限の説明。
// 数字を 2 か所に書くと必ず片方が古くなるので、定数から組む。
func nvdRateLimitNote(hasAPIKey bool) string {
	if hasAPIKey {
		return "APIキーあり: " + strconv.Itoa(nvdMaxPerRunWithKey) + " 件/周回"
	}
	return "APIキーなし: " + strconv.Itoa(nvdMaxPerRunNoKey) + " 件/周回"
}
