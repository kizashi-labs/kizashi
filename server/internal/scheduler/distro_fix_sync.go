package scheduler

// ディストリビューションが直したかを確かめる（Ubuntu Security と Red Hat）。
//
// ここは照会の回し方と Ubuntu の判定。Red Hat の応答の読み方と判定は redhat_fix.go。
//
// **CPE 照合は上流バージョンしか見られない。** Ubuntu の
// `2.9.13+dfsg-1ubuntu0.12` は上流 2.9.13 なので、上流 2.9.13 に影響する CVE は
// すべて「該当」と出る。しかし `ubuntu0.12` にセキュリティ修正がバックポート
// されていれば、その端末は実際には安全。
//
// 実例（2026-09-15 実測）:
//
//	CVE-2022-40303 / libxml2 / jammy → released 2.9.13+dfsg-1ubuntu0.2
//	検証環境に入っているのは          2.9.13+dfsg-1ubuntu0.12
//	→ 修正版より新しいので修正済み。CPE だけでは「該当」のままだった。
//
// ## 判定しない方に倒す
//
// codename が取れない・**端末と違うリリースの修正版しか無い**・パッケージが応答に
// 無い・status が `released` でない —
// どれも **「修正済み」とは言わない**。ここで迷ったら脆弱側に残す。
// 誤って「直っている」と言う方が、誤って「危ない」と言うより害が大きい。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/alertstatus"
	"github.com/edr-platform/server/internal/store"
)

const ubuntuCVEURL = "https://ubuntu.com/security/cves"

// 1 周回に照会する CVE 数（照会先ごと）。相手にレート制限の明示は無いが、
// **相手の負荷を勝手に決めない**ので控えめにし、間隔も空ける。
const (
	distroMaxPerRun  = 60
	distroInterval   = 1200 * time.Millisecond
	distroRefreshAge = 7 * 24 * time.Hour
	// distroSlowInterval — 一時的な失敗（5xx・429・時間切れ）を一度でも見たら、
	// その回の残りはこの間隔に広げる。
	distroSlowInterval = 3 * time.Second
	// distroMaxRetryAfter — Retry-After に従う上限。これより長い指定は 1 分に縮める。
	distroMaxRetryAfter = time.Minute
)

// distroRetryWaits は一時的な失敗のあとの待ち（Retry-After があればそちら）。
//
// 実測 (2026-11-09, 検証 EC2): 48 時間で 503 が 204 回・504 が 22 回・時間切れが十数回。
// 1 件ずつ引くと 200（約 1 秒）で返るので、相手が絞っている。1 回 60 件のうち約半分が
// 落ち、1 件でも落ちると fail で回ごと失敗に数えていたので、11-07 から
// EDRSchedulerNeverSucceeded が鳴り続けていた。
var distroRetryWaits = []time.Duration{5 * time.Second, 15 * time.Second}

// errDistroTransient は取り直しても一時的な失敗が続いたこと（次回に持ち越す）。
var errDistroTransient = errors.New("一時的に応答がありません")

// DistroFixSync は distro_fix_status を Ubuntu Security と Red Hat から埋め、
// 修正済みと分かった vulnerabilities の行を patched にする。
type DistroFixSync struct {
	pool     *pgxpool.Pool
	interval time.Duration
	client   *http.Client
	baseURL  string // Ubuntu Security
	redHat   string // Red Hat Security Data API
}

// distroFeed は照会先 1 つ。端末のディストリごとに、その提供元だけに訊く。
type distroFeed struct {
	name    string
	baseURL string
	// osPattern はこの照会先に訊く端末（agents.os_version の ILIKE）。
	osPattern string
	// redHat は、記録の codename が rhel で始まる側か。同じ CVE を両方に訊くので、
	// 「もう引いた」は照会先ごとに見る。
	redHat bool
	decode func(io.Reader) ([]distroStatus, error)
	save   func(ctx context.Context, cveID string, sts []distroStatus) (int, error)
}

func (d *DistroFixSync) ubuntuFeed() distroFeed {
	return distroFeed{name: "Ubuntu Security", baseURL: d.baseURL, osPattern: "%ubuntu%",
		decode: decodeUbuntuStatuses, save: d.saveStatuses}
}

func (d *DistroFixSync) redHatFeed() distroFeed {
	return distroFeed{name: "Red Hat", baseURL: d.redHat, osPattern: "Red Hat Enterprise Linux%", redHat: true,
		decode: decodeRedHatStatuses, save: d.saveRedHatStatuses}
}

func NewDistroFixSync(pool *pgxpool.Pool) *DistroFixSync {
	return &DistroFixSync{
		pool:     pool,
		interval: 6 * time.Hour,
		client:   &http.Client{Timeout: 45 * time.Second},
		baseURL:  ubuntuCVEURL,
		redHat:   redHatCVEURL,
	}
}

func (d *DistroFixSync) Run(ctx context.Context) {
	// 他の外向き照会（NVD 系）と重ならないようずらす。
	timer := time.NewTimer(18 * time.Minute)
	defer timer.Stop()
	ticker := time.NewTicker(d.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			trackRun(ctx, "distro_fix_sync", d.syncDistroFixes)
		case <-ticker.C:
			trackRun(ctx, "distro_fix_sync", d.syncDistroFixes)
		}
	}
}

func (d *DistroFixSync) syncDistroFixes(ctx context.Context) {
	if !DistroFixCheckEnabled(os.Getenv("DISTRO_FIX_CHECK_ENABLED")) {
		slog.Debug("ディストリ修正状況: DISTRO_FIX_CHECK_ENABLED=false のため照会しません")
		return
	}
	if !store.TableIsThere(ctx, d.pool, "distro_fix_status") {
		slog.Debug("ディストリ修正状況: distro_fix_status がまだありません。マイグレーション待ちです")
		return
	}

	// 片方の照会先が止まっていても、もう片方と判定は進める。
	for _, feed := range []distroFeed{d.ubuntuFeed(), d.redHatFeed()} {
		d.syncFeed(ctx, feed)
		if ctx.Err() != nil {
			return
		}
	}

	// **照会するものが無くても、判定（applyFixes）までは進む。** 判定の結果は照会だけ
	// でなく、端末のパッケージが新しくなっても変わる。以前は照会が無いと戻っていたので、
	// 更新で直った脆弱性が、次に照会の期限（distroRefreshAge）が来るまで未対応の
	// まま残った（2026-12-26、検証 EC2 で実測）。
	patched, closedAlerts, scanErrs := d.applyFixes(ctx)

	slog.Info("ディストリ修正状況: 判定しました",
		"修正済みに更新", patched, "一緒に閉じたアラート", closedAlerts,
		// **読めなかった判定対象の件数。** 0 でないなら、その端末は
		// 修正済みと判定されないまま残っている（個々の失敗は fail で
		// 上げてあるので、ここは総数だけ）。
		"読めなかった判定対象", scanErrs)
}

// syncFeed は照会先 1 つについて、まだ引いていない CVE の状況を引いて記録する。
func (d *DistroFixSync) syncFeed(ctx context.Context, feed distroFeed) {
	targets, total, err := d.pendingCVEs(ctx, feed)
	if err != nil {
		fail(ctx, err, "ディストリ修正状況: 照会対象を数えられませんでした", "照会先", feed.name)
		return
	}
	if len(targets) > distroMaxPerRun {
		targets = targets[:distroMaxPerRun]
	}

	fetched, failed, deferred, rows := 0, 0, 0, 0
	spacing := distroInterval
	// 取り直しの前の待ち。この回の中で待つので、止めるときは ctx で抜ける。
	sleep := func(ctx context.Context, wait time.Duration) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
			return nil
		}
	}
	for i, cveID := range targets {
		if i > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(spacing):
			}
		}
		statuses, throttled, err := d.fetchCVEWithRetry(ctx, feed, cveID, sleep)
		if throttled {
			// 取り直して取れた場合も含め、一度でも絞られたら残りは間隔を広げる。
			spacing = distroSlowInterval
		}
		if errors.Is(err, errDistroTransient) {
			// **相手が一時的に絞っているだけ。** 次の回に持ち越す（まだ照会していない
			// 扱いのまま残るので pendingCVEs が拾い直す）。回ごと失敗にはしない —— 1 件でも
			// 落ちると失敗にしていたので、半分取れた回も「一度も成功していない」に見えた。
			// 1 件も取れなかった回だけは下で fail にする。
			deferred++
			slog.Warn("ディストリ修正状況: 照会先が一時的に応答しないため次回に持ち越します",
				"照会先", feed.name, "cve_id", cveID, "error", err)
			continue
		}
		if err != nil {
			failed++
			fail(ctx, err, "ディストリ修正状況: 照会先から引けませんでした", "照会先", feed.name, "cve_id", cveID)
			continue
		}
		n, err := feed.save(ctx, cveID, statuses)
		if err != nil {
			failed++
			fail(ctx, err, "ディストリ修正状況: 結果を書けませんでした", "照会先", feed.name, "cve_id", cveID)
			continue
		}
		fetched++
		rows += n
	}

	if fetched == 0 && deferred > 0 {
		// 1 件も取れていない —— 相手が止まっている。これは「この回は仕事ができなかった」。
		fail(ctx, errDistroTransient, "ディストリ修正状況: 照会先から 1 件も引けませんでした",
			"照会先", feed.name, "持ち越し", deferred)
	}

	slog.Info("ディストリ修正状況: 照会しました", "照会先", feed.name,
		"取得", fetched, "失敗", failed, "一時的な失敗で持ち越し", deferred, "記録した状況", rows,
		// **持ち越しを必ず出す。** 黙ると「全部確かめた」に見える。
		"次回に持ち越し", total-len(targets))
}

// pendingCVEs は、ディストリ由来の記録が付いていて、まだ修正状況を引いていない
// CVE を返す。
//
// **`cpe_upstream_distro` の行だけが対象。** `cpe_exact`（提供元が配る版その
// ままで照合できたもの）は上流バージョンの話ではないので、ディストリの
// バックポートという概念が無い。
func (d *DistroFixSync) pendingCVEs(ctx context.Context, feed distroFeed) ([]string, int, error) {
	rows, err := d.pool.Query(ctx, `
		SELECT DISTINCT v.cve_id
		  FROM vulnerabilities v
		  JOIN agents a ON a.id = v.agent_id
		 WHERE v.match_source = 'cpe_upstream_distro'
		   AND v.status = 'open'
		   AND v.cve_id IS NOT NULL AND v.cve_id <> ''
		   AND a.os_type = 'linux'
		   AND a.os_version ILIKE $2
		   AND NOT EXISTS (
		         SELECT 1 FROM distro_fix_status f
		          WHERE f.cve_id = v.cve_id
		            AND (f.codename LIKE 'rhel%') = $3
		            AND f.synced_at > $1)
		 ORDER BY v.cve_id
	`, time.Now().Add(-distroRefreshAge), feed.osPattern, feed.redHat)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, 0, err
		}
		out = append(out, id)
	}
	return out, len(out), rows.Err()
}

// ubuntuCVEResponse は Ubuntu Security API の応答から必要な部分だけ。
//
// **修正版は `description` に入る。** 名前から想像しにくいが、
// `status: released` のときここに `2.9.13+dfsg-1ubuntu0.2` が入る
// （2026-09-15 に実応答で確認）。
type ubuntuCVEResponse struct {
	ID       string `json:"id"`
	Packages []struct {
		Name     string `json:"name"`
		Statuses []struct {
			ReleaseCodename string `json:"release_codename"`
			Status          string `json:"status"`
			Description     string `json:"description"`
		} `json:"statuses"`
	} `json:"packages"`
}

// distroStatus は 1 (パッケージ, リリース) ぶんの状況。
type distroStatus struct {
	Package      string
	Codename     string
	Status       string
	FixedVersion string
}

// fetchCVEWithRetry は一時的な失敗（5xx・429・時間切れ）を distroRetryWaits の分だけ
// 取り直す。それでも一時的な失敗なら errDistroTransient を包んで返す。throttled は、
// 最後に取れた場合も含めて**一度でも一時的な失敗を見たか**（呼び出し側が間隔を広げる）。
func (d *DistroFixSync) fetchCVEWithRetry(ctx context.Context, feed distroFeed, cveID string,
	sleep func(context.Context, time.Duration) error) (sts []distroStatus, throttled bool, err error) {
	var last error
	for attempt := 0; ; attempt++ {
		sts, retryAfter, err := d.fetchCVEOnce(ctx, feed, cveID)
		if err == nil {
			return sts, throttled, nil
		}
		if !isTransientDistroErr(ctx, err) {
			return nil, throttled, err
		}
		throttled = true
		last = err
		if attempt >= len(distroRetryWaits) {
			return nil, true, fmt.Errorf("%w: %v", errDistroTransient, last)
		}
		wait := distroRetryWaits[attempt]
		if retryAfter > 0 {
			// 相手の指定に従う。長すぎる指定は捨てずに 1 分に縮める（捨てて 5 秒で
			// 取り直すと、相手がまだ止まっている間に取り直しを使い切る）。
			wait = min(retryAfter, distroMaxRetryAfter)
		}
		if err := sleep(ctx, wait); err != nil {
			return nil, true, err
		}
	}
}

// distroHTTPError は応答の状態コード。一時的かどうかの判断に使う。
type distroHTTPError struct{ code int }

func (e distroHTTPError) Error() string { return fmt.Sprintf("HTTP %d", e.code) }

// isTransientDistroErr は取り直す価値のある失敗か。呼び出し側の ctx が終わった
// （停止中）ものは取り直さない。
func isTransientDistroErr(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	var he distroHTTPError
	if errors.As(err, &he) {
		return he.code == http.StatusTooManyRequests || he.code >= 500
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (d *DistroFixSync) fetchCVEOnce(ctx context.Context, feed distroFeed, cveID string) ([]distroStatus, time.Duration, error) {
	url := feed.baseURL + "/" + cveID + ".json"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		// 提供元が追跡していない CVE。**失敗ではない**が、状況も無い。
		return nil, 0, nil
	}
	if resp.StatusCode != http.StatusOK {
		var ra time.Duration
		if secs, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && secs > 0 {
			ra = time.Duration(secs) * time.Second
		}
		return nil, ra, distroHTTPError{code: resp.StatusCode}
	}

	sts, err := feed.decode(resp.Body)
	return sts, 0, err
}

func decodeUbuntuStatuses(body io.Reader) ([]distroStatus, error) {
	var r ubuntuCVEResponse
	if err := json.NewDecoder(body).Decode(&r); err != nil {
		return nil, err
	}
	return parseUbuntuStatuses(&r), nil
}

// parseUbuntuStatuses は応答を平らな一覧に均す。
//
// **切り出してあるのは検査が本物の解釈を呼べるようにするため。**
// `description` に修正版が入るという構造は、スタブでは再現されない。
func parseUbuntuStatuses(r *ubuntuCVEResponse) []distroStatus {
	if r == nil {
		return nil
	}
	var out []distroStatus
	for _, p := range r.Packages {
		name := strings.TrimSpace(p.Name)
		if name == "" {
			continue
		}
		for _, s := range p.Statuses {
			code := strings.TrimSpace(s.ReleaseCodename)
			if code == "" {
				continue
			}
			ds := distroStatus{
				Package:  name,
				Codename: code,
				Status:   strings.TrimSpace(s.Status),
			}
			// 修正版は released のときだけ意味を持つ。ほかの status の
			// description は説明文なので、**バージョンとして読まない**。
			if ds.Status == "released" {
				ds.FixedVersion = strings.TrimSpace(s.Description)
			}
			out = append(out, ds)
		}
	}
	return out
}

func (d *DistroFixSync) saveStatuses(ctx context.Context, cveID string, sts []distroStatus) (int, error) {
	n := 0
	for _, s := range sts {
		_, err := d.pool.Exec(ctx, `
			INSERT INTO distro_fix_status (cve_id, package, codename, status, fixed_version, synced_at)
			VALUES ($1, $2, $3, $4, $5, NOW())
			ON CONFLICT (cve_id, package, codename) DO UPDATE SET
				status        = EXCLUDED.status,
				fixed_version = EXCLUDED.fixed_version,
				synced_at     = NOW()
		`, cveID, s.Package, s.Codename, s.Status, s.FixedVersion)
		if err != nil {
			return n, err
		}
		n++
	}
	if len(sts) == 0 {
		// **引いた事実を残す。** 残さないと毎周回で同じ CVE を引き直す。
		_, err := d.pool.Exec(ctx, `
			INSERT INTO distro_fix_status (cve_id, package, codename, status, synced_at)
			VALUES ($1, '', '', 'unknown', NOW())
			ON CONFLICT (cve_id, package, codename) DO UPDATE SET synced_at = NOW()
		`, cveID)
		if err != nil {
			return 0, err
		}
	}
	return n, nil
}

// distroAlias は、在庫の名前とは違う名前で Ubuntu が修正を出しているもの。
type distroAlias struct {
	pkg       string // 在庫（vulnerabilities.affected_package）の名前
	source    string // Ubuntu Security が修正を書いているソースパッケージ
	installed string // 修正版と比べる、端末に入っているパッケージ
	// component は、source が pkg そのものではなく pkg の使う部品であること。
	// 部品が直っていても pkg の側に直すところが残っていれば、修正済みにしない。
	component bool
}

// distroAliases は**対応を 1 件ずつ確かめたものだけ**を入れる。推測で足すと、
// 直っていない脆弱性を修正済みにする。
//
// gnupg: Ubuntu のソースは gnupg2。CVE-2022-3515 は NVD では GnuPG の CVE だが
// 直ったのは部品の libksba で、Ubuntu も libksba の版だけを書いている
// （jammy は 1.6.0-2ubuntu0.1。2026-12-26 確認）。
var distroAliases = []distroAlias{
	{pkg: "gnupg", source: "gnupg2", installed: "gnupg"},
	{pkg: "gnupg", source: "libksba", installed: "libksba8", component: true},
}

// distroAliasColumns は distroAliases を UNNEST に渡す形にする。
func distroAliasColumns() (pkgs, sources, installed []string, components []bool) {
	for _, a := range distroAliases {
		pkgs = append(pkgs, a.pkg)
		sources = append(sources, a.source)
		installed = append(installed, a.installed)
		components = append(components, a.component)
	}
	return pkgs, sources, installed, components
}

// applyFixes は「入っている版 >= 修正版」の行を patched にする。
//
// 比較は Go 側で行う（SQL では dpkg の規則を書けない）。
func (d *DistroFixSync) applyFixes(ctx context.Context) (patchedCount, closedAlerts, scanErrCount int) {
	pkgs, sources, installedNames, components := distroAliasColumns()
	rows, err := d.pool.Query(ctx, `
		WITH alias AS (
			SELECT * FROM UNNEST($1::text[], $2::text[], $3::text[], $4::bool[])
			           AS t(pkg, source, installed, component)
		)
		SELECT v.id, v.cve_id, v.affected_package, n.source,
		       COALESCE(es.version, ''), COALESCE(a.os_version, ''),
		       f.codename, f.fixed_version
		  FROM vulnerabilities v
		  JOIN agents a ON a.id = v.agent_id
		 CROSS JOIN LATERAL (
		        SELECT v.affected_package AS source, v.affected_package AS installed, FALSE AS component
		         UNION ALL
		        SELECT al.source, al.installed, al.component FROM alias al WHERE al.pkg = v.affected_package
		       ) n
		  JOIN endpoint_software es
		    ON es.agent_id = v.agent_id AND es.name = n.installed
		  JOIN distro_fix_status f
		    ON f.cve_id = v.cve_id AND f.package = n.source
		 WHERE v.match_source = 'cpe_upstream_distro'
		   AND v.status = 'open'
		   AND f.status = 'released'
		   AND f.fixed_version <> ''
		   AND a.os_type = 'linux'
		   -- 部品の修正で済むのは、本体の側に直すところが無いときだけ。
		   AND NOT (n.component AND EXISTS (
		         SELECT 1 FROM distro_fix_status own
		          WHERE own.cve_id = v.cve_id
		            AND own.codename = f.codename
		            AND own.status NOT IN ('DNE', 'not-affected')
		            AND (own.package = v.affected_package
		                 OR own.package IN (SELECT al.source FROM alias al
		                                     WHERE al.pkg = v.affected_package AND NOT al.component))))
	`, pkgs, sources, installedNames, components)
	if err != nil {
		fail(ctx, err, "ディストリ修正状況: 判定対象を読めませんでした")
		return 0, 0, 0
	}
	defer rows.Close()

	var fixes []distroFix
	scanErrs := 0
	for rows.Next() {
		var id, cveID, pkg, source, installed, osVersion, codename, fixedVersion string
		if err := rows.Scan(&id, &cveID, &pkg, &source, &installed, &osVersion, &codename, &fixedVersion); err != nil {
			// **黙って飛ばさない。** 読めなかった行は判定対象から静かに消え、
			// その端末は「まだ脆弱」のまま残る —— 直っているのに直っていない
			// ことになるが、外からは何も起きていないように見える。
			scanErrs++
			fail(ctx, err, "ディストリ修正状況: 判定対象の行を読めませんでした")
			continue
		}
		if fixedInRelease(osVersion, codename, installed, fixedVersion) {
			fixes = append(fixes, distroFix{id, cveID, pkg, source, installed, fixedVersion})
		}
	}
	if err := rows.Err(); err != nil {
		fail(ctx, err, "ディストリ修正状況: 判定対象の読み出しが途中で終わりました")
	}

	redHat, redHatScanErrs := d.redHatFixes(ctx)
	patchedCount, closedAlerts = writePatched(ctx, d.pool, append(fixes, redHat...))
	return patchedCount, closedAlerts, scanErrs + redHatScanErrs
}

// fixedInRelease は、端末に入っている版が**その端末のリリースの**修正版以上かを返す。
//
// distro_fix_status には同じ CVE の修正版がリリースごとに並ぶ。別のリリースの版と
// 比べてはいけない。以前は端末のリリース名が取れることしか見ておらず、行の
// codename を突き合わせていなかった。実測 (2026-12-22、検証 EC2): jammy の端末の
// dbus / CVE-2023-34969 は jammy では `needed`（未修正）なのに、xenial の修正版
// `1.10.6-1ubuntu3.6+esm3` より新しいという理由で修正済みになっていた。
func fixedInRelease(osVersion, codename, installed, fixedVersion string) bool {
	release := UbuntuCodename(osVersion)
	if release == "" || release != codename {
		return false
	}
	if installed == "" || fixedVersion == "" {
		return false
	}
	return CompareDebVersion(installed, fixedVersion) >= 0
}

// distroFix は「入っている版の方が新しい」と判定できた 1 行。
type distroFix struct {
	id           string
	cveID        string
	pkg          string
	source       string // 修正版を書いているソースパッケージ。pkg と違うことがある
	installed    string // source の側の、端末に入っている版
	fixedVersion string
}

// distroQuerier は writePatched が要る最小限。*pgxpool.Pool が満たす。
type distroQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// writePatched は fixes を patched にし、対応するアラートを閉じる。
// 返すのは**実際に動いた行数**と、閉じたアラートの件数。
//
// アラートを閉じないと、直っている脆弱性が未対応として残り続ける（スキャナーは
// 行が新しく入ったときに作るだけで、閉じる側がどこにも無かった）。実測
// (2026-12-22、検証 EC2): 修正済みの行に対応する未対応アラートが 394 件あった。
//
// **1 つの文で書く。** 分けると、行だけ patched になってアラートを閉じ損ねたとき、
// 次の回は status='open' に当たらず、そのアラートは二度と閉じられない。
func writePatched(ctx context.Context, q distroQuerier, fixes []distroFix) (patched, closedAlerts int) {
	for _, f := range fixes {
		var rowsMoved, alertsClosed int
		err := q.QueryRow(ctx, `
			WITH p AS (
				UPDATE vulnerabilities
				   SET status = 'patched', distro_fixed_version = $2, updated_at = NOW()
				 WHERE id = $1::uuid AND status = 'open'
				RETURNING agent_id
			), c AS (
				UPDATE alerts a
				   SET status = 'auto_resolved', resolved_at = NOW(), updated_at = NOW()
				  FROM p
				 WHERE a.agent_id = p.agent_id
				   AND a.source = 'vulnerability_scanner'
				   AND a.title = $3
				   AND a.status IN (`+alertstatus.ActiveSQL+`)
				RETURNING a.id
			)
			SELECT (SELECT COUNT(*) FROM p), (SELECT COUNT(*) FROM c)
		`, f.id, f.fixedVersion, vulnAlertTitle(f.cveID, f.pkg)).Scan(&rowsMoved, &alertsClosed)
		if err != nil {
			fail(ctx, err, "ディストリ修正状況: patched に更新できませんでした",
				"cve_id", f.cveID, "package", f.pkg)
			continue
		}
		// **実際に動いた行だけ数える。** 在庫に同じ名前の行が複数あると、同じ
		// 脆弱性の行が何度も候補に挙がる。2 回目以降は `status = 'open'` に
		// 当たらず 0 行になるが、それも数えると DB の実態より多く報告する
		// （検証環境の初回実行で「151 件直した」に対し DB は 33 行だった）。
		if rowsMoved == 0 {
			continue
		}
		patched++
		closedAlerts += alertsClosed
		slog.Info("ディストリ修正状況: バックポートで修正済みと判定しました",
			"cve_id", f.cveID, "package", f.pkg, "修正を出したパッケージ", f.source,
			"入っている版", f.installed, "修正版", f.fixedVersion, "閉じたアラート", alertsClosed)
	}
	return patched, closedAlerts
}
