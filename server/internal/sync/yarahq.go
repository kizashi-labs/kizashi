// Package sync provides community threat intelligence synchronization.
// YARAHQSyncer fetches detection rules from the Yara-Rules/community GitHub
// repository and imports them into the local yara_rules store.
//
// Strategy:
//  1. Fetch the full git-tree from GitHub API in one request.
//  2. Filter paths to .yar files under the configured directories.
//  3. Download raw file content from raw.githubusercontent.com
//     (not counted against GitHub API rate limits).
//  4. Parse each .yar file, split into individual rules, and upsert into DB.
package sync

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/edr-platform/server/internal/rulebundle"
	"github.com/edr-platform/server/internal/safego"
	"github.com/edr-platform/server/internal/store"
)

const (
	yaraHQOwner  = "Yara-Rules"
	yaraHQRepo   = "rules"
	yaraHQBranch = "master"

	// 取得先のベース URL。テストから差し替えられるよう、組み立て時は
	// 定数を直接使わず YARAHQSyncer のフィールドを参照する。
	defaultYARAAPIBase = "https://api.github.com"
	defaultYARARawBase = "https://raw.githubusercontent.com"
)

// DefaultYARAPaths lists the Yara-Rules/rules directories to import.
// Directory names in the repo are lowercase (e.g., malware, exploit_kits).
var DefaultYARAPaths = []string{
	"malware",
	"antidebug_antivm",
	"exploit_kits",
	"cve_rules",
	"maldocs",
	"packers",
	"mobile_malware",
}

// Compiled regexes for YARA rule parsing.
var (
	// 1: 修飾（private / global）、2: 名前。private rule もルールの始まりとして
	// 数える（数えないと、前のルールの本文に連結されるか、先頭なら捨てられる）。
	reRuleName   = regexp.MustCompile(`(?m)^\s*((?:(?:private|global)\s+)*)rule\s+(\w+)(?:\s*:\s*[\w\s]+)?\s*\{`)
	reIdent      = regexp.MustCompile(`\w+`)
	reRuleTags   = regexp.MustCompile(`(?m)^\s*rule\s+\w+\s*:\s*([\w\s]+)\s*\{`)
	reMetaDesc   = regexp.MustCompile(`(?i)(?:description|desc)\s*=\s*"([^"]*)"`)
	reMetaSev    = regexp.MustCompile(`(?i)severity\s*=\s*"([^"]*)"`)
	reMetaAuthor = regexp.MustCompile(`(?i)author\s*=\s*"([^"]*)"`)
	reWordBound  = regexp.MustCompile(`[_]+`)
	reCamelBound = regexp.MustCompile(`([a-z])([A-Z])`)
)

// YARAHQSyncer fetches and imports community YARA rules from GitHub.
type YARAHQSyncer struct {
	store       *store.YARAStore
	client      *http.Client
	githubToken string

	// 取得先のベース URL。既定は GitHub 本体で、テストが httptest サーバへ
	// 向けるためだけに差し替える。
	apiBase string
	rawBase string

	mu     sync.Mutex
	status *SyncStatus
}

// NewYARAHQSyncer creates a YARAHQSyncer.
func NewYARAHQSyncer(s *store.YARAStore, githubToken string) *YARAHQSyncer {
	return &YARAHQSyncer{
		store:       s,
		client:      &http.Client{Timeout: 30 * time.Second},
		githubToken: githubToken,
		apiBase:     defaultYARAAPIBase,
		rawBase:     defaultYARARawBase,
	}
}

// Status returns a snapshot of the current (or last) sync status.
func (s *YARAHQSyncer) Status() *SyncStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.status == nil {
		return nil
	}
	cp := *s.status
	cp.Errors = append([]string(nil), s.status.Errors...)
	return &cp
}

// IsRunning reports whether a sync is in progress.
func (s *YARAHQSyncer) IsRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status != nil && s.status.Running
}

// isRecommendedRule returns true for rules that should be enabled by default.
// Recommended = CVE rules (high specificity) + webshell rules (critical for servers)
// + malware rules with critical severity.
func isRecommendedRule(filePath, name, severity string) bool {
	lower := strings.ToLower(filePath + " " + name)
	switch {
	case strings.Contains(lower, "cve"):
		return true // 特定CVEに対応する精度の高いルール
	case strings.Contains(lower, "webshell"):
		return true // Webサーバー運用環境で必須
	case severity == "critical":
		return true // クリティカル重要度のルール
	}
	return false
}

// Sync fetches YARA rules from the configured paths and imports them.
// autoEnable=true enables all imported rules; false imports as disabled except
// recommended rules (CVE, webshell, critical severity) which are always enabled.
func (s *YARAHQSyncer) Sync(ctx context.Context, autoEnable bool, paths []string) error {
	if s.IsRunning() {
		return fmt.Errorf("同期は既に実行中です")
	}
	if len(paths) == 0 {
		paths = DefaultYARAPaths
	}

	s.mu.Lock()
	s.status = &SyncStatus{Running: true, StartedAt: time.Now()}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.status.Running = false
		s.status.FinishedAt = time.Now()
		s.mu.Unlock()
	}()

	slog.Info("Yara-Rules/rulesのリポジトリツリーを取得中")
	tree, err := s.fetchYARARepoTree(ctx)
	if err != nil {
		s.mu.Lock()
		s.status.Failed++
		s.status.Errors = append(s.status.Errors, fmt.Sprintf("リポジトリツリーの取得に失敗: %v", err))
		s.mu.Unlock()
		return fmt.Errorf("リポジトリツリーの取得に失敗しました: %w", err)
	}

	var targetFiles []string
	for _, item := range tree {
		if item.Type != "blob" || !strings.HasSuffix(item.Path, ".yar") {
			continue
		}
		for _, prefix := range paths {
			if strings.HasPrefix(item.Path, prefix+"/") || strings.HasPrefix(item.Path, prefix) {
				targetFiles = append(targetFiles, item.Path)
				break
			}
		}
	}

	s.mu.Lock()
	s.status.Total = len(targetFiles)
	s.mu.Unlock()

	slog.Info("YARAルールファイルを発見しました", "count", len(targetFiles))

	// 1. 全部取得する。2. まとめて切り出す（ファイルをまたぐ private rule を
	// 引くため。parseYARAFiles）。3. 登録する。
	sem := make(chan struct{}, fetchConcurrency)
	var wg sync.WaitGroup

	fetched := make([]*yaraFile, len(targetFiles))
	for i, path := range targetFiles {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		i, p := i, path
		safego.Go("sync.YARAHQSyncer.fetchFile", func() {
			defer wg.Done()
			defer func() { <-sem }()
			fetched[i] = s.fetchYARAFile(ctx, p)
		})
	}
	wg.Wait()

	files := make([]yaraFile, 0, len(fetched))
	for _, f := range fetched {
		if f != nil {
			files = append(files, *f)
		}
	}
	parsed := parseYARAFiles(files, autoEnable)

	for i := range files {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		path, rules := files[i].path, parsed[i]
		safego.Go("sync.YARAHQSyncer.upsertFile", func() {
			defer wg.Done()
			defer func() { <-sem }()
			s.upsertYARARules(ctx, path, rules)
		})
	}
	wg.Wait()

	s.disableWithdrawn(ctx, files, len(targetFiles))

	st := s.Status()
	slog.Info("Yara-Rules/community同期完了",
		"imported", st.Imported,
		"updated", st.Updated,
		"skipped", st.Skipped,
		"failed", st.Failed,
	)
	return nil
}

// disableWithdrawn は、作者が注記にして取り下げたルールの、取り込み済みの行を
// 無効にする（commentedOutRuleNames）。
//
// **取得できなかったファイルが 1 本でもあれば何もしない。** 生きたルールの
// 一覧が欠けると、別のファイルで生きている同名のルールを「取り下げ」と読む。
func (s *YARAHQSyncer) disableWithdrawn(ctx context.Context, files []yaraFile, want int) {
	if len(files) != want || ctx.Err() != nil {
		slog.Warn("取得できなかったファイルがあるので、取り下げられたルールの無効化を見送ります",
			"fetched", len(files), "targets", want)
		return
	}
	names := commentedOutRuleNames(files)
	if len(names) == 0 || s.store == nil {
		return
	}
	disabled, err := s.store.DisableWithdrawnImports(ctx, names)
	if err != nil {
		s.recordYARAError(fmt.Sprintf("取り下げられたルールを無効にできません: %v", err))
		return
	}
	if len(disabled) > 0 {
		// 黙って減らさない。画面の一覧でも無効として見える。
		slog.Warn("作者が注記で取り下げたルールを無効にしました（取り込み済みの行が有効のまま残っていた）",
			"count", len(disabled), "names", strings.Join(disabled, ","))
	}
}

// fetchYARAFile fetches a single .yar file (nil when it could not be fetched;
// the failure is recorded).
func (s *YARAHQSyncer) fetchYARAFile(ctx context.Context, path string) *yaraFile {
	rawURL := fmt.Sprintf(
		"%s/%s/%s/%s/%s",
		s.rawBase, yaraHQOwner, yaraHQRepo, yaraHQBranch, path,
	)

	content, err := s.fetchRaw(ctx, rawURL)
	if err != nil {
		s.recordYARAError(fmt.Sprintf("%s: fetch failed: %v", path, err))
		return nil
	}
	return &yaraFile{path: path, content: content}
}

// upsertYARARules upserts the rules split out of one file into the DB.
func (s *YARAHQSyncer) upsertYARARules(ctx context.Context, path string, rules []store.UpsertYARARuleInput) {
	if len(rules) == 0 {
		s.mu.Lock()
		s.status.Skipped++
		s.mu.Unlock()
		return
	}

	for _, rule := range rules {
		created, err := s.store.Upsert(ctx, rule)
		if err != nil {
			s.recordYARAError(fmt.Sprintf("%s [%s]: db upsert failed: %v", path, rule.Name, err))
			continue
		}
		s.mu.Lock()
		if created {
			s.status.Imported++
		} else {
			s.status.Updated++
		}
		s.mu.Unlock()
	}
}

func (s *YARAHQSyncer) recordYARAError(msg string) {
	s.mu.Lock()
	s.status.Failed++
	if len(s.status.Errors) < 50 {
		s.status.Errors = append(s.status.Errors, msg)
	}
	s.mu.Unlock()
}

func (s *YARAHQSyncer) fetchYARARepoTree(ctx context.Context) ([]treeItem, error) {
	url := fmt.Sprintf(
		"%s/repos/%s/%s/git/trees/%s?recursive=1",
		s.apiBase, yaraHQOwner, yaraHQRepo, yaraHQBranch,
	)
	body, err := s.fetchYARA(ctx, url)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Tree      []treeItem `json:"tree"`
		Truncated bool       `json:"truncated"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("tree JSONのパースに失敗しました: %w", err)
	}
	if resp.Truncated {
		slog.Warn("GitHubツリーレスポンスが切り捨てられました — 一部のルールがスキップされます")
	}
	return resp.Tree, nil
}

func (s *YARAHQSyncer) fetchYARA(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "edr-platform-sync/1.0")
	if s.githubToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.githubToken)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, url)
	}
	return io.ReadAll(resp.Body)
}

func (s *YARAHQSyncer) fetchRaw(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "edr-platform-sync/1.0")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

// ─── YARA Parsing ─────────────────────────────────────────────────────────────

// parseYARARules splits a .yar file into individual rules and extracts metadata.
// Each rule is returned as an UpsertYARARuleInput ready for DB upsert.
func parseYARARules(content []byte, filePath string, autoEnable bool) []store.UpsertYARARuleInput {
	return parseYARARulesShared(content, filePath, autoEnable, nil)
}

// yaraFile は同期で取得した .yar ファイル 1 本。
type yaraFile struct {
	path    string
	content []byte
}

// parseYARAFiles は、取得したファイルをまとめて切り出す（結果は files と同じ並び）。
//
// **1 本ずつではなくまとめて読むのは、ファイルをまたぐ private rule のため。**
// Yara-Rules/rules は複数のファイルで使う部品を malware/000_common_rules.yar に
// まとめ（`private rule is__elf`）、本家はインデックスの include でそれを先に
// 読ませる。1 本ずつ切り出すと参照する側の行に部品が無く、端末では「未定義の
// ルール参照」で未評価になる（2026-12-07 の実測で Mirai_Okiru・TinyShell など 10 本）。
func parseYARAFiles(files []yaraFile, autoEnable bool) [][]store.UpsertYARARuleInput {
	shared := newSharedPrivates(files)
	out := make([][]store.UpsertYARARuleInput, len(files))
	for i, f := range files {
		out[i] = parseYARARulesShared(f.content, f.path, autoEnable, shared)
	}
	return out
}

// parseYARARulesShared は parseYARARules に、他のファイルの private rule の索引
// （nil なら使わない）を足したもの。
func parseYARARulesShared(content []byte, filePath string, autoEnable bool, shared *sharedPrivates) []store.UpsertYARARuleInput {
	text := string(content)

	// ルールの見出しと本文の範囲（注記・文字列の中の見出しは数えない。ruleSpans）
	spans := ruleSpans(text)
	if len(spans) == 0 {
		return nil
	}

	// まずファイルの中のルールを全部（private・global も）切り出す。
	type parsedRule struct {
		name     string
		modifier string
		body     string
		m        []int
	}
	all := make([]parsedRule, 0, len(spans))
	privates := privateRules{order: map[string]int{}, body: map[string]string{}}
	for _, sp := range spans {
		m := sp.m
		// 本文は見出しからそのルールの閉じ括弧まで（ruleSpans）
		r := parsedRule{
			name:     text[m[4]:m[5]],
			modifier: strings.ToLower(text[m[2]:m[3]]),
			body:     text[m[0]:sp.end],
			m:        m,
		}
		if strings.Contains(r.modifier, "private") && !strings.Contains(r.modifier, "global") {
			privates.order[r.name] = len(all)
			privates.body[r.name] = strings.TrimSpace(r.body)
		}
		all = append(all, r)
	}

	var results []store.UpsertYARARuleInput

	bodyOf := func(body string) string { return strings.TrimSpace(body) }
	if inlinePrivateRules() {
		bodyOf = func(body string) string { return withPrivateDeps(body, filePath, privates, shared) }
	}

	for _, pr := range all {
		// private rule は単独の行にしない（参照する側に載せる）。global rule は
		// 一式に連結すると全ルールに効いてしまうので取り込まない。
		if pr.modifier != "" {
			continue
		}
		name := pr.name
		m := pr.m
		ruleBody := pr.body
		// Extract meta block (between "meta:" and next section keyword)
		desc := extractMeta(reMetaDesc, ruleBody)
		if desc == "" {
			// メタブロックに description/desc がない場合、ルール名から説明文を生成
			desc = ruleNameToDescription(name, filePath, extractMeta(reMetaAuthor, ruleBody))
		}
		// 有効化ガイダンスをすべてのルールに追記
		desc = desc + " ▶ " + whenToEnableGuidance(filePath, name)
		// normalizeSeverityはwazuh.goで定義された共通関数を使用
		sev := normalizeSeverity(extractMeta(reMetaSev, ruleBody))
		if sev == "" {
			sev = severityFromPath(filePath)
		}

		// Extract YARA tags from rule declaration: rule Foo : tag1 tag2 {
		//
		// 見出し全体（「{」まで）を渡す。以前は「rule 名前」と次の 1 文字だけを
		// 渡していて、印は 1 つも DB に残らなかった（2026-12-07 に気づいた。
		// 検証 EC2 の 11,850 本のうち見出しに印のある 8,128 本がすべて空）。
		tags := importedTags(extractYARATags(text[m[0]:m[1]]))
		// 印の無い情報用のルール（antidebug_antivm の anti_dbg・Check_VmTools …）は
		// 場所で印を付ける。印は DB に残る（Upsert は印を消さない）ので、publish と
		// 画面の「公開の状態」は印だけを見れば外せる（rulebundle.Select）。
		if rulebundle.InformationalPath(filePath) && !hasTagFold(tags, rulebundle.InformationalTag) {
			tags = append(tags, rulebundle.InformationalTag)
		}
		// 正規のファイルに広く当たると実測で分かったもの（場所と名前の組で決める）
		if rulebundle.NoisyImport(filePath, name) && !hasTagFold(tags, rulebundle.NoisyTag) {
			tags = append(tags, rulebundle.NoisyTag)
		}

		// autoEnable=true → 全ルールを有効化
		// autoEnable=false → 推奨ルールのみ有効化（CVE・Webシェル・Critical）
		// 配らない印のもの（情報用・誤検知が多い）は autoEnable でも有効にしない。
		// 取り込みはする（画面で見られる）が、配布の側（rulebundle.Select）でも外す。
		// 既に有効な行は Upsert が無効へ倒さないので、外すのは配布の側の仕事。
		enabled := autoEnable || isRecommendedRule(filePath, name, sev)
		if rulebundle.Undistributed(rulebundle.Rule{Name: name, Content: ruleBody, Tags: tags}) {
			enabled = false
		}

		results = append(results, store.UpsertYARARuleInput{
			Name:        name,
			Description: desc,
			Content:     bodyOf(ruleBody),
			Tags:        tags,
			Enabled:     enabled,
			Severity:    sev,
			Category:    inferCategory(filePath, name, tags),
		})
	}
	return results
}

// ruleSpans は、ファイルの中のルールの見出しと本文の範囲（注記・文字列・正規表現の
// 外にある見出しだけ）を返す。
//
// **見出しの正規表現だけで切ると、注記で無効化されたルールの見出しでも切る。**
// 公開ルールには `/* rule X { … } */` の形で無効化されたルールがある
// （Yara-Rules/rules の 7 ディレクトリで 2026-12-08 に 29 か所）。以前はそこで切ったので、
//
//   - 直前のルールの本文が開いた `/*` で終わり（28 本）、
//   - 無効化されたルールが、余った `*/` を抱えた行として取り込まれていた（29 本）。
//
// 端末は一式を 1 本の文字列に連結して読むので、開いた `/*` は一式の次の `*/` まで
// **後ろの行を黙って注記にする**。依存順に並べた一式で SharedStrings がこれで消え、
// 参照する LURK0・CCTV0 が未評価になった。
//
// 本文は見出しから**そのルールの閉じ括弧まで**にする（間の注記・import を次の
// 見出しまで引きずらない）。行ごとに完結していれば、並べ替えても前後に効かない。
type ruleSpan struct {
	m   []int // reRuleName の一致（FindAllStringSubmatchIndex の 1 件）
	end int   // 本文の終わり（閉じ括弧の次）
}

func ruleSpans(text string) []ruleSpan {
	inert := inertMask(text)
	var heads [][]int
	for _, m := range reRuleName.FindAllStringSubmatchIndex(text, -1) {
		// m[2] は修飾（無ければ rule）の位置。そこが注記・文字列の中なら見出しではない。
		if inert[m[2]] {
			continue
		}
		heads = append(heads, m)
	}
	out := make([]ruleSpan, 0, len(heads))
	for i, m := range heads {
		limit := len(text)
		if i+1 < len(heads) {
			limit = heads[i+1][0]
		}
		end := limit
		for j := limit - 1; j >= m[1]; j-- {
			if text[j] == '}' && !inert[j] {
				end = j + 1
				break
			}
		}
		out = append(out, ruleSpan{m: m, end: end})
	}
	return out
}

// inertMask は、注記（// と /* */）・文字列（"…"）・正規表現（/…/）の中にある
// バイトに true を立てる。閉じていない /* はファイルの終わりまで注記とみなす
// （YARA もそう読む）。
func inertMask(text string) []bool {
	mask := make([]bool, len(text))
	mark := func(from, to int) {
		for k := from; k < to && k < len(mask); k++ {
			mask[k] = true
		}
	}
	n := len(text)
	// 注記と空白を除いた直前の 2 字と、直前の字句が識別子ならその語
	// （正規表現の始まりを決める。注記は飛ばす）。
	var prev1, prev2 byte
	prevWord := ""
	sig := func(c byte) { prev2, prev1, prevWord = prev1, c, "" }
	for i := 0; i < n; {
		c := text[i]
		switch {
		case strings.HasPrefix(text[i:], "//"):
			j := strings.IndexByte(text[i:], '\n')
			if j < 0 {
				j = n - i
			}
			mark(i, i+j)
			i += j
		case strings.HasPrefix(text[i:], "/*"):
			j := strings.Index(text[i+2:], "*/")
			end := n
			if j >= 0 {
				end = i + 2 + j + 2
			}
			mark(i, end)
			i = end
		case c == '"' || (c == '/' && (isAssign(prev1, prev2) || prevWord == "matches")):
			// 文字列と正規表現。終わりはエスケープされていない同じ記号か、行の終わり。
			// 正規表現が現れるのは文字列の定義の右辺（`$a = /…/`）と `matches` の
			// 右辺だけなので、その直後の `/` だけを始まりとみなす（間の空白と注記は
			// 数えない）。それ以外の `/` を正規表現として読むと、続く `//` 注記の中の
			// `/*` を開いた注記と読み、後ろの見出しを全部隠す。
			j := i + 1
			for j < n && text[j] != c && text[j] != '\n' {
				if text[j] == '\\' {
					j++
				}
				j++
			}
			if j < n && text[j] == c {
				j++
			}
			mark(i, j)
			sig(c)
			i = j
		case c == '_' || (c|0x20 >= 'a' && c|0x20 <= 'z'):
			// 識別子（キーワードを含む）。語として持つ（`matches` を見分ける）。
			j := i + 1
			for j < n && (text[j] == '_' || (text[j]|0x20 >= 'a' && text[j]|0x20 <= 'z') || (text[j] >= '0' && text[j] <= '9')) {
				j++
			}
			sig(text[j-1])
			prevWord = text[i:j]
			i = j
		default:
			if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
				sig(c)
			}
			i++
		}
	}
	return mask
}

// isAssign は、直前の 2 字が代入の `=`（`==` `!=` `<=` `>=` ではない）か。
func isAssign(prev1, prev2 byte) bool {
	return prev1 == '=' && prev2 != '=' && prev2 != '!' && prev2 != '<' && prev2 != '>'
}

// inlinePrivateRulesEnv は、参照する側の本文に private rule を載せるかのスイッチ。
//
// **既定は切。** 配られている端末の走査器（PR #2265 より前）は `private rule` を
// 読んでも private の印を残さず、単独のルールとして一致を報告する。載せた部品が
// 正規のファイルに一致すると、参照する側が一致しなくても部品の名前で鳴る
// （Codex の指摘で再現: 部品が "benign"、本体が部品 and "malware" のとき、
// "benign" だけのファイルで部品が報告される）。#2265 の走査器が端末に行き渡って
// から 1 にする。切のあいだ、参照する側は本文だけで取り込む（端末では
// 「未定義のルール参照」で未評価になる。以前の、先頭の private rule を捨てて
// いた挙動と同じ）。
const inlinePrivateRulesEnv = "EDR_YARA_INLINE_PRIVATE_RULES"

func inlinePrivateRules() bool {
	return os.Getenv(inlinePrivateRulesEnv) == "1"
}

// privateRules は 1 つのファイルの private rule（名前 → 本文・ファイル内の順）。
type privateRules struct {
	order map[string]int
	body  map[string]string
}

// withPrivateDeps は、ルールが（推移的に）参照する private rule を、本文の前に
// 定義が参照より先に来る順で載せる。
//
// **端末は一式を 1 本の文字列に連結して読み、先に定義されたルールしか参照
// できない。** 一式は並べ替えるので、private rule を別の行にすると定義が
// 参照より後ろに回りうる。参照する側の行に同梱すれば、行の中で定義が先に来る。
// 同じ private rule を複数の行が参照すると一式の中に重複して載る（同じ本文
// なので、端末は同じ本文の再定義として読み飛ばす）。
//
// 名前はまず同じファイルの private rule から探し、無ければ他のファイルの索引
// （shared。nil なら探さない）から探す。他のファイルの部品がそのファイルの
// 中の部品を参照していれば、それも（そのファイルの中で探して）載せる。
// 載せる順は依存の後ろ順（参照先が先）で、依存の無いものはファイルの順。
func withPrivateDeps(ruleBody, filePath string, p privateRules, shared *sharedPrivates) string {
	body := strings.TrimSpace(ruleBody)
	if len(p.body) == 0 && shared.empty() {
		return body
	}
	type key struct{ path, name string }
	privatesOf := func(path string) privateRules {
		if path == filePath {
			return p
		}
		return shared.files[path]
	}
	resolve := func(name, ctxPath string, ctx privateRules) (key, bool) {
		if _, ok := ctx.body[name]; ok {
			return key{ctxPath, name}, true
		}
		if path, ok := shared.resolve(name); ok {
			return key{path, name}, true
		}
		return key{}, false
	}
	seen := map[key]bool{}
	var order []key
	var walk func(b, ctxPath string, ctx privateRules)
	walk = func(b, ctxPath string, ctx privateRules) {
		var refs []key
		local := map[key]bool{}
		for _, w := range conditionWords(b) {
			k, ok := resolve(w, ctxPath, ctx)
			if !ok || local[k] {
				continue
			}
			local[k] = true
			refs = append(refs, k)
		}
		// 依存の無いものはファイルの順に並ぶよう、ファイル・ファイルの中の順で辿る。
		sort.Slice(refs, func(i, j int) bool {
			if refs[i].path != refs[j].path {
				return refs[i].path < refs[j].path
			}
			return privatesOf(refs[i].path).order[refs[i].name] < privatesOf(refs[j].path).order[refs[j].name]
		})
		// 「済み」は辿るときに付ける。集める段階で兄弟を全部済みにすると、
		// 兄弟同士の依存（A が B を参照）を A の中で飛ばし、B が A より後ろに載る。
		for _, k := range refs {
			if seen[k] {
				continue
			}
			seen[k] = true
			kp := privatesOf(k.path)
			walk(kp.body[k.name], k.path, kp)
			order = append(order, k)
		}
	}
	walk(body, filePath, p)
	if len(order) == 0 {
		return body
	}
	parts := make([]string, 0, len(order)+1)
	for _, k := range order {
		parts = append(parts, privatesOf(k.path).body[k.name])
	}
	parts = append(parts, body)
	return strings.Join(parts, "\n\n")
}

// conditionWords は本文の condition 節に現れる語を返す。
func conditionWords(body string) []string {
	i := strings.LastIndex(body, "condition:")
	if i < 0 {
		return nil
	}
	return reIdent.FindAllString(body[i+len("condition:"):], -1)
}

// sharedPrivates は、同期で取得した全ファイルの private rule の索引。
type sharedPrivates struct {
	files map[string]privateRules // パス → そのファイルの private rule
	// 名前 → 定義しているパス（本文が 1 通りのときだけ）。本文の違う定義が
	// 複数のファイルにある名前は入れない（どれが意図した部品か分からない）。
	owner map[string]string
}

func newSharedPrivates(files []yaraFile) *sharedPrivates {
	s := &sharedPrivates{files: map[string]privateRules{}, owner: map[string]string{}}
	bodies := map[string]map[string]bool{}
	paths := make([]string, 0, len(files))
	for _, f := range files {
		p := filePrivateRules(string(f.content))
		if len(p.body) == 0 {
			continue
		}
		s.files[f.path] = p
		paths = append(paths, f.path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		for name, body := range s.files[path].body {
			if bodies[name] == nil {
				bodies[name] = map[string]bool{}
				s.owner[name] = path // 同じ本文ならパスの若い方
			}
			bodies[name][body] = true
		}
	}
	for name, bs := range bodies {
		if len(bs) > 1 {
			delete(s.owner, name)
		}
	}
	return s
}

func (s *sharedPrivates) empty() bool { return s == nil || len(s.owner) == 0 }

func (s *sharedPrivates) resolve(name string) (string, bool) {
	if s == nil {
		return "", false
	}
	path, ok := s.owner[name]
	return path, ok
}

// filePrivateRules はファイルの private rule（global を除く）を切り出す。
// parseYARARulesShared と同じ切り方。
func filePrivateRules(text string) privateRules {
	p := privateRules{order: map[string]int{}, body: map[string]string{}}
	matches := reRuleName.FindAllStringSubmatchIndex(text, -1)
	for i, m := range matches {
		end := len(text)
		if i+1 < len(matches) {
			end = matches[i+1][0]
		}
		mod := strings.ToLower(text[m[2]:m[3]])
		if strings.Contains(mod, "private") && !strings.Contains(mod, "global") {
			p.order[text[m[4]:m[5]]] = i
			p.body[text[m[4]:m[5]]] = strings.TrimSpace(text[m[0]:end])
		}
	}
	return p
}

func extractMeta(re *regexp.Regexp, body string) string {
	m := re.FindStringSubmatch(body)
	if len(m) >= 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func extractYARATags(ruleHeader string) []string {
	m := reRuleTags.FindStringSubmatch(ruleHeader)
	if len(m) < 2 {
		return []string{}
	}
	var tags []string
	for _, t := range strings.Fields(m[1]) {
		if t != "" {
			tags = append(tags, t)
		}
	}
	return tags
}

// operatorOnlyTags は運用者だけが付ける印。公開ルールの作者が見出しに書いても
// 取り込まない。
//
//   - memory: 端末の常時のメモリ走査に載せてよい、という運用者の判断
//     （agent/internal/rulebundle.MemoryTag。大小は問わない）。作者の `memory` は
//     「メモリダンプ用」の意味で、純 Go の走査器で任意の実行可能メモリに当てて
//     よいかは確かめられていない。公開ルールには 5 本あり（Cerberus・Ponmocup …）、
//     2026-12-07 の検証 EC2 では 5 本とも有効だった。通すと次の同期と公開で
//     黙って常時のメモリ走査に載る
var operatorOnlyTags = map[string]bool{"memory": true}

func hasTagFold(tags []string, want string) bool {
	for _, t := range tags {
		if strings.EqualFold(t, want) {
			return true
		}
	}
	return false
}

// commentedOutRuleNames は、取得したファイルの中で**注記の中にしか現れない**
// ルールの名前を返す（作者が `/* rule X { … } */` の形で無効化したもの）。
//
// **取り込み直しても、こうしたルールの行は DB から消えない。** 同期は
// 「切り出せたルールを upsert する」だけで、消えたルールには触らない。
// 2026-12-08 の修正（ruleSpans）までは、注記の中の見出しでも切っていたので、
// 無効化されたルールが行として取り込まれ、有効のまま残っていた。
//
// 実測（2026-12-09、公開中の一式 4b092f95）: そうした行が 5 本入っていた。
// `maldoc_suspicious_strings`（作者の注記は「Commented because of High FP rate」。
// CloseHandle・LoadLibrary などの API 名のどれか 1 つで一致する）と
// `APT1_payloads`（cmd.exe・reg.exe・update.exe のどれか 1 つ）は、正規の
// DLL の大半に一致していた。
//
// 同じ名前がどこかで生きたルールとして定義されていれば返さない（別のファイルの
// 同名のルールを巻き込まない）。
func commentedOutRuleNames(files []yaraFile) []string {
	live := map[string]bool{}
	commented := map[string]bool{}
	for _, f := range files {
		text := string(f.content)
		inert := inertMask(text)
		for _, m := range reRuleName.FindAllStringSubmatchIndex(text, -1) {
			name := text[m[4]:m[5]]
			if inert[m[2]] {
				commented[name] = true
			} else {
				live[name] = true
			}
		}
	}
	out := make([]string, 0, len(commented))
	for n := range commented {
		if !live[n] {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// importedTags は作者の印から、運用者だけが付ける印を除く。
func importedTags(tags []string) []string {
	out := make([]string, 0, len(tags))
	for _, t := range tags {
		if operatorOnlyTags[strings.ToLower(t)] {
			continue
		}
		out = append(out, t)
	}
	return out
}

// InferCategory is the exported version of inferCategory for use outside this package.
func InferCategory(filePath, name string, tags []string) string {
	return inferCategory(filePath, name, tags)
}

// inferCategory maps a file path and rule name to a DB category string.
// Priority: path-based → name-based → tags-based → default "malware".
func inferCategory(filePath, name string, tags []string) string {
	lower := strings.ToLower(filePath + " " + name)

	switch {
	case strings.Contains(lower, "ransomware") || strings.Contains(lower, "ransom") ||
		strings.Contains(lower, "locker") || strings.Contains(lower, "cryptolocker"):
		return "ransomware"
	case strings.Contains(lower, "webshell") || strings.Contains(lower, "web_shell"):
		return "webshell"
	case strings.Contains(lower, "backdoor") || strings.Contains(lower, "back_door"):
		return "backdoor"
	case strings.Contains(lower, "trojan"):
		return "trojan"
	case strings.Contains(lower, "worm"):
		return "worm"
	case strings.Contains(lower, "rootkit") || strings.Contains(lower, "root_kit"):
		return "rootkit"
	case strings.Contains(lower, "exploit") || strings.Contains(lower, "exploit_kit"):
		return "exploit"
	case strings.Contains(lower, "cve"):
		return "exploit"
	case strings.Contains(lower, "maldoc") || strings.Contains(lower, "maldocument") ||
		strings.Contains(lower, "office_macro") || strings.Contains(lower, "macro"):
		return "maldoc"
	case strings.Contains(lower, "packer"):
		return "packer"
	case strings.Contains(lower, "antidebug") || strings.Contains(lower, "antivm") ||
		strings.Contains(lower, "anti_debug") || strings.Contains(lower, "anti_vm"):
		return "evasion"
	case strings.Contains(lower, "spyware") || strings.Contains(lower, "keylog") ||
		strings.Contains(lower, "infostealer") || strings.Contains(lower, "stealer"):
		return "spyware"
	case strings.Contains(lower, "mobile") || strings.Contains(lower, "android") ||
		strings.Contains(lower, "ios_"):
		return "mobile"
	case strings.Contains(lower, "apt") || strings.Contains(lower, "targeted"):
		return "apt"
	}

	// Tag-based fallback
	for _, t := range tags {
		tl := strings.ToLower(t)
		switch tl {
		case "ransomware":
			return "ransomware"
		case "webshell", "web_shell":
			return "webshell"
		case "backdoor":
			return "backdoor"
		case "trojan":
			return "trojan"
		case "rootkit":
			return "rootkit"
		case "exploit":
			return "exploit"
		case "apt":
			return "apt"
		case "spyware", "infostealer":
			return "spyware"
		case "evasion", "antidebug", "antivm":
			return "evasion"
		}
	}

	return "malware"
}

// ruleNameToDescription generates a human-readable description from a YARA rule name
// when no description is found in the meta block.
func ruleNameToDescription(name, filePath, author string) string {
	// Convert snake_case and CamelCase to readable words
	// e.g. "AntiDebug_CheckRemoteDebugger" → "AntiDebug Check Remote Debugger"
	readable := reWordBound.ReplaceAllString(name, " ")
	readable = reCamelBound.ReplaceAllString(readable, "$1 $2")
	readable = strings.TrimSpace(readable)

	// Infer category from path
	category := ""
	lower := strings.ToLower(filePath)
	switch {
	case strings.Contains(lower, "malware"):
		category = "マルウェア"
	case strings.Contains(lower, "antidebug"), strings.Contains(lower, "antivm"):
		category = "アンチデバッグ/アンチVM"
	case strings.Contains(lower, "exploit"):
		category = "エクスプロイト"
	case strings.Contains(lower, "cve"):
		category = "CVE"
	case strings.Contains(lower, "maldoc"):
		category = "悪意あるドキュメント"
	case strings.Contains(lower, "packer"):
		category = "パッカー"
	case strings.Contains(lower, "mobile"):
		category = "モバイルマルウェア"
	case strings.Contains(lower, "webshell"):
		category = "Webシェル"
	}

	desc := readable + " の検知ルール"
	if category != "" {
		desc = "[" + category + "] " + desc
	}
	if author != "" {
		desc += " (by " + author + ")"
	}
	return desc
}

// whenToEnableGuidance returns a Japanese guidance string indicating when to enable the rule.
func whenToEnableGuidance(filePath, name string) string {
	lower := strings.ToLower(filePath + " " + name)

	switch {
	// APT / Nation-state / targeted attack
	case strings.Contains(lower, "apt") || strings.Contains(lower, "nation") ||
		strings.Contains(lower, "targeted"):
		return "有効化の目安: 標的型攻撃・国家支援型APTが懸念される重要インフラ・金融・官公庁環境"

	// Ransomware
	case strings.Contains(lower, "ransomware") || strings.Contains(lower, "ransom") ||
		strings.Contains(lower, "locker") || strings.Contains(lower, "encrypt"):
		return "有効化の目安: ランサムウェア対策として全エンドポイントへの有効化を強く推奨"

	// CVE specific exploit
	case strings.Contains(lower, "cve"):
		return "有効化の目安: 対応するCVEの影響を受けるソフトウェアを使用している環境（パッチ適用前の緊急対策としても有効）"

	// Maldoc / Office / macro
	case strings.Contains(lower, "maldoc") || strings.Contains(lower, "office") ||
		strings.Contains(lower, "macro") || strings.Contains(lower, "word") ||
		strings.Contains(lower, "excel") || strings.Contains(lower, "pdf"):
		return "有効化の目安: メール添付ファイルやOffice文書を扱う環境・メールゲートウェイとの連携時"

	// Webshell
	case strings.Contains(lower, "webshell") || strings.Contains(lower, "web_shell"):
		return "有効化の目安: Webサーバーを運用している環境での有効化を強く推奨（侵害後のバックドア検知）"

	// Exploit kit / browser exploit
	case strings.Contains(lower, "exploit_kit") || strings.Contains(lower, "exploit kit") ||
		strings.Contains(lower, "browser") || strings.Contains(lower, "flash"):
		return "有効化の目安: Webブラウジングを行うエンドポイントや、ドライブバイダウンロード攻撃が懸念される環境"

	// AntiDebug / AntiVM
	case strings.Contains(lower, "antidebug") || strings.Contains(lower, "antivm") ||
		strings.Contains(lower, "debugger") || strings.Contains(lower, "sandbox"):
		return "有効化の目安: マルウェア解析・サンドボックス環境、またはアンチ解析回避技術の検知が必要な場合"

	// Packer / obfuscation
	case strings.Contains(lower, "packer") || strings.Contains(lower, "obfuscat") ||
		strings.Contains(lower, "upx") || strings.Contains(lower, "themida"):
		return "有効化の目安: 難読化・パッキングされたマルウェアの検知が必要な高セキュリティ環境"

	// Crypto mining / cryptojacking
	case strings.Contains(lower, "coin") || strings.Contains(lower, "miner") ||
		strings.Contains(lower, "mining") || strings.Contains(lower, "crypto"):
		return "有効化の目安: 仮想通貨マイニングマルウェア（クリプトジャッキング）が懸念されるサーバー・クラウド環境"

	// Rootkit / bootkit
	case strings.Contains(lower, "rootkit") || strings.Contains(lower, "bootkit") ||
		strings.Contains(lower, "bootsect"):
		return "有効化の目安: 高度な持続的侵害（ルートキット）が懸念される重要システム・サーバー環境"

	// Backdoor / RAT
	case strings.Contains(lower, "backdoor") || strings.Contains(lower, "rat") ||
		strings.Contains(lower, "remote_access") || strings.Contains(lower, "trojan"):
		return "有効化の目安: リモートアクセス型マルウェア（RAT・バックドア）の検知が必要な全エンドポイント"

	// Infostealer / credential
	case strings.Contains(lower, "stealer") || strings.Contains(lower, "credential") ||
		strings.Contains(lower, "keylog") || strings.Contains(lower, "password"):
		return "有効化の目安: 情報窃取マルウェアの検知が必要な全エンドポイント（特に機密情報を扱う端末）"

	// Mobile
	case strings.Contains(lower, "mobile") || strings.Contains(lower, "android") ||
		strings.Contains(lower, "ios"):
		return "有効化の目安: モバイルデバイス関連ファイルを扱う環境やMDM連携が必要な場合"

	// General malware
	case strings.Contains(lower, "malware"):
		return "有効化の目安: マルウェア対策として全エンドポイントへの有効化を推奨"

	default:
		return "有効化の目安: セキュリティリスク評価に基づき管理者が判断（不審なファイル検査や脅威調査時に活用）"
	}
}

// severityFromPath infers severity from the directory name.
func severityFromPath(path string) string {
	lower := strings.ToLower(path)
	switch {
	case strings.Contains(lower, "malware"):
		return "high"
	case strings.Contains(lower, "exploit"):
		return "critical"
	case strings.Contains(lower, "webshell"):
		return "high"
	case strings.Contains(lower, "antidebug"), strings.Contains(lower, "antivm"):
		return "medium"
	case strings.Contains(lower, "packer"):
		return "medium"
	default:
		return "medium"
	}
}
