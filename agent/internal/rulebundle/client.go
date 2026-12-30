package rulebundle

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// maxBundleBytes は受け取る上限。中身の量に上限は無いので、読む側で切ります。
const maxBundleBytes = 64 << 20

// HeaderSignature / HeaderVersion はサーバが付ける見出し。
const (
	HeaderSignature = "X-Rule-Bundle-Signature"
	HeaderVersion   = "X-Rule-Bundle-Version"
)

// ErrNotModified は `?since=` が公開中の版と同じだったこと（304）。
var ErrNotModified = errors.New("rulebundle: 版は変わっていません")

// ErrNotPublished は、まだ何も公開されていないこと（404）。
var ErrNotPublished = errors.New("rulebundle: まだ公開されていません")

// ErrNoSignature は応答に署名の見出しが無かったこと。
//
// **ErrBadSignature と分けてあります。** 同じにすると、この判定を外しても
// 「どうせ署名で落ちる」ので検査が緑のまま通ります（実際そうなった）。
var ErrNoSignature = errors.New("rulebundle: 応答に署名の見出しがありません")

// ErrEmptyBundle はルールが 0 本のバンドルだったこと。
//
// **検証とは別の誤りです。** 一緒にすると、0 本を弾く判定を外しても
// 署名側で落ちて検査が緑のままになります。
var ErrEmptyBundle = errors.New("rulebundle: ルールが 0 本のバンドルは適用しません")

// ErrNotNewer は、告げられていない（定期確認で見つけた）バンドルが、いま
// 入れている物より古い時刻に作られていたこと。
//
// **版はハッシュなので順序を表しません。** 告知（版の指定）なしで受け取る
// 経路では、署名の通った昔のバンドルを投げ返されると巻き戻ってしまう。
// 署名の内側にある generated_at で「新しい物しか受けない」を守ります。
// 意図した巻き戻しは、サーバが古い版を**告げる**ことで行います（Sync）。
var ErrNotNewer = errors.New("rulebundle: いま入れている物より古いバンドルは、告知なしでは入れません")

// Applier applies verified rule text to the running scanner.
//
// `scanner.YARAScanner.ReplaceRules` がこれを満たします。Client へ渡すときは
// AllRules で包みます。
type Applier interface {
	ReplaceRules(rulesText string) error
}

// BundleApplier receives the whole verified bundle.
//
// **検証を通った物しか渡されません。** メモリ走査のように一部のルールだけを
// 使う受け手は、タグで選ぶので連結した文字列では足りず、バンドルごと
// 受け取ります。全部を 1 つのスキャナに入れるだけなら AllRules で包む。
type BundleApplier interface {
	ApplyBundle(b *Bundle) error
}

// AllRules adapts an Applier (e.g. scanner.YARAScanner) to load every rule.
func AllRules(a Applier) BundleApplier { return allRules{a} }

type allRules struct{ a Applier }

func (r allRules) ApplyBundle(b *Bundle) error { return r.a.ReplaceRules(b.RuleText()) }

// applyTo hands a verified bundle to apply (nil means "nobody to tell").
func applyTo(apply BundleApplier, b *Bundle) error {
	if apply == nil {
		return nil
	}
	return apply.ApplyBundle(b)
}

// Client fetches, verifies and applies the signed rule bundle.
type Client struct {
	ServerURL string
	AgentID   string
	// StateDir は「いま入れている版」を覚える場所。
	StateDir string
	HTTP     *http.Client
	// Auth stamps the agent's credentials on the request (agentauth.Apply).
	Auth func(*http.Request)

	// verify は検査用の差し替え口。nil なら本物。
	//
	// **本物の秘密鍵は手元にもサーバにも無い**ので、埋め込んだ鍵で通る
	// 署名を検査の中で作れません。0 本を弾く判定のように「検証を通った
	// 後」にしか効かないものは、ここを差し替えないと試せません。
	// **既定が本物であることは TestAForeignKeyIsRejected が押さえます。**
	verify func(raw []byte, signatureB64, expectVersion string) (*Bundle, error)

	// syncMu は取得〜適用を 1 本ずつにする（告知と定期確認が重ならない）。
	syncMu sync.Mutex

	stateMu     sync.Mutex
	current     string    // 最後に適用できた版
	generatedAt time.Time // その版の generated_at（署名の内側）
	// pending は、告げられたが取り込めなかった版。定期確認がやり直す。
	pending string
}

// CurrentVersion reports the version this endpoint actually has applied.
//
// **サーバが送った版ではなく、端末が入れられた版です。** 画面の「配布済み」は
// こちらで描くこと（台帳 issue_agent_version_claim_dropped_after_1430）。
func (c *Client) CurrentVersion() string {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.current
}

func (c *Client) state() (current string, generatedAt time.Time, pending string) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.current, c.generatedAt, c.pending
}

func (c *Client) setApplied(b *Bundle) {
	gen, _ := b.generatedAt() // 読めなければ零値。次の告知なしの取得は「より新しい」で通る
	c.stateMu.Lock()
	c.current, c.generatedAt = b.Version, gen
	c.stateMu.Unlock()
}

func (c *Client) setPending(v string) {
	c.stateMu.Lock()
	c.pending = v
	c.stateMu.Unlock()
}

func (c *Client) clearApplied() {
	c.stateMu.Lock()
	c.current, c.generatedAt = "", time.Time{}
	c.stateMu.Unlock()
}

// Load reads the version remembered from a previous run.
func (c *Client) Load() {
	if c.StateDir == "" {
		return
	}
	b, err := os.ReadFile(filepath.Join(c.StateDir, "rule_bundle_version"))
	if err != nil {
		// 無いのは普通（初回）。**読めないのは別**なので残す。
		if !errors.Is(err, os.ErrNotExist) {
			slog.Warn("覚えていた版を読めません（取り直します）",
				"dir", c.StateDir, "error", err)
		}
		return
	}
	c.stateMu.Lock()
	c.current = strings.TrimSpace(string(b))
	c.stateMu.Unlock()
}

// Sync fetches the bundle when expectVersion differs from what is applied.
//
// expectVersion はサーバが告げた版（ハートビート応答や rules_available）。
// 空なら「とりあえず引く」。
//
// **失敗しても前の版で走り続けます。** 取得できない＝検知を止める、には
// しません（docs/design/ルール配布設計.md 3-4）。
func (c *Client) Sync(ctx context.Context, expectVersion string, apply BundleApplier) error {
	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	if expectVersion != "" && expectVersion == c.CurrentVersion() {
		c.setPending("")
		return nil
	}
	err := c.install(ctx, expectVersion, apply, false)
	switch {
	case err == nil:
		c.setPending("")
	case errors.Is(err, ErrNotModified):
		// サーバの公開中の版が、いま持っている版と同じ。告知の方が古い。
		c.setPending("")
	case expectVersion != "":
		// **告げられた版を覚えておく。** 告知は 1 回しか来ないので、
		// ここで忘れると、次に公開されるまで古い版のまま残ります。
		// 定期確認（Poll）がこの版でやり直します。
		c.setPending(expectVersion)
	}
	return err
}

// Poll is the endpoint-side periodic check (docs/design/ルール配布設計.md 3-3-1).
//
// **告知の取りこぼしの受け皿です。** 公開時の告知（rules_available）は
// その時点でオンラインだった端末にしか届きません。サーバ側の説明にある
// 「ハートビートが拾う」は、端末側に受け手がありませんでした（gRPC の
// ハートビート応答は版を運ばず、HTTP の応答の rule_bundle_version も
// 読まれていない。2026-12-04 実測、台帳 P4-21）。
//
//   - 告げられて取り込めなかった版があれば、**その版を指定して**やり直す
//   - なければ `?since=<いまの版>` で引く。変わっていなければ 304 で終わる
//   - 告知なしで受け取った物は、**いまの物より古く作られていたら入れない**
//     （ErrNotNewer。版はハッシュで順序を持たないので、署名の内側の
//     generated_at で巻き戻しを断る）。何も入っていない端末は受け取る
func (c *Client) Poll(ctx context.Context, apply BundleApplier) error {
	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	current, _, pending := c.state()
	if pending != "" && pending != current {
		err := c.install(ctx, pending, apply, false)
		switch {
		case err == nil:
			c.setPending("")
			return nil
		case errors.Is(err, ErrNotModified):
			c.setPending("")
			return nil
		case !errors.Is(err, ErrVersionMismatch):
			// 取得の失敗など。覚えたまま次の確認でやり直す。
			return err
		}
		// **サーバが告げた版とは別の物を配っている。** サーバは公開中の
		// 1 本しか配らないので、告げられた版の後に次の版が公開され、その
		// 告知も取りこぼしたときにここへ来る。覚えたままだと、以後の確認が
		// 毎回この不一致で終わり、**次の告知まで二度と更新されない**
		// （#2226 のレビュー指摘）。覚えた版を捨て、下の「告知なし」の
		// 経路に回す —— そちらは generated_at で古い物を断るので、
		// 経路上で昔の物を返されても巻き戻らない。
		slog.Info("[rules] 告げられた版は既に配られていません。公開中の版を確かめます",
			"告げられた版", pending, "error", err)
		c.setPending("")
	}
	err := c.install(ctx, "", apply, true)
	if errors.Is(err, ErrNotModified) {
		return nil
	}
	return err
}

// RunPoll calls Poll every interval until ctx is done.
//
// 最初の 1 回は少しずらします（全台が同じ時刻に取りに来ないように）。
func (c *Client) RunPoll(ctx context.Context, interval time.Duration, apply BundleApplier) {
	if interval <= 0 {
		interval = DefaultPollInterval
	}
	first := time.Duration(rand.Int64N(int64(min(interval, 2*time.Minute)) + 1))
	t := time.NewTimer(first)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		before := c.CurrentVersion()
		switch err := c.Poll(ctx, apply); {
		case err == nil:
			if after := c.CurrentVersion(); after != before {
				slog.Info("[rules] 定期確認で新しいルールバンドルを取り込みました",
					"前の版", before, "いまの版", after)
			}
		case errors.Is(err, ErrNotPublished):
			slog.Debug("[rules] ルールバンドルはまだ公開されていません")
		default:
			// 失敗しても前の版のまま走り続ける。検知は止めない。
			slog.Warn("[rules] 定期確認でルールバンドルを取り込めませんでした（前の版のまま続けます）",
				"いまの版", before, "error", err)
		}
		t.Reset(interval)
	}
}

// DefaultPollInterval は定期確認の間隔。変わっていなければ 304 で終わるので安い。
const DefaultPollInterval = 15 * time.Minute

// install fetches, verifies and applies one bundle. Callers hold syncMu.
func (c *Client) install(ctx context.Context, expectVersion string, apply BundleApplier, requireNewer bool) error {
	raw, sig, err := c.fetch(ctx)
	if err != nil {
		return err
	}
	verify := c.verify
	if verify == nil {
		verify = Verify
	}
	b, err := verify(raw, sig, expectVersion)
	if err != nil {
		// **捨てる。** 前の版のまま走り続ける。
		return err
	}
	if len(b.YARA) == 0 {
		// 空の集合で置き換えない。**検知を黙って止めない。**
		return fmt.Errorf("%w（版 %s）", ErrEmptyBundle, b.Version)
	}
	if requireNewer {
		current, curGen, _ := c.state()
		if b.Version == current {
			return nil
		}
		if current != "" {
			gen, gerr := b.generatedAt()
			if gerr != nil {
				return fmt.Errorf("%w（generated_at %q を読めません）", ErrNotNewer, b.GeneratedAt)
			}
			if gen.Before(curGen) {
				return fmt.Errorf("%w（受け取った物 %s、いまの物 %s）",
					ErrNotNewer, b.GeneratedAt, curGen.Format(time.RFC3339))
			}
		}
	}
	if err := applyTo(apply, b); err != nil {
		return fmt.Errorf("rulebundle: ルールを適用できません（前の版のまま続けます）: %w", err)
	}
	c.setApplied(b)
	c.persist(raw, sig, b.Version)
	slog.Info("ルールバンドルを適用しました", "version", b.Version, "rules", len(b.YARA),
		"memory_rules", len(b.MemoryRules()))
	return nil
}

func (c *Client) fetch(ctx context.Context) (raw []byte, sig string, err error) {
	u := fmt.Sprintf("%s/api/v1/agents/%s/rules", strings.TrimRight(c.ServerURL, "/"), c.AgentID)
	if current := c.CurrentVersion(); current != "" {
		u += "?since=" + current
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, "", err
	}
	if c.Auth != nil {
		c.Auth(req)
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("rulebundle: 取得できません: %w", err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusNotModified:
		return nil, "", ErrNotModified
	case http.StatusNotFound:
		return nil, "", ErrNotPublished
	case http.StatusOK:
	default:
		return nil, "", fmt.Errorf("rulebundle: 取得が HTTP %d を返しました", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBundleBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("rulebundle: 本文を読めません: %w", err)
	}
	if len(body) > maxBundleBytes {
		return nil, "", fmt.Errorf("rulebundle: バンドルが大きすぎます（上限 %d バイト）", maxBundleBytes)
	}
	sig = resp.Header.Get(HeaderSignature)
	if sig == "" {
		return nil, "", ErrNoSignature
	}
	return body, sig, nil
}

// persist stores the verified bundle so the next start has it without the network.
func (c *Client) persist(raw []byte, sig, version string) {
	if c.StateDir == "" {
		return
	}
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		slog.Warn("ルールバンドルを保存できません", "dir", c.StateDir, "error", err)
		return
	}
	writes := []struct {
		name string
		data []byte
	}{
		{"rules.json", raw},
		{"rules.json.sig", []byte(sig + "\n")},
		{"rule_bundle_version", []byte(version + "\n")},
	}
	for _, w := range writes {
		if err := os.WriteFile(filepath.Join(c.StateDir, w.name), w.data, 0o600); err != nil {
			slog.Warn("ルールバンドルを保存できません", "file", w.name, "error", err)
		}
	}
}

// LoadFromDisk applies the last verified bundle without touching the network.
//
// 起動直後、サーバに繋がる前でも**前回のルールで走れる**ようにします。
// ディスクの中身も**もう一度検証**します —— 置き場に書ける者が居る前提で
// 署名を確かめるのが、この経路の値打ちです。
func (c *Client) LoadFromDisk(apply BundleApplier) error {
	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	b, err := c.loadVerified()
	if err == nil {
		err = applyTo(apply, b)
	}
	if err != nil {
		// **検証できた物が何も入っていない。** 覚えていた版を名乗り続けると、
		// `?since=` で 304 を受けて、二度と取り直さなくなります。
		c.clearApplied()
		return err
	}
	c.setApplied(b)
	return nil
}

// loadVerified reads the stored bundle and verifies it again.
func (c *Client) loadVerified() (*Bundle, error) {
	if c.StateDir == "" {
		return nil, errors.New("rulebundle: 保存先が設定されていません")
	}
	raw, err := os.ReadFile(filepath.Join(c.StateDir, "rules.json"))
	if err != nil {
		return nil, err
	}
	sigBytes, err := os.ReadFile(filepath.Join(c.StateDir, "rules.json.sig"))
	if err != nil {
		return nil, err
	}
	b, err := Verify(raw, strings.TrimSpace(string(sigBytes)), "")
	if err != nil {
		return nil, err
	}
	if len(b.YARA) == 0 {
		return nil, fmt.Errorf("%w（保存されていたバンドル）", ErrEmptyBundle)
	}
	return b, nil
}

// RuleTextForScan returns the verified bundle's rules for a scan.
//
// **ディスクの控えを読み直して検証します。** メモリに持った文字列を返す
// のではなく毎回確かめるのは、置き場に書ける者が居る前提だからです。
func (c *Client) RuleTextForScan() (string, error) {
	b, err := c.loadVerified()
	if err != nil {
		return "", err
	}
	return b.RuleText(), nil
}
