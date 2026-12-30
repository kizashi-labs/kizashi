package handlers

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/edr-platform/server/internal/rulebundle"
	"github.com/gin-gonic/gin"
)

// ─── 署名済みルールバンドルの配布 ──────────────────────────────────
//
// 設計は docs/design/ルール配布設計.md（台帳 P4-21）。この口の役目は
// **置かれたものを、そのまま配ること**だけです。
//
// ここが守る 4 つ:
//
//  1. **署名しない。** 秘密鍵は api のプロセスに無い（台帳
//     issue_signing_has_no_audit_trail）。署名は鍵のある機械の
//     `edr-cli rules publish` が付ける
//  2. **配る前に自分で検証する。** 置かれた物が壊れていたり署名が
//     無かったりしたら、配らずに 503 を返す。9091 は素でも到達できる
//     （台帳 issue_ingestion_9091_open_plaintext）ので、検証できない
//     バイト列を配ることは検知ルールを攻撃面にすることと同じ
//  3. **本文を作り直さない。** 署名したバイト列と配るバイト列が 1 ビットでも
//     違えば、端末側の検証だけが落ちる。ファイルの中身をそのまま本体にし、
//     署名はヘッダに載せる（包み直すと端末が「署名された範囲」を
//     取り出し直すことになり、その取り出し方がずれた日に壊れる）
//  4. **未公開を 200 で返さない。** ルールが 0 本のバンドルを配ると、
//     端末の YARA を黙って空にできる。公開物が無いときは 404

// 配布ファイルの名前。`edr-cli rules publish --out` が書く名前と同じ。
const (
	rulesBundleFileName = "rules.json"
	rulesSigFileName    = "rules.json.sig"
)

// maxRulesBundleBytes は読み込む上限。
//
// 中身の量に上限は無い（運用者がルールを増やす）ので、**読む側で切る**。
// 無制限に読むと、配布ディレクトリに巨大なファイルが置かれた日に api が
// メモリを抱えて落ちる。
const maxRulesBundleBytes = 64 << 20

// ErrRulesNotPublished は、配布ディレクトリにまだ公開物が無いこと。
var ErrRulesNotPublished = errors.New("ルールバンドルはまだ公開されていません")

// AgentRulesHandler serves the signed rule bundle to endpoints.
//
// 状態は DB ではなく、このプロセスから見えるファイルシステムにあります
// （隣の AgentDistributionHandler と同じ形）。
type AgentRulesHandler struct {
	// Dir は公開物の置き場（EDR_RULES_DIR）。
	Dir string

	// verify は試験用の差し替え口。nil なら本物（rulebundle.Verify）。
	//
	// **本物の秘密鍵は手元にもサーバにも置かない**ので、埋め込んだ公開鍵で
	// 通る署名を試験の中で作れません。正常系だけをここで差し替え、
	// **既定が本物であることは TestDefaultVerifierRejectsAForeignKey が
	// 実際に別の鍵で署名した物を 503 にさせて確かめます。**
	verify func(raw []byte, signatureB64 string) (*rulebundle.Bundle, error)

	mu     sync.Mutex
	cached *servedRuleBundle
	// stamp は cached を作ったときのファイルの指紋。
	stamp string
}

type servedRuleBundle struct {
	raw       []byte
	signature string
	version   string
	ruleCount int
}

// NewAgentRulesHandler creates the handler.
func NewAgentRulesHandler(dir string) *AgentRulesHandler {
	return &AgentRulesHandler{Dir: dir}
}

// Serve handles GET /api/v1/agents/:id/rules.
//
// `?since=<いま持っている版>` が公開中の版と同じなら 304。違えば 200 で
// 本文（rules.json のバイト列そのもの）を返し、署名を
// `X-Rule-Bundle-Signature` に載せる。
func (h *AgentRulesHandler) Serve(c *gin.Context) {
	if !rulebundle.SigningKeyReady() {
		// 鍵が無い状態で配ると、端末は検証できない物を受け取る。
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error": rulebundle.ErrSigningKeyPending.Error(),
		})
		return
	}

	b, err := h.load()
	switch {
	case errors.Is(err, ErrRulesNotPublished):
		// **200 で空を返さない。** 端末が「空のルール集合が配られた」と
		// 受け取ると、検知が黙って止まる。
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	case err != nil:
		slog.Error("ルールバンドルを配れません（置かれた物が検証に通りません）",
			"dir", h.Dir, "error", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error": "ルールバンドルを配れません: " + err.Error(),
		})
		return
	}

	c.Header("X-Rule-Bundle-Version", b.version)
	c.Header("X-Rule-Bundle-Signature", b.signature)
	c.Header("ETag", `"`+b.version+`"`)
	c.Header("Cache-Control", "no-cache")

	if since := strings.TrimSpace(c.Query("since")); since != "" && since == b.version {
		// **本文を書かないので、自分で状態行を出す。** gin は本文が来るまで
		// 書き出しを遅らせるので、Status だけだと 304 が出ないことがある。
		c.Status(http.StatusNotModified)
		c.Writer.WriteHeaderNow()
		return
	}

	// **作り直さない。** 署名が付いているバイト列をそのまま返す。
	c.Data(http.StatusOK, "application/json; charset=utf-8", b.raw)
}

// PublishedVersion reports the version this handler would actually serve.
//
// **配れない物の版を名乗らない。** 署名が通らない・置かれていない・読めない
// ときは空文字を返す。ここで版だけ名乗ると、端末は取りに来て 503 を受け、
// 次のハートビートでまた同じ版を告げられて、**永久に取りに来続ける**
// （しかも画面上は「新しい版を配っている」ように見える）。
//
// 配る側と同じ load を通すので、**名乗る版と配る中身は必ず一致する。**
func (h *AgentRulesHandler) PublishedVersion() string {
	v, _ := h.PublishedBundle()
	return v
}

// PublishedBundle reports the version and rule count of what is actually served.
//
// **配れない物は名乗らない**（空と 0 を返す）。PublishedVersion もここを通る
// ので、告知する版と画面の「公開の状態」が言う版は必ず一致する。
func (h *AgentRulesHandler) PublishedBundle() (version string, rules int) {
	if !rulebundle.SigningKeyReady() {
		return "", 0
	}
	b, err := h.load()
	if err != nil {
		return "", 0
	}
	return b.version, b.ruleCount
}

// load reads and verifies the published bundle, caching by file fingerprint.
//
// **TTL で持たない。** 置き換えたのに古い版を配り続ける窓ができる。
// ファイルの指紋（更新時刻とサイズ）が変わったら読み直す。
func (h *AgentRulesHandler) load() (*servedRuleBundle, error) {
	dir := h.Dir
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("配布ディレクトリが設定されていません（EDR_RULES_DIR）")
	}
	jsonPath := filepath.Join(dir, rulesBundleFileName)
	sigPath := filepath.Join(dir, rulesSigFileName)

	stamp, size, err := fingerprint(jsonPath, sigPath)
	if err != nil {
		return nil, err
	}
	if size > maxRulesBundleBytes {
		return nil, fmt.Errorf("%s が大きすぎます（%d バイト、上限 %d）",
			rulesBundleFileName, size, maxRulesBundleBytes)
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cached != nil && h.stamp == stamp {
		return h.cached, nil
	}

	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		return nil, fmt.Errorf("%s を読めません: %w", rulesBundleFileName, err)
	}
	sigBytes, err := os.ReadFile(sigPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			// 本文だけあって署名が無い。**配らない。**
			return nil, fmt.Errorf("%s がありません（署名の無いバンドルは配りません）",
				rulesSigFileName)
		}
		return nil, fmt.Errorf("%s を読めません: %w", rulesSigFileName, err)
	}
	signature := strings.TrimSpace(string(sigBytes))

	// **配る前に自分で検証する。** 置き場に書ける者が誰であっても、
	// 署名の通らない物はここで止まる。
	verify := h.verify
	if verify == nil {
		verify = func(raw []byte, sig string) (*rulebundle.Bundle, error) {
			return rulebundle.Verify(raw, sig, "")
		}
	}
	bundle, err := verify(raw, signature)
	if err != nil {
		return nil, err
	}

	served := &servedRuleBundle{
		raw:       raw,
		signature: signature,
		version:   bundle.Version,
		ruleCount: len(bundle.YARA),
	}
	h.cached = served
	h.stamp = stamp
	return served, nil
}

// fingerprint returns a stamp that changes whenever either file changes.
func fingerprint(jsonPath, sigPath string) (stamp string, size int64, err error) {
	js, err := os.Stat(jsonPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", 0, ErrRulesNotPublished
		}
		return "", 0, fmt.Errorf("%s を調べられません: %w", rulesBundleFileName, err)
	}
	sg, err := os.Stat(sigPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", 0, fmt.Errorf("%s がありません（署名の無いバンドルは配りません）",
				rulesSigFileName)
		}
		return "", 0, fmt.Errorf("%s を調べられません: %w", rulesSigFileName, err)
	}
	return fmt.Sprintf("%d:%d:%d:%d",
		js.ModTime().UnixNano(), js.Size(),
		sg.ModTime().UnixNano(), sg.Size()), js.Size(), nil
}
