package scheduler

// CPE 辞書に製品として載っているかを確かめる。
//
// **`cve_ids` が空配列であることの意味は 2 つある**:
//
//	(a) 辞書に製品があり、そのバージョンに影響する CVE が無い  → 本当に脆弱性なし
//	(b) 辞書にその製品が無く、そもそも判定できていない          → 未判定
//
// 実測（2026-09-15、検証環境）では照会済み 766 件のうち **714 件が空配列**で、
// 大半は (b) だった。Ubuntu の `apport-symptoms` や `bash-completion` のような
// ディストリ固有パッケージは、NVD の CPE 辞書に製品として登録されていない。
//
// **(b) を「脆弱性なし」として並べると、見えていない脆弱性を「無い」と言う
// ことになる。** ここはその 2 つを分けるための照会。
//
// ## 部分一致に引っかからないこと
//
// `keywordSearch` は**部分一致**で返す。`base-files` を引くと
// `cpe:2.3:a:elektrobit:base-files:...` のような別ベンダーの製品も混ざるし、
// 名前の一部を含むだけの別製品も返る。**件数が 0 でないことを「辞書にある」と
// 読むと、無関係な製品の存在をもって「判定できた」と言うことになる。**
//
// 判定は CPE の product フィールドの**完全一致**で行う。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/edr-platform/server/internal/store"
)

const nvdCPEURL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"

// 1 周回で確かめる製品数の上限。CVE 照会と同じ宛先・同じレート枠を使うので、
// あちらを飢えさせない範囲に留める。
const (
	dictMaxPerRunNoKey   = 10
	dictMaxPerRunWithKey = 100
)

// cpeDictResponse は CPE 辞書 API の応答から必要な部分だけ。
type cpeDictResponse struct {
	TotalResults int `json:"totalResults"`
	Products     []struct {
		CPE struct {
			CPEName string `json:"cpeName"`
		} `json:"cpe"`
	} `json:"products"`
}

// productInDictionary は CPE 辞書に product が**完全一致で**存在するかを返す。
//
// 第 2 戻り値が非 nil なら照会そのものが失敗している。**その場合は
// 「辞書に無い」と記録しないこと** —— 照会できなかったことと、辞書に無いことは
// 別で、混ぜると通信障害の間じゅう「判定できていない」が「辞書に無い」として
// 確定してしまう。
func (m *CPEMatcher) productInDictionary(ctx context.Context, product, apiKey string) (bool, error) {
	params := url.Values{}
	params.Set("keywordSearch", product)
	// 完全一致は自前で見るので、候補は多めに取る。
	params.Set("resultsPerPage", "200")

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.dictURL+"?"+params.Encode(), nil)
	if err != nil {
		return false, err
	}
	if apiKey != "" {
		req.Header.Set("apiKey", apiKey)
	}

	resp, err := m.client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusTooManyRequests {
		return false, errNVDRateLimited
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	var d cpeDictResponse
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		return false, err
	}
	return dictionaryHasProduct(&d, product), nil
}

// dictionaryHasProduct は応答の中に product が完全一致で含まれるかを見る。
//
// **切り出してあるのは検査が本物の判定を呼べるようにするため。** HTTP を
// スタブして「呼んだ」だけ確かめる検査は、部分一致を通してしまう誤りを見ない。
func dictionaryHasProduct(d *cpeDictResponse, product string) bool {
	if d == nil {
		return false
	}
	want := strings.ToLower(cpeEscape(product))
	for _, p := range d.Products {
		// cpe:2.3:<part>:<vendor>:<product>:<version>:...
		parts := strings.Split(p.CPE.CPEName, ":")
		if len(parts) < 5 {
			continue
		}
		// 同じ名前の別製品が載っていても、この製品が載っていることにはならない。
		if strings.ToLower(parts[4]) == want && !isOtherProduct(strings.ToLower(parts[3]), want) {
			return true
		}
	}
	return false
}

// syncDictionary は、CVE が 0 件だった製品について辞書の有無を確かめる。
//
// CVE が見つかった行は辞書にあることが自明なので触らない（migration 483 が
// 既に TRUE で埋めている）。
func (m *CPEMatcher) syncDictionary(ctx context.Context, apiKey string, interval time.Duration) {
	maxPerRun := dictMaxPerRunNoKey
	if apiKey != "" {
		maxPerRun = dictMaxPerRunWithKey
	}

	products, total, err := m.productsNeedingDictionaryCheck(ctx)
	if err != nil {
		fail(ctx, err, "CPE辞書: 確認対象を数えられませんでした")
		return
	}
	if len(products) == 0 {
		slog.Debug("CPE辞書: 新たに確かめるべき製品はありません")
		return
	}
	if len(products) > maxPerRun {
		products = products[:maxPerRun]
	}

	checked, known, failed, rateLimited := 0, 0, 0, 0
	interrupted := false
	for _, p := range products {
		if !m.pace(ctx, interval) {
			// 停止による中断。残りは持ち越しとして下のまとめに出す。
			interrupted = true
			break
		}
		inDict, err := m.productInDictionary(ctx, p, apiKey)
		if err != nil {
			if errors.Is(err, errNVDRateLimited) {
				// **持ち越す。** 「辞書に無い」として確定させない。
				rateLimited++
				continue
			}
			failed++
			fail(ctx, err, "CPE辞書: 照会できませんでした", "product", p)
			continue
		}
		if err := m.saveProductKnown(ctx, p, inDict); err != nil {
			failed++
			fail(ctx, err, "CPE辞書: 結果を書けませんでした", "product", p)
			continue
		}
		checked++
		if inDict {
			known++
		}
	}

	slog.Info("CPE辞書: 製品の有無を確かめました",
		"確認", checked, "辞書にある", known, "辞書に無い", checked-known,
		"失敗", failed, "レート制限", rateLimited, "停止で中断", interrupted,
		// **持ち越しを必ず出す。** 黙ると「全部確かめた」に見える。
		"次回に持ち越し", total-checked)
}

// productsNeedingDictionaryCheck は、CVE が 0 件で辞書の有無が未確認の製品を返す。
func (m *CPEMatcher) productsNeedingDictionaryCheck(ctx context.Context) ([]string, int, error) {
	rows, err := m.pool.Query(ctx, `
		SELECT DISTINCT product
		  FROM cpe_matches
		 WHERE product_known IS NULL
		   AND COALESCE(array_length(cve_ids, 1), 0) = 0
		   -- 引き直しを待っている行の製品は、引き直しの応答で分かることが多い。
		   AND judged_by = $1
		 ORDER BY product
	`, store.CPEJudgeVersion)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, 0, err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, len(out), nil
}

// saveProductKnown はその製品の全バージョン行に判定を書く。
//
// 辞書の有無は**製品の性質**でバージョンに依らないので、同じ product の行を
// まとめて更新する。
func (m *CPEMatcher) saveProductKnown(ctx context.Context, product string, known bool) error {
	_, err := m.pool.Exec(ctx,
		`UPDATE cpe_matches SET product_known = $2 WHERE product = $1`, product, known)
	return err
}
