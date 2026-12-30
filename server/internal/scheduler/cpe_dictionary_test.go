package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// **部分一致を「辞書にある」と読まないこと。**
//
// `keywordSearch` は部分一致で返す。`base-files` を引くと別ベンダーの
// `elektrobit:base-files` も返るし、名前の一部を含むだけの別製品も返る。
// 件数が 0 でないことをもって「判定できた」と言うと、**無関係な製品の存在で
// 「脆弱性なし」を確定させる**ことになる。
func TestDictionaryHasProductRequiresExactProductName(t *testing.T) {
	// 実際に NVD が返した形（2026-09-15 に base-files で取得）
	raw := `{"totalResults": 14, "products": [
	  {"cpe": {"cpeName": "cpe:2.3:a:elektrobit:base-files:3.0.14:*:*:*:*:*:*:*"}},
	  {"cpe": {"cpeName": "cpe:2.3:a:base-files_project:base-files:12ubuntu4:*:*:*:*:*:*:*"}}
	]}`
	var d cpeDictResponse
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		t.Fatalf("復号に失敗: %v", err)
	}
	if !dictionaryHasProduct(&d, "base-files") {
		t.Error("product が完全一致しているのに false を返しました")
	}

	// 名前の一部しか一致しない場合。**ここを true にすると、辞書に無い製品が
	// 「脆弱性なし」として並ぶ。**
	raw2 := `{"totalResults": 3, "products": [
	  {"cpe": {"cpeName": "cpe:2.3:a:someone:bash-completion-extras:1.0:*:*:*:*:*:*:*"}},
	  {"cpe": {"cpeName": "cpe:2.3:a:other:my-bash-completion:2.0:*:*:*:*:*:*:*"}}
	]}`
	var d2 cpeDictResponse
	if err := json.Unmarshal([]byte(raw2), &d2); err != nil {
		t.Fatalf("復号に失敗: %v", err)
	}
	if dictionaryHasProduct(&d2, "bash-completion") {
		t.Error("**部分一致を「辞書にある」と読みました。** " +
			"無関係な製品の存在で「脆弱性なし」を確定させることになります")
	}
}

// 件数だけ多くて完全一致が 1 つも無い応答。**totalResults を見て判定すると
// ここで間違う。**
func TestDictionaryHasProductIgnoresTotalResults(t *testing.T) {
	raw := `{"totalResults": 472, "products": [
	  {"cpe": {"cpeName": "cpe:2.3:a:vendor:something-else:1.0:*:*:*:*:*:*:*"}}
	]}`
	var d cpeDictResponse
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		t.Fatalf("復号に失敗: %v", err)
	}
	if dictionaryHasProduct(&d, "apport-symptoms") {
		t.Errorf("totalResults=%d を根拠に「辞書にある」と答えました。"+
			"**件数ではなく product の完全一致で判定すること**", d.TotalResults)
	}
}

func TestDictionaryHasProductHandlesJunk(t *testing.T) {
	if dictionaryHasProduct(nil, "x") {
		t.Error("nil 応答で true を返しました")
	}
	// CPE の形をしていない値が混ざっても落ちないこと。
	raw := `{"totalResults": 2, "products": [
	  {"cpe": {"cpeName": "not-a-cpe"}},
	  {"cpe": {"cpeName": ""}}
	]}`
	var d cpeDictResponse
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		t.Fatalf("復号に失敗: %v", err)
	}
	if dictionaryHasProduct(&d, "x") {
		t.Error("CPE の形をしていない値に一致しました")
	}
}

// 空白を含む製品名は CPE では `_`。照会側と判定側で綴りが揃っていること。
func TestDictionaryHasProductMatchesEscapedNames(t *testing.T) {
	raw := `{"totalResults": 1, "products": [
	  {"cpe": {"cpeName": "cpe:2.3:a:microsoft:visual_studio:17.0:*:*:*:*:*:*:*"}}
	]}`
	var d cpeDictResponse
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		t.Fatalf("復号に失敗: %v", err)
	}
	// 在庫側は "visual studio"（空白）。CPE は "visual_studio"。
	if !dictionaryHasProduct(&d, "visual studio") {
		t.Error("空白を `_` に寄せた綴りで一致しません。" +
			"**照会に使う綴りと判定に使う綴りが揃っていないと、辞書にある製品を" +
			"「無い」と言います**")
	}
}

// **照会の失敗を「辞書に無い」として確定させないこと。** 確定させると、
// 通信障害の間じゅう「判定できていない」が「脆弱性なし」に化ける。
func TestProductInDictionaryDoesNotConfirmOnError(t *testing.T) {
	for _, code := range []int{403, 500, 503} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
		}))
		m := &CPEMatcher{client: srv.Client(), dictURL: srv.URL}
		known, err := m.productInDictionary(context.Background(), "libxml2", "")
		srv.Close()

		if err == nil {
			t.Errorf("HTTP %d をエラーにしていません（known=%v）。"+
				"**照会失敗が「辞書に無い」として保存されます**", code, known)
		}
	}
}

// 429 は他と区別できること。呼び出し側が「持ち越し」として扱うため。
func TestProductInDictionaryReportsRateLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	m := &CPEMatcher{client: srv.Client(), dictURL: srv.URL}
	_, err := m.productInDictionary(context.Background(), "libxml2", "")
	if err == nil {
		t.Fatal("429 をエラーにしていません")
	}
	if !errors.Is(err, errNVDRateLimited) {
		t.Errorf("429 が errNVDRateLimited として返っていません: %v。"+
			"**区別できないと、レート制限で引けなかった製品が「辞書に無い」に"+
			"倒れます**", err)
	}
}

// 照会が正しい宛先とパラメータを使うこと。
func TestProductInDictionaryQueriesTheDictionaryEndpoint(t *testing.T) {
	var gotKeyword, gotHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKeyword = r.URL.Query().Get("keywordSearch")
		gotHeader = r.Header.Get("apiKey")
		_, _ = w.Write([]byte(`{"totalResults":0,"products":[]}`))
	}))
	defer srv.Close()

	m := &CPEMatcher{client: srv.Client(), dictURL: srv.URL}
	known, err := m.productInDictionary(context.Background(), "apport-symptoms", "k")
	if err != nil {
		t.Fatalf("照会に失敗: %v", err)
	}
	if gotKeyword != "apport-symptoms" {
		t.Errorf("keywordSearch = %q", gotKeyword)
	}
	if gotHeader != "k" {
		t.Errorf("apiKey ヘッダが渡っていません: %q", gotHeader)
	}
	// 0 件は「辞書に無い」という結果。エラーではない。
	if known {
		t.Error("0 件なのに「辞書にある」と答えました")
	}
}

// 辞書の照会も CVE 照会と同じレート枠を使うので、1 周回の上限は控えめであること。
func TestDictionaryPerRunCapsStayUnderTheCVEBudget(t *testing.T) {
	if dictMaxPerRunNoKey > cpeMaxPerRunNoKey {
		t.Errorf("辞書の上限 %d が CVE 照会の %d より多いと、"+
			"**脆弱性そのものの照会が飢えます**", dictMaxPerRunNoKey, cpeMaxPerRunNoKey)
	}
	if dictMaxPerRunWithKey > cpeMaxPerRunWithKey {
		t.Errorf("辞書の上限 %d が CVE 照会の %d より多い（APIキーあり）",
			dictMaxPerRunWithKey, cpeMaxPerRunWithKey)
	}
}
