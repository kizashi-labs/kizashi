package updater

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
)

// ─── 段階配布の問い合わせ（ウォッチドッグの更新用） ───────────────────
//
// エージェントの更新は update-check がサーバ側の段階配布（migration 505）を
// 通すので、カナリアでない端末には「最新です」が返り、そもそも始まらない。
//
// **ウォッチドッグの更新はその経路に乗っていない。** StageWatchdogUpdate は
// 署名済みマニフェストを直接読み、ダイジェストが違えば入れ替える。門を
// update-check に置いても、ウォッチドッグを変えるリリースは全台へ同時に届いた
// （docs/design/エージェント更新のカナリア配布.md の段 2）。
//
// ここはその穴を塞ぐ問い合わせ。**問うのは「この端末は、いまこの版を受け取って
// よいか」だけ**で、何を入れるか（ダイジェスト・署名）は今までどおりマニフェスト
// が決める。サーバは真正性の判断に一切関わらない。

// rolloutAllows は、この端末がいま version を受け取ってよいかをサーバに聞く。
//
// 答えの読み方:
//
//	200 {"allowed": true}   進める
//	200 {"allowed": false}  見送る（エラーではない。次の周期でまた聞く）
//	404                     **この問い合わせを知らないサーバ**。今までどおり進める。
//	                        段階配布より古いサーバや、段階配布を持たない公開版がこれで、
//	                        ここで止めると、新しい agent を入れた瞬間にウォッチドッグの
//	                        更新が永久に止まる
//	それ以外（5xx・通信失敗・読めない応答）
//	                        error。その周期は見送る。**「読めない」を「進めてよい」と
//	                        読み替えると、門が壊れている間に全台へ出る**
func (u *Updater) rolloutAllows(ctx context.Context, version string) (bool, error) {
	endpoint := fmt.Sprintf("%s/api/v1/agents/%s/rollout?version=%s",
		u.serverURL, url.PathEscape(u.agentID), url.QueryEscape(version))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false, fmt.Errorf("段階配布の問い合わせを作れません: %w", err)
	}
	resp, err := u.httpClient.Do(req)
	if err != nil {
		return false, fmt.Errorf("段階配布を問い合わせられません: %w", err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		slog.Info("[updater] サーバが段階配布の問い合わせに対応していません。従来どおり進めます",
			"version", version)
		return true, nil
	default:
		return false, fmt.Errorf("段階配布の問い合わせ: サーバが %d を返しました", resp.StatusCode)
	}

	var body struct {
		Allowed *bool  `json:"allowed"`
		Stage   string `json:"stage"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&body); err != nil {
		return false, fmt.Errorf("段階配布の答えを読めません: %w", err)
	}
	// 項目が無い 200 は「許可」ではない。別物の応答（間に挟まったプロキシの
	// エラーページなど）を許可と読まない。
	if body.Allowed == nil {
		return false, fmt.Errorf("段階配布の答えに allowed がありません")
	}
	if !*body.Allowed {
		slog.Info("[updater] 段階配布の対象外のため、ウォッチドッグの更新を見送ります",
			"version", version, "stage", body.Stage)
	}
	return *body.Allowed, nil
}
