package updater

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/edr-platform/agent/internal/wdupdate"
)

// ─── ウォッチドッグの更新も段階配布を通る ───────────────────────────────
//
// エージェントの更新は update-check が段階配布（サーバの migration 505）を
// 通す。ウォッチドッグの更新は署名済みマニフェストを直接読むので、聞かないと
// カナリアでない端末でも入れ替わる。ここでは「聞く」「答えに従う」
// 「答えられないときは進まない」「聞く先が無い古いサーバでは今までどおり」を見る。

type rolloutOrigin struct {
	*watchdogOrigin
	// answer は /api/v1/agents/<id>/rollout の応答を書く。nil なら経路ごと
	// 無い（＝段階配布を知らない古いサーバ。404）。
	answer    func(w http.ResponseWriter, r *http.Request)
	asked     atomic.Int32
	lastQuery atomic.Value
}

func (o *rolloutOrigin) start(t *testing.T) *httptest.Server {
	t.Helper()
	base := o.watchdogOrigin.start(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/agent-1/rollout", func(w http.ResponseWriter, r *http.Request) {
		o.asked.Add(1)
		o.lastQuery.Store(r.URL.RawQuery)
		if o.answer == nil {
			http.NotFound(w, r)
			return
		}
		o.answer(w, r)
	})
	// それ以外（マニフェスト・署名・ダウンロード）は元の配布元へ。
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		req, _ := http.NewRequest(r.Method, base.URL+r.URL.RequestURI(), nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		buf := make([]byte, 32<<10)
		for {
			n, rerr := resp.Body.Read(buf)
			if n > 0 {
				_, _ = w.Write(buf[:n])
			}
			if rerr != nil {
				break
			}
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func newRolloutOrigin(t *testing.T, answer func(w http.ResponseWriter, r *http.Request)) (*rolloutOrigin, string) {
	t.Helper()
	priv := useTestKey(t)
	newWatchdog := []byte("NEW WATCHDOG BINARY")
	manifest := buildManifestWithWatchdog(t, "1.4.22", []byte("agent"), newWatchdog)
	o := &rolloutOrigin{
		watchdogOrigin: &watchdogOrigin{manifest: manifest, signature: signPayload(t, priv, manifest), binary: newWatchdog},
		answer:         answer,
	}
	return o, o.start(t).URL
}

func answerJSON(body string) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}
}

// カナリアでない端末では、ウォッチドッグを取りにも行かない。
func TestStageWatchdogUpdateHoldsWhenTheRolloutSaysNo(t *testing.T) {
	o, url := newRolloutOrigin(t, answerJSON(`{"allowed":false,"stage":"canary"}`))
	dataDir := t.TempDir()
	u := New(url, "agent-1", "1.4.21", dataDir)

	staged, err := u.StageWatchdogUpdate(context.Background(), currentWatchdog(t, "OLD WATCHDOG"))
	if err != nil {
		t.Fatalf("見送りはエラーではありません: %v", err)
	}
	if staged {
		t.Fatal("段階配布の対象外なのに staging しました（**門を素通りして全台へ入れ替わる**）")
	}
	if n := o.downloads.Load(); n != 0 {
		t.Errorf("対象外なのにウォッチドッグを %d 回取りに行きました", n)
	}
	if m, _ := wdupdate.ReadMarker(dataDir); m != nil {
		t.Error("対象外なのに据え付けの印を書きました")
	}
	if q, _ := o.lastQuery.Load().(string); q != "version=1.4.22" {
		t.Errorf("問い合わせる版はマニフェストの版のはず: %q", q)
	}
}

func TestStageWatchdogUpdateProceedsWhenTheRolloutSaysYes(t *testing.T) {
	o, url := newRolloutOrigin(t, answerJSON(`{"allowed":true,"stage":"all"}`))
	u := New(url, "agent-1", "1.4.21", t.TempDir())

	staged, err := u.StageWatchdogUpdate(context.Background(), currentWatchdog(t, "OLD WATCHDOG"))
	if err != nil || !staged {
		t.Fatalf("許可されたのに staging しません: staged=%v err=%v", staged, err)
	}
	if o.asked.Load() != 1 {
		t.Errorf("段階配布に %d 回問い合わせました（1 回のはず）", o.asked.Load())
	}
}

// サーバが答えられないときは進まない。**「読めない」を「進めてよい」と読むと、
// 門が壊れている間に全台へ出る。**
func TestStageWatchdogUpdateDoesNotProceedWhenTheRolloutCannotAnswer(t *testing.T) {
	for name, answer := range map[string]func(http.ResponseWriter, *http.Request){
		"503": func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, `{"error":"rollout state unavailable"}`, http.StatusServiceUnavailable)
		},
		"allowed が無い 200": answerJSON(`{"stage":"canary"}`),
		"JSON でない 200":    answerJSON(`<html>proxy error</html>`),
	} {
		t.Run(name, func(t *testing.T) {
			o, url := newRolloutOrigin(t, answer)
			u := New(url, "agent-1", "1.4.21", t.TempDir())
			staged, err := u.StageWatchdogUpdate(context.Background(), currentWatchdog(t, "OLD WATCHDOG"))
			if err == nil || staged {
				t.Fatalf("答えられないのに進みました: staged=%v err=%v", staged, err)
			}
			if n := o.downloads.Load(); n != 0 {
				t.Errorf("答えられないのにウォッチドッグを %d 回取りに行きました", n)
			}
		})
	}
}

// 段階配布を知らないサーバ（経路が無く 404）では今までどおり進む。ここで
// 止めると、新しい agent を入れた瞬間に古いサーバの下でウォッチドッグの更新が
// 永久に止まる。
func TestStageWatchdogUpdateProceedsAgainstAServerWithoutRollouts(t *testing.T) {
	o, url := newRolloutOrigin(t, nil)
	u := New(url, "agent-1", "1.4.21", t.TempDir())
	staged, err := u.StageWatchdogUpdate(context.Background(), currentWatchdog(t, "OLD WATCHDOG"))
	if err != nil || !staged {
		t.Fatalf("古いサーバの下で進みません: staged=%v err=%v", staged, err)
	}
	if o.asked.Load() != 1 {
		t.Error("問い合わせていません")
	}
}

// 一致している通常経路（毎時）では問い合わせない。
func TestStageWatchdogUpdateDoesNotAskWhenAlreadyCurrent(t *testing.T) {
	o, url := newRolloutOrigin(t, answerJSON(`{"allowed":true}`))
	u := New(url, "agent-1", "1.4.21", t.TempDir())
	staged, err := u.StageWatchdogUpdate(context.Background(), currentWatchdog(t, "NEW WATCHDOG BINARY"))
	if err != nil || staged {
		t.Fatalf("一致しているのに何かしました: staged=%v err=%v", staged, err)
	}
	if n := o.asked.Load(); n != 0 {
		t.Errorf("一致しているのに段階配布に %d 回問い合わせました", n)
	}
}
