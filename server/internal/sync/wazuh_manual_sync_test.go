package sync

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// 接続テストは Wazuh Manager に本当に触る。
//
// **以前の「接続テスト」は DB に入っている件数を数えて返すだけで、Wazuh に
// 一度も触っていませんでした。** Manager が落ちていても「接続成功」と出ます。
// 統合先が死んでいることに気づけないので、アラートが止まっても分かりません。
func TestPingActuallyTalksToTheManager(t *testing.T) {
	t.Run("到達できれば成功", func(t *testing.T) {
		var gotPath, gotAuth string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			gotAuth = r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"token":"t"}}`))
		}))
		defer srv.Close()

		s := NewWazuhSyncer(WazuhConfig{ManagerURL: srv.URL, Username: "u", Password: "p"}, nil)
		if err := s.Ping(context.Background()); err != nil {
			t.Fatalf("Ping: %v", err)
		}
		if gotPath != "/security/user/authenticate" {
			t.Errorf("叩いた先が %q でした。認証を通していません", gotPath)
		}
		if !strings.HasPrefix(gotAuth, "Basic ") {
			t.Errorf("Authorization が %q でした。資格情報を送っていません", gotAuth)
		}
	})

	t.Run("認証を拒まれたら失敗", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer srv.Close()

		s := NewWazuhSyncer(WazuhConfig{ManagerURL: srv.URL, Username: "u", Password: "bad"}, nil)
		if err := s.Ping(context.Background()); err == nil {
			t.Error("401 なのに接続テストが成功しました。**これが「Manager が落ちていても成功」の正体です**")
		}
	})

	t.Run("繋がらなければ失敗", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
		url := srv.URL
		srv.Close() // 落ちている Manager

		s := NewWazuhSyncer(WazuhConfig{ManagerURL: url, Username: "u", Password: "p"}, nil)
		if err := s.Ping(context.Background()); err == nil {
			t.Error("繋がらないのに接続テストが成功しました")
		}
	})
}

// 手動同期は多重に走らない。
//
// 定期同期と重なっても upsert なので壊れませんが、連打すると Wazuh Manager に
// 同じ問い合わせが並びます。2 本目は待たずに「実行中」を返します。
func TestSyncNowRefusesConcurrentRuns(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release // 1 本目をここで止めておく
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	s := NewWazuhSyncer(WazuhConfig{ManagerURL: srv.URL, Username: "u", Password: "p"}, nil)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _, _ = s.SyncNow(context.Background())
	}()

	<-entered // 1 本目が Manager に到達するまで待つ

	_, _, err := s.SyncNow(context.Background())
	if !errors.Is(err, ErrSyncAlreadyRunning) {
		t.Errorf("2 本目が %v を返しました（期待 ErrSyncAlreadyRunning）。"+
			"連打すると Wazuh に同じ問い合わせが並びます", err)
	}

	close(release)
	wg.Wait()

	// 終わったあとは、また実行できること。ロックを離し忘れると
	// **1 回押しただけで以後ずっと「実行中」になります。**
	if _, _, err := s.SyncNow(context.Background()); errors.Is(err, ErrSyncAlreadyRunning) {
		t.Error("同期が終わったのに「実行中」のままです。ロックが解放されていません")
	}
}

// 失敗は成功に見せない。
//
// この画面はかつて 2 秒待って「エージェント 24件, アラート 156件」と固定値を
// 出していました。**件数まで出るので、同期が動いている証拠として読めます。**
func TestSyncNowReportsFailureInsteadOfPretending(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	s := NewWazuhSyncer(WazuhConfig{ManagerURL: srv.URL, Username: "u", Password: "p"}, nil)
	agents, vulns, err := s.SyncNow(context.Background())
	if err == nil {
		t.Fatal("Manager が 500 を返しているのに成功しました")
	}
	if agents != 0 || vulns != 0 {
		t.Errorf("失敗したのに件数が agents=%d vulns=%d でした", agents, vulns)
	}
	if !strings.Contains(err.Error(), "エージェント同期") {
		t.Errorf("どちらが失敗したのか分からないエラーです: %v", err)
	}
}
