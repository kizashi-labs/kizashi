package notification

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestComposeGivesEveryNotifyingServiceEgress guards the wiring, not the code.
//
// 2026-09-03 に検証環境で見つかった欠陥: docker-compose.yml が detection を
// `kizashi-internal`（`internal: true`）だけに繋いでいた。internal ネットワークの
// コンテナは既定ゲートウェイを持たない（`ip route` に自分のサブネット1行しか無い）ので、
// SMTP も webhook も Slack も Teams も Expo push も、宛先に着く前に
// "network is unreachable" / DNS の "server misbehaving" で落ちる。
//
// ★通知を送っているのは api ではなく detection である。ここを取り違えると
// 「api は外に出られているから通知経路は生きている」と読んでしまう。実測では
// 24時間で api のログに通知の送信記録は 0 件、detection と detection-2 だけが
// 送信を試みて全件失敗していた（有効チャンネル2件・数時間ぶんが1件も届かず、
// プレイブックの notify アクションも毎回 error で終わっていた）。
//
// ★この欠陥は Dispatcher 側の検査では絶対に見つからない。Dispatcher は
// [[NotifyResult]] で「届いた数」まで数え、どこにも届かなければ
// BackgroundFailed まで出す——つまりコードは正しく失敗を報告していた。
// 壊れていたのは配線だけで、直す相手は Go ではなく compose である。
//
// 判定の作りについて: 「通知するサービス」を列挙して固定するのではなく、
// **Dispatcher を構築している cmd/* を見つけて、その全部に egress を要求する**。
// 列挙を固定すると、新しく通知を送るサービスが増えたときに更新漏れで検査が
// すり抜ける——それはこの検査が防ごうとしている欠陥と同じ形になる。
func TestComposeGivesEveryNotifyingServiceEgress(t *testing.T) {
	root := repoRootFromNotificationPkg(t)

	// 1) notification.NewDispatcher を組み立てる cmd/* を洗い出す。
	cmds, err := filepath.Glob(filepath.Join(root, "server", "cmd", "*", "main.go"))
	if err != nil || len(cmds) == 0 {
		t.Fatalf("server/cmd/*/main.go が見つかりません: %v", err)
	}
	var notifiers []string
	for _, c := range cmds {
		b, err := os.ReadFile(c)
		if err != nil {
			t.Fatalf("読み込みに失敗: %s: %v", c, err)
		}
		if strings.Contains(string(b), "notification.NewDispatcher(") {
			notifiers = append(notifiers, filepath.Base(filepath.Dir(c)))
		}
	}
	if len(notifiers) == 0 {
		t.Fatal("notification.NewDispatcher を構築する cmd が1つも無い。" +
			"構築ごと消えたなら、この検査も一緒に見直すこと")
	}

	// 2) 対象の compose を全部見る。ネットワーク名はファイルごとに違う
	//    （kizashi-internal / internal / kizashi-internal）ので、名前ではなく
	//    `internal: true` が付いているかどうかで閉じたネットワークを特定する。
	for _, rel := range []string{
		"docker-compose.yml",
		filepath.Join("deploy", "docker-compose.prod.yml"),
	} {
		path := filepath.Join(root, rel)
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("読み込みに失敗: %s: %v", rel, err)
		}
		compose := string(b)

		closed := closedNetworks(compose)
		if len(closed) == 0 {
			// 閉じたネットワークが無いなら、どのサービスも外に出られる。
			continue
		}

		blocks := composeServiceBlocksForEgress(compose)
		for _, cmd := range notifiers {
			var checked int
			for svc, body := range blocks {
				// compose 側は複製されたレプリカ（detection-2）も持つので前方一致で拾う。
				if svc != cmd && !strings.HasPrefix(svc, cmd+"-") {
					continue
				}
				checked++
				// YAML のマージキー（`<<: *anchor`）で他サービスを丸ごと継承している
				// ブロックは、自分の本文に書いていなくても展開後には持っている。
				// 継承元は同じ検査を受けるので、継承しているブロックは免除してよい。
				if egressMergeKeyRe.MatchString(body) {
					continue
				}
				nets := serviceNetworks(body)
				if len(nets) == 0 {
					// networks: を書かないサービスは既定ネットワークに載る＝外に出られる。
					continue
				}
				var open []string
				for _, n := range nets {
					if !closed[n] {
						open = append(open, n)
					}
				}
				if len(open) == 0 {
					t.Errorf("%s: サービス %q が閉じたネットワーク（internal: true）%v にしか"+
						"繋がっていません。cmd/%s は notification.NewDispatcher を組み立てて "+
						"SMTP/webhook/Slack を送りますが、internal ネットワークのコンテナには"+
						"既定ゲートウェイが無いため、送信は全件 network unreachable で失敗します"+
						"（Dispatcher 側は正しく失敗を報告するので、コードを読んでも見つかりません）",
						rel, svc, nets, cmd)
				}
			}
			if checked == 0 {
				// prod compose のようにサービス構成が違うファイルもある。
				// 対応するサービスが無いこと自体は欠陥ではない。
				continue
			}
		}
	}
}

// closedNetworks は トップレベル networks: の下で `internal: true` が付いた
// ネットワーク名の集合を返す。名前（kizashi-internal 等）で判定しないのは、
// compose ファイルごとに命名が違ううえ、名前に "internal" と付いていても
// internal: true とは限らないため。
func closedNetworks(compose string) map[string]bool {
	out := map[string]bool{}
	lines := strings.Split(compose, "\n")
	inNetworks := false
	current := ""
	for _, ln := range lines {
		switch {
		case ln == "networks:":
			inNetworks = true
			current = ""
			continue
		case inNetworks && len(ln) > 0 && ln[0] != ' ' && ln[0] != '#':
			// 次のトップレベルキーで networks: ブロックは終わり。
			inNetworks = false
			current = ""
			continue
		}
		if !inNetworks {
			continue
		}
		if m := networkNameRe.FindStringSubmatch(ln); m != nil {
			current = m[1]
			continue
		}
		if current != "" && strings.TrimSpace(ln) == "internal: true" {
			out[current] = true
		}
	}
	return out
}

// serviceNetworks はサービス本文の `networks:` に列挙された名前を返す。
// マッピング形式（`networks:` の下に `      name:`）は現状どのファイルでも
// 使っていないので、リスト形式だけを読む。
func serviceNetworks(body string) []string {
	var out []string
	lines := strings.Split(body, "\n")
	in := false
	for _, ln := range lines {
		if strings.TrimSpace(ln) == "networks:" {
			in = true
			continue
		}
		if !in {
			continue
		}
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if name, ok := strings.CutPrefix(t, "- "); ok {
			out = append(out, strings.TrimSpace(name))
			continue
		}
		// リストが途切れたら networks: ブロックの終わり。
		in = false
	}
	return out
}

// networkNameRe はトップレベル networks: 直下のネットワーク名（2スペース字下げ）。
var networkNameRe = regexp.MustCompile(`^  ([a-zA-Z0-9_-]+):\s*$`)

// composeServiceRe と同じ意図。isolation パッケージにも同名の実装があるが、
// パッケージをまたいでテストヘルパを共有する仕組みがこのリポジトリには無いので
// 重複を許している。アンカー付きの `  detection: &detection-base` も
// サービス境界として拾うこと（拾い損ねると隣のサービスの設定で合格してしまう）。
var composeServiceForEgressRe = regexp.MustCompile(`(?m)^  ([a-z0-9_-]+):(?:[ \t].*)?$`)

// egressMergeKeyRe はサービス直下の YAML マージキー（`    <<: *anchor`）。
// environment の中の `      <<: *common-env` とは字下げで区別する。
var egressMergeKeyRe = regexp.MustCompile(`(?m)^    <<: \*`)

func composeServiceBlocksForEgress(compose string) map[string]string {
	locs := composeServiceForEgressRe.FindAllStringSubmatchIndex(compose, -1)
	out := make(map[string]string, len(locs))
	for i, loc := range locs {
		name := compose[loc[2]:loc[3]]
		end := len(compose)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		out[name] = compose[loc[0]:end]
	}
	return out
}

// repoRootFromNotificationPkg は internal/notification から見たリポジトリルート。
func repoRootFromNotificationPkg(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("作業ディレクトリの取得に失敗: %v", err)
	}
	// .../server/internal/notification → .../
	root := filepath.Clean(filepath.Join(wd, "..", "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "docker-compose.yml")); err != nil {
		t.Skipf("compose ファイルが同梱されていないためスキップします: %v", err)
	}
	return root
}
