package envcheck

// **TimescaleDB を起動する compose は、すべてテレメトリを止めていること。**
//
// TimescaleDB の既定は `timescaledb.telemetry_level = basic` で、
// **24 時間ごとに Timescale Inc.（米国）へ報告を送ろうとする。** 送るのは
// 顧客データではないが、`db_uuid` / `exported_db_uuid`（永続する識別子）・
// `data_volume`・`db_metadata`・`errors_by_sqlerrcode`・`functions_used`・
// `license`・`install_method` など、その導入を特定できるメタデータが入る
// （`get_telemetry_report()` の項目を実機で確認した）。
//
// **これは製品が約束していることと食い違う。**
// `docs/enterprise/データ居住要件.md` は「国内保管デフォルト、越境転送の
// 明示的オプトイン」を掲げ、国外の Subprocessor（OpenAI / Anthropic /
// VirusTotal）はいずれも「API キー設定時」のオプトインとして列挙されている。
// **Timescale Inc. はその一覧に無く、この報告だけが条件なしで動いていた。**
//
// 実測 (2026-11-09、検証EC2):
//
//	timescaledb.telemetry_level           basic
//	job 1 (policy_telemetry)              259 回実行 / 258 回失敗
//	last_successful_finish                -infinity   ← 一度も成功していない
//
// **この箱は egress が閉じているので送信されていない** —— 届かなかっただけで、
// 開いていれば送っていた。顧客環境で egress が開いていれば毎日送る。
//
// フロントは既に `NEXT_TELEMETRY_DISABLED=1`、デモの Grafana も
// `GF_ANALYTICS_REPORTING_ENABLED=false` にしてある。DB だけが残っていた。
//
// ★**「書いてあること」ではなく「走る compose」で見る。** 単独で起動する
// compose（root / demo / 公開版 overlay）は自分で指定していなければならない。
// 重ねて使うもの（prod）は `command` を書かない —— compose は `command` を
// 置き換えるので、書くと root 側の指定が丸ごと消える。

import (
	"errors"
	"github.com/edr-platform/server/internal/srcscan"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// telemetryOffGUC — postgres に渡す必要のある指定。
const telemetryOffGUC = "timescaledb.telemetry_level=off"

// timescaleComposes — TimescaleDB を起動する compose と、その扱い。
//
// **一覧を手で持つのではなく、下の走査が実物と突き合わせる。** ここに
// 無い compose が TimescaleDB を起動していれば落ちる（増えたときに気づく）。
// 逆にここにあって実物に無ければ落ちる（消えた項目が残ると、次に同じ名前で
// 足したときに素通りする）。
// true  = 単独で起動する。自分で telemetry を止めていること。
// false = 他の compose に重ねて使う。`command` を書かないこと（compose は
//
//	`command` を**置き換える**ので、書くと親側の指定が丸ごと消える）。
//
// ★**false にする前に、そのファイル自身の Usage と、それを呼ぶスクリプトを
// 読むこと。推測で分類しない。**
//
// 実測 2026-11-09: `deploy/docker-compose.prod.yml` を false と書いて
// 間違えた。**ルート直下に同名の `docker-compose.prod.yml` があり、
// そちらが重ね用**（api / detection / ingestion / frontend だけで postgres を
// 持たない）。検証EC2 の記録に `-f docker-compose.yml -f docker-compose.prod.yml`
// と出ていたのを見て、deploy/ の方だと取り違えた。実際には
// `deploy/docker-compose.prod.yml` は冒頭に
// `Usage (on-site build のみ): docker compose -f docker-compose.prod.yml up -d --build`
// と書かれた単独起動版で、`deploy/scripts/signup-deploy.sh` も
// `COMPOSE="docker compose -f deploy/docker-compose.prod.yml"` と 1 ファイルだけ
// 渡している。false のままだと**オンサイト本番構成だけ telemetry が有効なまま、
// この検査は緑**だった（Codex の指摘で気づいた）。
var timescaleComposes = map[string]bool{
	"docker-compose.yml":                                 true,
	"deploy/docker-compose.demo.yml":                     true,
	"deploy/docker-compose.prod.yml":                     true,
	"scripts/public-snapshot/overlay/docker-compose.yml": true,
}

func repoRootFromEnvcheck(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("作業ディレクトリの取得に失敗: %v", err)
	}
	// server/internal/envcheck → リポジトリ直下
	return filepath.Join(wd, "..", "..", "..")
}

// composesStartingTimescale — 実物を走査して、TimescaleDB の image を使う
// compose を集める。返すのはリポジトリ相対のパス。
func composesStartingTimescale(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return nil // 読めないものは飛ばす（走査の対象が無いだけ）
		}
		if fi.IsDir() {
			name := fi.Name()
			// 自分の作業ツリー・依存・生成物は見ない。
			if name == ".git" || name == "node_modules" || name == ".claude" ||
				name == "vendor" || name == "gen" {
				return filepath.SkipDir
			}
			return nil
		}
		base := fi.Name()
		if !strings.HasPrefix(base, "docker-compose") ||
			!(strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")) {
			return nil
		}
		// ★**注記を落としてから見る。** この検査の説明文そのものに
		// `timescaledb.telemetry_level=off` と書いてあるので、素のまま
		// 探すと「書いてある」と誤判定する（実測: prod.yml の注記で落ちた。
		// 同じ型は 2026-11-06 の P4-22 で 190 件見つかっている）。
		body, rerr := srcscan.ReadCode(p)
		if rerr != nil {
			return nil
		}
		if !strings.Contains(body, "timescale/timescaledb") {
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return nil
		}
		out[filepath.ToSlash(rel)] = body
		return nil
	})
	if err != nil {
		t.Fatalf("走査に失敗: %v", err)
	}
	return out
}

func TestEveryComposeThatStartsTimescaleDisablesItsTelemetry(t *testing.T) {
	root := repoRootFromEnvcheck(t)
	found := composesStartingTimescale(t, root)

	// ★**0 件を緑と読まない。** 走査が効いていない状態である。
	if len(found) == 0 {
		t.Fatal("TimescaleDB を起動する compose が 1 つも見つかりません。走査が効いていません")
	}

	for rel, body := range found {
		standalone, known := timescaleComposes[rel]
		if !known {
			t.Errorf("%s が TimescaleDB を起動していますが、この検査の一覧にありません。"+
				"単独で起動するなら %q を渡してください。重ねて使うなら "+
				"`command` を書かず（root の指定が消えます）、一覧に false で足してください",
				rel, telemetryOffGUC)
			continue
		}
		has := strings.Contains(body, telemetryOffGUC)
		if standalone && !has {
			t.Errorf("%s は単独で起動する compose ですが、%q を渡していません。"+
				"既定の basic は 24 時間ごとに Timescale Inc.（米国）へ報告を送ろうとします",
				rel, telemetryOffGUC)
		}
		if !standalone && has {
			t.Errorf("%s は重ねて使う compose です。`command` に %q を書くと "+
				"root 側の max_connections ごと置き換わります。書かずに root の指定を残してください",
				rel, telemetryOffGUC)
		}
	}

	// 一覧に残っていて実物に無いものを落とす（減ったときも気づく）。
	//
	// **公開版では一部が EXCLUDE.txt で外される。** この検査はそのまま
	// 公開版に入るので、外されたファイルを「一覧から消せ」と言うと、
	// 公開版のテストが無条件に落ちる（実測 2026-11-11: overlay の
	// compose がこれで落ちていた）。判定は compose_bind_test.go の
	// exportedTree と同じ。
	exported := exportedTree(t, root)
	for rel := range timescaleComposes {
		if _, ok := found[rel]; ok {
			continue
		}
		if exported {
			if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel))); errors.Is(err, fs.ErrNotExist) {
				continue // 公開版では EXCLUDE.txt が外している
			}
		}
		t.Errorf("一覧にある %s が TimescaleDB を起動していません。"+
			"消えたのなら一覧からも外してください（残すと、次に同じ名前で"+
			"足したときに素通りします）", rel)
	}
}

// 重ね用（false）として分類されているものが無いこと。
//
// ★**これは「今は 0 件」を固定する検査である。** 期待値を一覧から組まずに
// 0 と書いてあるのは、一覧を消す変更でも落ちるようにするため。
//
// false を足すときは、**そのファイル自身の Usage と、それを呼ぶスクリプトを
// 読んで**から足すこと。推測で分類すると、その構成だけ telemetry が有効な
// まま検査は緑になる（2026-11-09 に `deploy/docker-compose.prod.yml` で
// 実際にそうなった。上の注記を参照）。
func TestNoComposeIsClassifiedAsAnOverlayToday(t *testing.T) {
	var overlays []string
	for rel, standalone := range timescaleComposes {
		if !standalone {
			overlays = append(overlays, rel)
		}
	}
	if len(overlays) != 0 {
		sort.Strings(overlays)
		t.Errorf("重ね用として分類されているものがあります: %v / "+
			"足したのが意図的なら、そのファイルの Usage と呼び出し元を読んで"+
			"確かめたことを注記に書き、この検査の期待値も直してください。"+
			"**推測で false にすると、その構成だけ telemetry が有効なまま緑になります**",
			overlays)
	}
}

// 止める指定が「同じ行の中で」有効な形になっていること。
//
// `command` の配列は `-c` と値が別の要素になる。`"-c", "…=off"` の形で
// なければ postgres に届かない（実測: `"-c timescaledb…"` と 1 要素に
// まとめると `postgres: invalid argument` で起動しない）。
func TestTheTelemetryFlagIsPassedInAFormPostgresAccepts(t *testing.T) {
	root := repoRootFromEnvcheck(t)
	for rel, body := range composesStartingTimescale(t, root) {
		if !strings.Contains(body, telemetryOffGUC) {
			continue
		}
		if !strings.Contains(body, `"-c", "`+telemetryOffGUC+`"`) {
			t.Errorf("%s の指定が postgres に届く形になっていません。"+
				`command の配列で "-c" と "%s" を別の要素にしてください`,
				rel, telemetryOffGUC)
		}
	}
}
