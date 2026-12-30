package envcheck

// **compose が 0.0.0.0 に出すポートを、決めた一覧から増やさない。**
//
// 0.0.0.0 に出したポートを守っているのはクラウドの SG 1 枚だけで、SG の
// ルールを 1 つ間違えればそのまま外から届く。検証 EC2 では api の 8080 の
// SG が 0.0.0.0/0 のまま残り、実際に外から届いていた（2026-09-28 に閉じた）。
// 2026-09-29 に検証 EC2 で測ったところ、外から使われていたのは
// Caddy の 80/443 と ingestion の 9091 だけだった:
//
//   - 8080 … Caddy と Prometheus は docker ネットワーク経由（kizashi-api:8080）。
//     ホストのポートを使うのは同じ箱の agent（10.0.4.192:8080）だけ
//   - 9090 … api はそもそも listen していない（コンテナ内の listen は 8080 だけ）
//   - 3000 / 3001 / 9093 … DNAT の新規接続カウンタが起動以来 0
//
// それ以外は 127.0.0.1 に限れば二重に守れる。ここで見るのは「0.0.0.0 に
// 出るもの」の一覧で、増えたら落ちる。**減ったときも落とす** —— 一覧に
// 実在しない項目が残ると、次に同じ名前で出したときに素通りするため。
//
// 書式の読み方: `${VAR:-既定}` は既定値で読む（.env が無い状態＝配った
// ままの挙動）。`API_BIND=0.0.0.0` を .env に書くのは利用者の判断で、
// compose の既定が 0.0.0.0 であることとは違う。

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// publicPortAllowlist — compose ごとに、0.0.0.0 に出してよい「サービス/ホスト側ポート」。
//
// **repo の compose を全部ここに並べること。** 並んでいないファイルがあると
// 検査は落ちる（下の composeFilesUnderRoot）。2026-11-11 まで、この検査は
// 表に並べた 2 本しか**開いていなかった** —— 残り 10 本のうち 5 本が
// 0.0.0.0 に出しており、**公開版（Kizashi）は postgres/5432 と NATS を
// 含む 10 口をそのまま配っていた**（本流が #1349 で 127.0.0.1 に限った
// 行が、overlay には入っていなかった）。表に無いものを飛ばす検査は、
// 増えたときに何も言わない。
var publicPortAllowlist = map[string][]string{
	// 端末が直接繋ぐ gRPC。ブラウザと REST は compose 外の Caddy（443）が受ける。
	"docker-compose.yml": {"ingestion/9091"},
	// 本番構成は nginx が 80/443 を受け、それ以外は ingestion だけ。
	"deploy/docker-compose.prod.yml": {"nginx/80", "nginx/443", "ingestion/9091"},
	// 公開版（Kizashi）に配る compose。本流と同じ形に揃えた（2026-11-11）。
	"scripts/public-snapshot/overlay/docker-compose.yml": {"ingestion/9091"},
	// Wazuh のエージェントが直接繋ぐ 2 口だけ。管理 API（55000）・
	// インデクサ（9200）・ダッシュボード（5601）は 127.0.0.1 に限った
	// （2026-11-11。それまで 3 つとも 0.0.0.0 に出ていた）。
	"wazuh/docker-compose.wazuh.yml": {"wazuh-manager/1514", "wazuh-manager/1515"},
	// 2026-11-12 に 127.0.0.1 へ寄せた（`${DEMO_BIND:-127.0.0.1}` /
	// `${MONITORING_BIND:-127.0.0.1}`）。本流が #1349 で閉じたのに
	// 取り残されていた 2 本 —— この検査が表の 2 本しか開いていなかったため。
	// **実測 (2026-11-12, 検証EC2): 動いている監視の 3 つは compose project が
	// app と同じで束縛は 127.0.0.1。monitoring.yml は使われていなかった。**
	"deploy/docker-compose.demo.yml":       {},
	"deploy/docker-compose.monitoring.yml": {},
	// ホストへの公開なし。
	"deploy/backup/docker-compose.backup.yml": {},
	"deploy/ci-runner/compose.yml":            {},
	"docker-compose.darkweb.yml":              {},
	"docker-compose.dev.yml":                  {},
	"docker-compose.prod.yml":                 {},
}

// ── 公開版（Kizashi）では本数が違う ─────────────────────────────────
//
// `make-snapshot.sh` は `EXCLUDE.txt` に従って `scripts/public-snapshot/`・
// `wazuh/`・`docker-compose.prod.yml` を外し、**この検査はそのまま公開版に
// 入る**。だから本数と表の両方が公開版を知っていないと、公開版のテストが
// 無条件に落ちる（実測 2026-11-11: 公開版の compose は 9 本、mappings 25 件）。
//
// 公開版の `docker-compose.yml` は overlay の中身に置き換わるので、
// 表の `docker-compose.yml` の行はそちらにも当たる（公開口は ingestion だけ）。
const (
	composeFileFloor          = 10 // 実測 2026-11-11: 本流 12 本
	composeFileFloorExported  = 7  // 実測 2026-11-11: 公開版 9 本
	totalMappingFloor         = 30 // 実測 2026-11-11: 本流 41 件
	totalMappingFloorExported = 18 // 実測 2026-11-11: 公開版 25 件
)

// exportedTree — このツリーが公開版（make-snapshot.sh の出力）か。
//
// **判定が黙って倒れないようにする。** 公開版だと誤認すると下限が緩み、
// 表に無いファイルの検出も止まる。`scripts/public-snapshot/` が在るのに
// `EXCLUDE.txt` だけ無いのは、どちらでもない壊れた状態なので落とす。
func exportedTree(t *testing.T, root string) bool {
	t.Helper()
	dir := filepath.Join(root, "scripts", "public-snapshot")
	_, dirErr := os.Stat(dir)
	_, exErr := os.Stat(filepath.Join(dir, "EXCLUDE.txt"))
	switch {
	case exErr == nil:
		return false // 本流
	case dirErr != nil:
		return true // 公開版（ディレクトリごと外されている）
	default:
		t.Fatalf("%s は在るのに EXCLUDE.txt がありません。"+
			"**公開版かどうかを判定できません** —— この状態で続けると、"+
			"下限と表の欠落がどちらも黙って緩みます", dir)
		return false
	}
}

var composeSkipDir = map[string]bool{
	".git": true, "node_modules": true, ".claude": true,
	"vendor": true, "dist": true, ".next": true,
}

// composeFilesUnderRoot は repo の compose を列挙する。
//
// **一覧を手で書かない。** 手で書いた一覧は、新しいファイルが足された
// ことを知らない —— それがこの検査が 2 本しか見ていなかった理由である。
func composeFilesUnderRoot(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if composeSkipDir[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		name := d.Name()
		ext := filepath.Ext(name)
		if ext != ".yml" && ext != ".yaml" {
			return nil
		}
		if !strings.Contains(name, "compose") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatalf("compose の列挙に失敗: %v", err)
	}
	sort.Strings(out)
	return out
}

func TestComposePublishesOnlyTheAllowedPortsOnAllInterfaces(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("作業ディレクトリの取得に失敗: %v", err)
	}
	root := filepath.Clean(filepath.Join(wd, "..", "..", ".."))

	// **走査範囲そのものを検査する。** 表に無いファイルは「問題なし」では
	// なく「見ていない」。足した人に、公開口を宣言させる。
	exported := exportedTree(t, root)
	found := composeFilesUnderRoot(t, root)
	fileFloor := composeFileFloor
	if exported {
		fileFloor = composeFileFloorExported
	}
	if len(found) < fileFloor {
		t.Fatalf("compose が %d 本しか見つかりません（下限 %d、実測 2026-11-11 時点で"+
			" 本流 12 本・公開版 9 本。exported=%v）。**列挙が壊れています** ——"+
			" この状態では新しい公開口を検出できません", len(found), fileFloor, exported)
	}
	seen := map[string]bool{}
	for _, rel := range found {
		seen[rel] = true
		if _, ok := publicPortAllowlist[rel]; !ok {
			t.Errorf("%s が publicPortAllowlist にありません。"+
				"**この検査は表にあるファイルしか開かないので、載せるまで"+
				"このファイルの公開口は誰も見ていません**。0.0.0.0 に出す"+
				"ものを（無ければ空で）宣言してください", rel)
		}
	}
	for rel := range publicPortAllowlist {
		if !seen[rel] && !exported {
			// 公開版では EXCLUDE.txt が 3 本を外すので、ここは見ない
			// （本流では「消したのに表に残っている」を捕まえる）。
			t.Errorf("publicPortAllowlist の %s は repo にもう在りません。"+
				"表から消してください —— 残すと、同じ名前で作り直したときに"+
				"古い許可がそのまま効きます", rel)
		}
	}

	totalMappings := 0
	for rel, allowed := range publicPortAllowlist {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if errors.Is(err, fs.ErrNotExist) && exported {
			continue // 公開版では EXCLUDE.txt が外している
		}
		if err != nil {
			t.Fatalf("%s を読めません: %v", rel, err)
		}
		mappings, unreadable := composePortMappings(string(b))
		for _, u := range unreadable {
			t.Errorf("%s: ports の書式を読めません: %q。"+
				"読めないものを飛ばすと、その行は検査から消えます。"+
				"短い書式（\"IP:ホスト:コンテナ\"）で書くか、この検査に読み方を足してください", rel, u)
		}
		totalMappings += len(mappings)
		// **負の対照（ファイル単位）。** 走査が壊れて 0 件になると、差分も
		// 0 件で緑になる。`ports:` を持つのに 1 件も読めないのは壊れている。
		if strings.Contains(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n    ports:") &&
			len(mappings) == 0 {
			t.Errorf("%s は `ports:` を持つのに 1 件も読めていません。"+
				"**走査が壊れています**", rel)
		}

		got := map[string]bool{}
		for _, m := range mappings {
			if m.public() {
				got[m.service+"/"+m.hostPort] = true
			}
		}
		want := map[string]bool{}
		for _, a := range allowed {
			want[a] = true
		}

		for _, k := range sortedKeys(got) {
			if !want[k] {
				t.Errorf("%s: %s が 0.0.0.0 に出ています。守りが SG 1 枚になります"+
					"（検証 EC2 の 8080 はこれで外から届いていた）。"+
					"外から要らないなら \"127.0.0.1:ホスト:コンテナ\" に、切り替えが要るなら "+
					"\"${X_BIND:-127.0.0.1}:...\" にしてください。"+
					"本当に外に出すなら publicPortAllowlist に理由と一緒に足すこと", rel, k)
			}
		}
		for _, k := range sortedKeys(want) {
			if !got[k] {
				t.Errorf("%s: publicPortAllowlist の %s は、もう 0.0.0.0 に出ていません。"+
					"一覧から消してください —— 残すと次に同じ名前で出したとき素通りします", rel, k)
			}
		}
	}

	// **全体の負の対照。** ファイル単位の検査は、読み方が壊れて全ファイルで
	// 0 件になると全部緑になる（`ports:` の見つけ方も同じ壊れ方をしうる）。
	mappingFloor := totalMappingFloor
	if exported {
		mappingFloor = totalMappingFloorExported
	}
	if totalMappings < mappingFloor {
		t.Fatalf("全 compose から ports を %d 件しか読めていません（下限 %d、"+
			"実測 本流 41 件・公開版 25 件。exported=%v）。**読み方が壊れています** ——"+
			" この状態ではどの公開口も検出できません", totalMappings, mappingFloor, exported)
	}
}

// **検査が実際に鳴ること。** 読み方が壊れても上の検査は「全部 127.0.0.1」
// と読んで緑を返しうるので、既知の形で鳴るのを確かめる。
func TestTheBindRuleFires(t *testing.T) {
	const compose = `services:
  api:
    image: x
    ports:
      - "${API_BIND:-127.0.0.1}:${API_PORT:-8080}:8080"
      - "${GRPC_PORT:-9090}:9090"
  frontend:
    ports:
      - "127.0.0.1:3000:3000"
      - "0.0.0.0:3002:3000"  # 明示の全開
      - 8083
  ingestion:
    ports:
      - "${INGESTION_BIND:-0.0.0.0}:9091:9091/tcp"
      - target: 9091
volumes:
  data:
networks:
  internal:
    internal: true
`
	mappings, unreadable := composePortMappings(compose)
	var public []string
	for _, m := range mappings {
		if m.public() {
			public = append(public, m.service+"/"+m.hostPort)
		}
	}
	sort.Strings(public)
	want := []string{"api/9090", "frontend/3002", "frontend/8083", "ingestion/9091"}
	if strings.Join(public, ",") != strings.Join(want, ",") {
		t.Fatalf("0.0.0.0 に出るもの: got %v, want %v", public, want)
	}
	if len(unreadable) != 1 || !strings.Contains(unreadable[0], "target: 9091") {
		t.Fatalf("長い書式は「読めない」として返すこと: got %v", unreadable)
	}
}

type portMapping struct {
	service  string
	hostIP   string
	hostPort string
}

// public は全インタフェースに出るかどうか。IP を書かない短い書式は 0.0.0.0（と ::）。
func (m portMapping) public() bool {
	switch m.hostIP {
	case "", "0.0.0.0", "::", "[::]":
		return true
	}
	return false
}

var (
	composeTopKeyRe  = regexp.MustCompile(`^[a-z]`)
	composeServiceRe = regexp.MustCompile(`^  ([a-z0-9_-]+):(?:[ \t].*)?$`)
	composeVarRe     = regexp.MustCompile(`\$\{[A-Z][A-Z0-9_]*(?::?-([^}]*))?\}`)
)

// composePortMappings は services: の各サービスの ports: を読む。
// 読めなかった行（長い書式など）は unreadable に返す —— 黙って飛ばさない。
func composePortMappings(compose string) (out []portMapping, unreadable []string) {
	inServices := false
	service := ""
	inPorts := false
	for ln := range strings.SplitSeq(strings.ReplaceAll(compose, "\r\n", "\n"), "\n") {
		if composeTopKeyRe.MatchString(ln) {
			inServices = strings.HasPrefix(ln, "services:")
			service, inPorts = "", false
			continue
		}
		if !inServices {
			continue
		}
		if m := composeServiceRe.FindStringSubmatch(ln); m != nil {
			service, inPorts = m[1], false
			continue
		}
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		indent := len(ln) - len(strings.TrimLeft(ln, " "))
		if indent == 4 {
			inPorts = t == "ports:"
			continue
		}
		if !inPorts || service == "" {
			continue
		}
		item, ok := strings.CutPrefix(t, "- ")
		if !ok {
			// 長い書式の続き（`  published: ...`）。先頭の `- target:` で既に報告済み。
			continue
		}
		if i := strings.Index(item, " #"); i >= 0 {
			item = item[:i]
		}
		item = strings.Trim(strings.TrimSpace(item), `"'`)
		if strings.Contains(item, ": ") || strings.HasSuffix(item, ":") {
			unreadable = append(unreadable, service+": "+item)
			continue
		}
		// ${VAR:-既定} は既定で読む（未設定＝配ったままの挙動）。
		item = composeVarRe.ReplaceAllString(item, "$1")
		item, _, _ = strings.Cut(item, "/") // 9091/tcp
		parts := strings.Split(item, ":")
		var m portMapping
		m.service = service
		switch len(parts) {
		case 1: // "8083" … ホスト側はランダムなポートで 0.0.0.0 に出る
			m.hostPort = parts[0]
		case 2:
			m.hostPort = parts[0]
		case 3:
			m.hostIP, m.hostPort = parts[0], parts[1]
		default:
			unreadable = append(unreadable, service+": "+item)
			continue
		}
		out = append(out, m)
	}
	return out, unreadable
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
