package envcheck

// **単一ファイルの bind mount を、決めた一覧から増やさない。**（台帳 P4-25）
//
// Docker はファイルの bind mount を inode で結びつける。ホスト側のファイルが
// 置き換えられると（git checkout・sed -i・エディタの保存・書いて mv —— どれも
// 新しい inode になる）、**コンテナは古い実体を掴んだまま**になる。変えた側から
// は成功したように見え、コンテナを作り直すまで届かない。再読み込み（reload）
// でも直らない —— 読み直すのは古い実体だから。
//
// 実測（検証 EC2）:
//   - 2026-11-09 prometheus の警報ルールが 55 日間古いまま。critical の警報が
//     20 日間読み込まれていなかった（ルールはディレクトリ配布にした）
//   - 2026-11-12 prometheus.yml が同じ形でずれ、/-/reload では直らなかった（#1992）
//   - 2026-11-18 updater が 5 日間古い .env を見ていた（#1982 で自分で張り直す）
//
// ディレクトリの mount は中のファイルが置き換わっても追随する。だから設定は
// 専用のディレクトリに置いてディレクトリごと配る。
//
// ここは compose を全部開いて、ホスト側が**通常ファイル**の bind mount を数え、
// 下の一覧と突き合わせる。**増えたら落とす。減ったときも落とす**（一覧に残った
// 古い項目が、同じ名前で戻したときに素通りさせないため）。
//
// ★見えないもの: `./.env` と `certs/` の鍵・証明書は利用者の環境で作られる
// （git の外）ので、ここでは数えない（generatedInput）。updater の .env は #1982 が
// 自分で張り直す。検証 EC2 の caddy もリポジトリの
// 外で起動されている（台帳 P4-25 の 2026-11-18 の節）。稼働中のずれは
// scripts/bind-mount-drift.sh が毎時測る。

import (
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// singleFileMountAllowlist — 「compose/サービス/ホスト側のパス（repo 相対）」。
//
// **減らす方向にだけ動かすこと。** 足すなら、なぜディレクトリで配れないかを
// 書くこと。
var singleFileMountAllowlist = map[string]bool{
	// updater は compose を読んで他のサービスを入れ替える。compose はリポジトリの
	// 根に置くしかない。置き換えられたら自分で終了して張り直す（#1982）。
	"docker-compose.yml/updater/docker-compose.yml": true,

	// スクリプトはディレクトリ（./ → /scripts）で載せる（見直し B6 で 3 件減らした）。
	// ofelia は設定のファイル名を /etc/ofelia/config.ini と決め打ちで読む。
	"deploy/backup/docker-compose.backup.yml/backup-scheduler/deploy/backup/ofelia.ini": true,
	// 起動時に 1 回だけ読む種データ。置き換わっても効くのは次の初期化から。
	"deploy/docker-compose.demo.yml/postgres/deploy/demo/seed.sql": true,
}

// composeSingleFileMounts は compose 1 本の、ホスト側が通常ファイルの bind mount を返す。
// 返り値は「サービス/ホスト側のパス（repo 相対）」。
//
// 短い書式（"./a:/b:ro"）と長い書式（type: bind / source:）の両方を読む。
// 読めない項目は unreadable に入れる —— 黙って飛ばすと、その行は検査から消える。
func composeSingleFileMounts(root, rel string, b []byte) (out, unreadable []string, err error) {
	var doc struct {
		Services map[string]struct {
			Volumes []yaml.Node `yaml:"volumes"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, nil, err
	}
	base := path.Dir(rel)
	for svc, s := range doc.Services {
		for _, v := range s.Volumes {
			var src string
			switch v.Kind {
			case yaml.ScalarNode:
				src = strings.SplitN(v.Value, ":", 2)[0]
			case yaml.MappingNode:
				var long struct {
					Type   string `yaml:"type"`
					Source string `yaml:"source"`
				}
				if err := v.Decode(&long); err != nil {
					unreadable = append(unreadable, svc)
					continue
				}
				if long.Type != "bind" {
					continue
				}
				src = long.Source
			default:
				unreadable = append(unreadable, svc)
				continue
			}
			// 名前付きボリューム（先頭が . でも / でもない）とホストの絶対パスは見ない。
			// 後者はリポジトリの外で、置き換えるのはこのリポジトリではない。
			if !strings.HasPrefix(src, "./") && !strings.HasPrefix(src, "../") {
				continue
			}
			hostRel := path.Clean(path.Join(base, src))
			// 環境ごとに作られるファイル（git の外）は数えない。在るかどうかが
			// 手元の設定で変わるので、数えると同じコミットが木によって赤にも緑にもなる。
			if generatedInput(hostRel) {
				continue
			}
			fi, statErr := os.Stat(filepath.Join(root, filepath.FromSlash(hostRel)))
			if statErr != nil || !fi.Mode().IsRegular() {
				continue // 無い（実行時に作られる）かディレクトリ
			}
			out = append(out, svc+"/"+hostRel)
		}
	}
	sort.Strings(out)
	return out, unreadable, nil
}

// generatedInput は、利用者の環境で作られる（.gitignore 済みの）入力かを返す。
//
//   - .env             cp .env.example .env で作る。updater が読み書きする
//   - certs/…          deploy/docker-compose.prod.yml が載せる TLS の鍵と証明書（手で作る）
//
// これらも単一ファイルの mount で、置き換えると同じ形でずれる（証明書の
// 差し替えはまさに置き換えになる）。ただし在るかどうかが手元の設定で変わり、
// 静的には測れない。稼働中のずれは scripts/bind-mount-drift.sh が毎時測る。
func generatedInput(hostRel string) bool {
	return hostRel == ".env" || strings.HasPrefix(hostRel, "certs/")
}

func TestComposeDoesNotAddSingleFileBindMounts(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Clean(filepath.Join(wd, "..", "..", ".."))
	exported := exportedTree(t, root)

	got := map[string]bool{}
	files := composeFilesUnderRoot(t, root)
	if len(files) == 0 {
		t.Fatal("compose が 1 本も見つかりません。**列挙が壊れています**（0 件は緑ではない）")
	}
	for _, rel := range files {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) // #nosec G304 -- repo 内の compose
		if err != nil {
			t.Fatalf("%s を読めません: %v", rel, err)
		}
		mounts, unreadable, err := composeSingleFileMounts(root, rel, b)
		if err != nil {
			t.Errorf("%s を YAML として読めません: %v（読めないファイルは検査から消える）", rel, err)
			continue
		}
		for _, svc := range unreadable {
			t.Errorf("%s: %s の volumes に読めない項目があります。読み方を足してください", rel, svc)
		}
		for _, m := range mounts {
			got[rel+"/"+m] = true
		}
	}

	var added, gone []string
	for k := range got {
		if !singleFileMountAllowlist[k] {
			added = append(added, k)
		}
	}
	for k := range singleFileMountAllowlist {
		if got[k] {
			continue
		}
		// 公開版では EXCLUDE.txt が compose を外し、docker-compose.yml も overlay
		// （updater が居ない）に置き換わるので、「消えた」は本流でだけ見る。
		if exported {
			continue
		}
		gone = append(gone, k)
	}
	sort.Strings(added)
	sort.Strings(gone)
	for _, k := range added {
		t.Errorf("単一ファイルの bind mount が増えました: %s\n"+
			"    Docker はファイルを inode で結びつけるので、ホスト側が置き換わると"+
			"コンテナは古い実体を掴んだままになります（reload でも直りません）。\n"+
			"    専用のディレクトリに置いて、ディレクトリごと配ってください（台帳 P4-25）", k)
	}
	for _, k := range gone {
		t.Errorf("singleFileMountAllowlist の %s はもう在りません。一覧から消してください"+
			"（残すと、同じ形に戻したときに素通りします）", k)
	}
	t.Logf("単一ファイルの bind mount: %d 件（一覧 %d 件、compose %d 本）",
		len(got), len(singleFileMountAllowlist), len(files))
}

// 合成の compose で判定そのものを確かめる（実物の木がきれいなあいだは、
// 判定が壊れていても緑に見えるため）。
func TestSingleFileMountRuleFires(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "cfg"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "cfg", "a.conf"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	compose := []byte(`services:
  short:
    volumes:
      - ./cfg/a.conf:/etc/a.conf:ro
  long:
    volumes:
      - type: bind
        source: ./cfg/a.conf
        target: /etc/a.conf
  dir:
    volumes:
      - ./cfg:/etc/cfg:ro
  named:
    volumes:
      - data:/data
  absolute:
    volumes:
      - /srv/x:/x
  missing:
    volumes:
      - ./nope.conf:/etc/nope.conf
`)
	got, unreadable, err := composeSingleFileMounts(root, "docker-compose.yml", compose)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"long/cfg/a.conf", "short/cfg/a.conf"}
	if strings.Join(got, ",") != strings.Join(want, ",") || len(unreadable) != 0 {
		t.Fatalf("got %v (unreadable %v), want %v", got, unreadable, want)
	}

	// 環境ごとに作られるファイルは、手元に在っても数えない（在るかどうかで
	// 結果が変わらないこと）。
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("X=1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "certs"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "certs", "server.crt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, _, err = composeSingleFileMounts(root, "deploy/docker-compose.y.yml",
		[]byte("services:\n  s:\n    volumes:\n      - ../.env:/w/.env\n      - ../certs/server.crt:/tls/server.crt:ro\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("環境ごとに作られるファイルを数えている: %v", got)
	}

	// 下の階層の compose は、自分の場所から相対パスを解く。
	if err := os.MkdirAll(filepath.Join(root, "deploy"), 0o750); err != nil {
		t.Fatal(err)
	}
	got, _, err = composeSingleFileMounts(root, "deploy/docker-compose.x.yml",
		[]byte("services:\n  s:\n    volumes:\n      - ../cfg/a.conf:/etc/a.conf\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "s/cfg/a.conf" {
		t.Fatalf("相対パスの解決が違う: %v", got)
	}
}
