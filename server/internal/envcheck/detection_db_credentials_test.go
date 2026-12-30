package envcheck

import (
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

// TestDetectionGetsNoOwnerCredentials fixes what the detection engine may hold
// for the database: its own login (edr_detect, migration 562), never the
// owner's.
//
// 2026-11-23 に検証 EC2 で実測した状態:
//
//   - detection の環境に PGPASSWORD（スーパーユーザ edr のパスワード）と edr の
//     DATABASE_URL があった。実際の接続は APP_DATABASE_URL（edr_app）で、所有者の
//     接続は 0 本 —— **使わないのに持たされていた**
//   - detection は端末から届いたイベントの中身（攻撃者が作れるデータ）を解析する。
//     そこが破られれば、スーパーユーザの資格情報で DB を丸ごと取れた
//
// いまは専用ロール edr_detect で繋ぎ、パスワードは api が detect_db ボリュームに
// 置いたファイルから読む（cmd/detection/dburl.go）。この検査は compose がそこから
// 戻らないことを固定する:
//
//   - 所有者の資格情報（PGPASSWORD / POSTGRES_PASSWORD / DATABASE_URL /
//     APP_DATABASE_URL）と、管理者を名乗れる秘密（JWT_SECRET / ADMIN_PASSWORD）を
//     値として持たない。env_file を使うなら、environment で空に上書きしていること
//     （env_file の中身はこのファイルから読めない）
//   - postgres の DSN は edr_detect のものだけで、パスワードを含まない
//   - DETECT_DATABASE_URL で edr_detect に繋ぐ
//   - detect_db は読み取りのみで載せる。書けるのは api だけ。ca_signer（署名口の
//     共有鍵）と CA の置き場は載せない
//
// detection-2 のような複製（YAML anchor で継承）も同じ規則で見る。
func TestDetectionGetsNoOwnerCredentials(t *testing.T) {
	root := ingestDBRepoRoot(t)
	// デモは端末が繋がらない使い捨ての構成で、DB のパスワードも公開のデモ値
	// （demo123）。ingestion も持たない。
	exempt := map[string]string{
		"deploy/docker-compose.demo.yml": "デモ構成（公開のデモ用パスワード・端末なし）",
	}
	owner := []string{"PGPASSWORD", "POSTGRES_PASSWORD", "DATABASE_URL", "APP_DATABASE_URL", "JWT_SECRET", "ADMIN_PASSWORD"}

	var checked int
	for _, f := range ingestDBComposeFiles(t, root) {
		rel, _ := filepath.Rel(root, f)
		rel = filepath.ToSlash(rel)
		if _, ok := exempt[rel]; ok {
			continue
		}
		c := ingestDBLoad(t, f)
		for name, det := range c.Services {
			if name != "detection" && !strings.HasPrefix(name, "detection-") {
				continue
			}
			// override 用のファイル（image だけを差し替えるもの）。
			if det.Environment == nil && len(det.envFileList()) == 0 && len(det.Volumes) == 0 {
				continue
			}
			checked++
			env := det.env()
			hasEnvFile := len(det.envFileList()) > 0

			for _, k := range owner {
				v, set := env[k]
				switch {
				case set && v != "":
					t.Errorf("%s: %s に %s が渡っている。detection は所有者の資格情報も管理者の秘密も要らない"+
						"（DB は edr_detect のパスワードをファイルで受け取る）", rel, name, k)
				case !set && hasEnvFile:
					t.Errorf("%s: %s は env_file %v を取り込むのに、%s を空で上書きしていない。env_file の中身は"+
						"このファイルから読めないので、所有者の資格情報が混ざっても分からない。"+
						"environment に `%s: \"\"` を書くこと", rel, name, det.envFileList(), k, k)
				}
			}
			for k, v := range env {
				if !strings.Contains(v, "postgres://") && !strings.Contains(v, "postgresql://") {
					continue
				}
				u, err := url.Parse(v)
				if err != nil || u.User == nil {
					t.Errorf("%s: %s の %s の DSN を読めない: %q", rel, name, k, v)
					continue
				}
				if u.User.Username() != "edr_detect" {
					t.Errorf("%s: %s の %s が %s で繋ぐ DSN になっている。detection が繋いでよいのは "+
						"edr_detect だけ（migration 562）", rel, name, k, u.User.Username())
				}
				if _, has := u.User.Password(); has {
					t.Errorf("%s: %s の %s にパスワードが入っている（api が置くファイルから読む）", rel, name, k)
				}
			}
			if env["DETECT_DATABASE_URL"] == "" {
				t.Errorf("%s: %s に DETECT_DATABASE_URL が無い。無いと detection は以前の広い権限の経路"+
					"（APP_DATABASE_URL / DATABASE_URL）に戻ろうとする", rel, name)
			}

			var mountsPw bool
			for _, m := range det.mounts() {
				switch m.source {
				case "detect_db":
					mountsPw = true
					if !m.readOnly {
						t.Errorf("%s: %s が detect_db を書き込み可で載せている（%s）。パスワードを書けるのは api だけ", rel, name, m.raw)
					}
				case "ca_signer", "certs_data":
					t.Errorf("%s: %s が %s を載せている。CA の鍵と署名口の共有鍵は detection に要らない", rel, name, m.source)
				}
			}
			if !mountsPw {
				t.Errorf("%s: %s が detect_db を載せていない。edr_detect のパスワードを受け取れない", rel, name)
			}
		}

		// detect_db を載せてよいのは api（書く）と detection（読む）だけ。
		for name, svc := range c.Services {
			if name == "api" || name == "detection" || strings.HasPrefix(name, "detection-") {
				continue
			}
			for _, m := range svc.mounts() {
				if m.source == "detect_db" {
					t.Errorf("%s: %s が detect_db を載せている。edr_detect のパスワードが入っている", rel, name)
				}
			}
		}
	}
	// 空振りの検出: root・deploy/prod・OSS overlay の 3 つは必ず見る。
	if checked < 2 {
		t.Fatalf("detection の定義を見た数が %d しかない（3 以上のはず）。走査が壊れている", checked)
	}
}
