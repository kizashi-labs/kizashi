package envcheck

// **NATS の資格は英字で始める。**
//
// nats-server は設定の `$VAR` を展開するとき、値を設定の字句として読み直す。
// 設定の数値は `1k`・`1E` のような単位の接尾辞を持てるので、`openssl rand -hex 32`
// の値が `55e9…` のように「数字の並び → e」で始まると数値として読まれ、
// 解析が落ちて nats-server が起動しない。
//
// 2026-12-21、検証 EC2 で NATS の 3 台が再起動を繰り返し、ingestion・detection が
// 約 10 分止まった（`variable reference for 'NATS_DETECTION_PASSWORD' … could
// not be parsed: … got '5' instead.`）。手元の nats:2.10-alpine（v2.10.29）で
// `openssl rand -hex 32` の値 600 個を測ると 55 個（9.2%）が落ち、先頭に `n` を
// 付けると 600 個とも通った（docs/ops/NATSの認証の移行手順.md §5.1）。
//
// この検査は次を固定する:
//
//   - 資格を作る手順（server-setup.sh と手順書 §4.1）の `$(openssl rand -hex N)` は、
//     英字の接頭辞を付けた形で値になる
//   - NATS の設定は `$NATS_…` を引用符で囲まない。囲むと展開されず、
//     パスワードが `$NATS_…` という文字列そのものになる（起動は通るので気づけない）

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// natsNumberLike は、nats-server 2.10 が `$VAR` の値を文字列でなく数値として
// 読む形（2026-12-21 に v2.10.29 で測った規則）。数字だけ、または
// 「数字の並び → e/E → b/B が 0 個以上 → 数字か終わり」で始まる値。
// 600 個の乱数の hex で nats-server の判定と全数一致した。
var natsNumberLike = regexp.MustCompile(`^(?:[0-9]+$|[0-9]+[eE][bB]*(?:[0-9]|$))`)

// natsSecretGenerator は、値として `$(openssl rand -hex N)` を置く箇所。
// 1 つ目の捕獲は `=` の直後から `$(` の手前まで（接頭辞）。
var natsSecretGenerator = regexp.MustCompile(`=([^\s"'$=]*)\$\(openssl rand -hex [0-9]+\)`)

func TestNATSSecretsStartWithALetter(t *testing.T) {
	t.Skip("公開版は秘密を作る手順（server-setup.sh）を同梱しない")
	root := repoRoot(t)

	// 規則そのものが、実測した値を言い当てること（2026-12-21、v2.10.29 で -t）。
	for v, wantNG := range map[string]bool{
		"5e3":              true, // got '3'
		"55e9":             true,
		"0e1":              true,
		"5E3":              true,
		"5eb3":             true,
		"9485ebb9939b52eb": true,  // 600 個の測定で、最初の規則（b を 1 個まで）が外した値
		"5e":               true,  // int64
		"1234567890123456": true,  // int64
		"5c61cf3de4f3493f": false, // 数字始まりでも通る
		"5ea":              false,
		"5ebc":             false,
		"5c5e3":            false,
		"e5abc":            false,
		"n5e3abc":          false,
	} {
		if got := natsNumberLike.MatchString(v); got != wantNG {
			t.Errorf("natsNumberLike(%q) = %v, 実測は %v", v, got, wantNG)
		}
	}

	// 資格を作る手順。増えたらここに足す。want は `$(openssl rand -hex` の箇所の数
	// （0 件で素通りしないための下限）。
	for _, src := range []struct {
		path string
		want int
	}{
		{"deploy/scripts/server-setup.sh", 4},
		{"docs/ops/NATSの認証の移行手順.md", 1},
	} {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(src.path))) // #nosec G304 -- リポジトリ内の固定パス
		if err != nil {
			t.Fatal(err)
		}
		got := 0
		// 注記を落とし、元の行番号を添えて読む（注記に同じ形があっても満たされない）。
		for _, cl := range srcscan.CodeLinesOf(src.path, data) {
			line := cl.Text
			if !strings.Contains(line, "$(openssl rand -hex") {
				continue
			}
			// 手順書は字下げしたコードの行だけを見る（本文の説明は手順ではない）。
			if strings.HasSuffix(src.path, ".md") && !strings.HasPrefix(line, "\t") && !strings.HasPrefix(line, "    ") {
				continue
			}
			m := natsSecretGenerator.FindStringSubmatch(line)
			if m == nil {
				t.Errorf("%s:%d: `$(openssl rand -hex …)` を値として置く形が読めない: %s", src.path, cl.No, strings.TrimSpace(line))
				continue
			}
			got++
			prefix := m[1]
			// 接頭辞が英字で始まれば、乱数がどの値でも文字列として読まれる。
			// 最悪の乱数（数字始まりで e が続く）を付けて確かめる。
			if prefix == "" || !isASCIILetter(prefix[0]) || natsNumberLike.MatchString(prefix+"5e3") {
				t.Errorf("%s:%d: NATS の資格の先頭が英字でない（%q）。`5e3…` のような値で nats-server が起動しない。"+
					"`n$(openssl rand -hex 32)` の形にすること: %s", src.path, cl.No, prefix, strings.TrimSpace(line))
			}
		}
		if got < src.want {
			t.Errorf("%s: 資格を作る `$(openssl rand -hex …)` が %d 件（%d 件以上のはず）。作り方を変えたならこの検査も直すこと", src.path, got, src.want)
		}
	}

	// 負の対照: 接頭辞の無い形を拾えること。
	if m := natsSecretGenerator.FindStringSubmatch(`NATS_API_PASSWORD=$(openssl rand -hex 32)`); m == nil || m[1] != "" {
		t.Fatalf("natsSecretGenerator が接頭辞なしの形を読めない: %v", m)
	}
	if m := natsSecretGenerator.FindStringSubmatch(`echo "$k=n$(openssl rand -hex 32)"`); m == nil || m[1] != "n" {
		t.Fatalf("natsSecretGenerator が手順書の形を読めない: %v", m)
	}

	// 設定は `$NATS_…` を引用符で囲まない（囲むと展開されず、文字列そのものになる）。
	quoted := regexp.MustCompile(`["']\$NATS_`)
	for _, f := range []string{"auth.conf", "nats.conf"} {
		code, err := srcscan.ReadCodeOf(filepath.Join(root, "deploy", "nats", f))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(code, "$NATS_") {
			t.Errorf("deploy/nats/%s が $NATS_… を読んでいない（検査の前提が崩れた）", f)
		}
		if loc := quoted.FindStringIndex(code); loc != nil {
			t.Errorf("deploy/nats/%s が $NATS_… を引用符で囲んでいる。nats-server は引用符の中の変数を展開せず、"+
				"パスワードが変数名の文字列そのものになる", f)
		}
	}
}

func isASCIILetter(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }
