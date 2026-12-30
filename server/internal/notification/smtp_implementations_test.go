package notification

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// smtpSenders — SMTP 送信を自前で組んでいる file の台帳。
//
// **2026-09-07 に走査して数えた実測値です。** 1 file（09-06 は 9。7 → 4 → 3 → 2 → 1 と減らした）。
//
// **寄せ終わった。** ここから先この検査が守るのは「2 つ目を生やさないこと」。
// 新しく SMTP を組む前に smtpx.Send / SendText / SendHTML を見ること。
//
// ★09-06 に「緩和 2 つを持つのは notification/email.go だけ」と書いたのは
// **誤り**だった。`internal/api/handlers/settings_handler.go` も両方持っていた
// （InsecureSkipVerify と平文フォールバック）。grep の対象に
// `internal/api/handlers/` を含めていなかったせい。**対象を絞った走査の結果を
// 「全部」と読まないこと。**
//
// この repo には「メールを送る実装」が 9 つあり、**振る舞いが揃っていません**:
//
//	internal/notification/email.go     STARTTLS 失敗時に平文で張り直す。
//	                                   Gmail アプリパスワードの空白を落とす。
//	                                   実配信で実証済みの唯一の経路。
//	それ以外の 8 つ                     いずれも持っていない。
//
// 揃っていないことが実害になった例（いずれも 2026-09-05）:
//
//   - テスト送信が `smtp.SendMail` 直呼びの別実装で、Gmail アプリパスワードの
//     空白を落とさなかった（#1003 で notification 側へ寄せた）
//   - SOC デイリーブリーフィングは 3 つ目の実装。有効化したが、STARTTLS の
//     フォールバックも空白の正規化も持たない
//
// **9 を減らす作業はこの台帳とは別**です。HTML とテキスト、TLS の扱い、認証の
// 有無がそれぞれ違い、どれも本番経路なので、1 つずつ実測しながら移すしかない。
// ここで止めているのは **10 個目が生えること**だけです。
//
// 両方向のラチェットです。減らしたらこの一覧も削ってください
// （消したのに一覧に残っていると、次に見た人が「まだ 9 ある」と読みます）。
// 2026-09-07: 9 → 7。scheduler の 3 file を internal/smtpx へ寄せ、
// smtpx 自身が 1 つ増えた（差引 -2）。**寄せ先はここではなく葉パッケージ**
// —— notification は store や nats に依存する高い層で、email や notify から
// 参照させると循環する。
var smtpSenders = []string{
	"internal/smtpx/smtpx.go",
}

// TestSMTPImplementationsDoNotGrow は SMTP 送信の実装が増えていないかを見る。
//
// 判定は台帳との**差分**で出します。「9 以下」だけを見ると、1 つ消して 1 つ
// 生えた入れ替わりが素通りします —— それはこの検査が防ごうとしている形と
// 同じです。
func TestSMTPImplementationsDoNotGrow(t *testing.T) {
	root := repoRootFromNotificationPkg(t)
	serverDir := filepath.Join(root, "server")

	found := map[string]bool{}
	scanned := 0
	err := filepath.Walk(filepath.Join(serverDir, "internal"), func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		scanned++
		src, err := srcscan.ReadCode(path)
		if err != nil {
			return err
		}
		// `net/smtp` を自前で叩いている file を数えます。**送信の入口だけを
		// 見ては駄目です** —— `smtp.NewClient` で自前に組む形も実装 1 つです。
		if !strings.Contains(src, "smtp.SendMail(") &&
			!strings.Contains(src, "smtp.PlainAuth(") &&
			!strings.Contains(src, "smtp.NewClient(") {
			return nil
		}
		rel, relErr := filepath.Rel(serverDir, path)
		if relErr != nil {
			return relErr
		}
		// **区切りは `/` に正規化する。** Windows だけ別の答えを出す形は、
		// この repo で何度も作っています（CI は Linux なので永久に緑になる）。
		found[filepath.ToSlash(rel)] = true
		return nil
	})
	if err != nil {
		t.Fatalf("走査に失敗: %v", err)
	}

	// **「違反 0 件」と「何も読んでいない」は同じ形をしている。**
	if scanned < 200 {
		t.Fatalf("走査できた go file が %d 件しかない。走査が壊れている疑い", scanned)
	}

	known := map[string]bool{}
	for _, f := range smtpSenders {
		known[f] = true
	}

	var added, removed []string
	for f := range found {
		if !known[f] {
			added = append(added, f)
		}
	}
	for f := range known {
		if !found[f] {
			removed = append(removed, f)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)

	for _, f := range added {
		t.Errorf("SMTP 送信の実装が増えています: %s\n"+
			"  この repo には既に %d 個あり、振る舞いが揃っていません"+
			"（STARTTLS のフォールバックと Gmail アプリパスワードの空白正規化を"+
			"持つのは internal/notification/email.go だけ）。\n"+
			"  新しく組むのではなく notification.SendHTMLMail / SendTextMail を"+
			"使ってください。どうしても必要なら、この台帳に足す理由を添えてください。",
			f, len(smtpSenders))
	}
	for _, f := range removed {
		t.Errorf("台帳にあるが実物が無い: %s\n"+
			"  寄せ終わったなら smtpSenders からこの行を削ってください"+
			"（残っていると、次に見た人が「まだ %d ある」と読みます）。",
			f, len(smtpSenders))
	}
}
