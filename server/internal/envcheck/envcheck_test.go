package envcheck

import (
	"strings"
	"testing"
)

// 2026-09-05 に検証EC2 で実際に起きた形をそのまま置く。
// `$` を含む 12 文字が、コンテナには 7 文字で届いた。
func TestTheRealCase(t *testing.T) {
	const env = "ADMIN_PASSWORD=aB3$xyzQ7mK9\n"
	fs, err := Check(strings.NewReader(env))
	if err != nil {
		t.Fatalf("Check が失敗: %v", err)
	}
	if len(fs) != 1 {
		t.Fatalf("指摘は 1 件のはず: %+v", fs)
	}
	if fs[0].Key != "ADMIN_PASSWORD" || fs[0].Severity != SeverityError {
		t.Errorf("秘密系のキーは error のはず: %+v", fs[0])
	}
	if !strings.Contains(fs[0].Reason, "$") {
		t.Errorf("理由に `$` が出ていない: %q", fs[0].Reason)
	}
	// **値そのものを出さないこと。** 診断出力・端末履歴・チケットに漏れる。
	for _, f := range fs {
		if strings.Contains(f.Reason+f.Hint, "aB3") {
			t.Errorf("Finding に値が混ざっている: %+v", f)
		}
	}
	if !HasError(fs) {
		t.Error("HasError が false")
	}
}

func TestCheck(t *testing.T) {
	cases := []struct {
		name     string
		env      string
		wantKeys []string // 指摘が出るべきキー
		wantErr  bool     // error 相当が含まれるか
	}{
		{"$ を含む秘密", "JWT_SECRET=ab$cd\n", []string{"JWT_SECRET"}, true},
		{"$$ は正しいエスケープなので指摘しない", "ADMIN_PASSWORD=ab$$cd\n", nil, false},
		{"$ を含む非秘密は warn", "SERVER_URL=http://a$b\n", []string{"SERVER_URL"}, false},
		{"# を含む", "ADMIN_PASSWORD=abc#def\n", []string{"ADMIN_PASSWORD"}, true},
		{"片側だけの引用符", "SMTP_FROM=\"Kizashi <a@b>\nSMTP_PASSWORD='abc\n",
			[]string{"SMTP_FROM", "SMTP_PASSWORD"}, true},
		{"両側の引用符は正常", "SMTP_FROM=\"Kizashi <a@b>\"\n", nil, false},
		{"前後の空白", "POSTGRES_PASSWORD= abc \n", []string{"POSTGRES_PASSWORD"}, true},
		{"コメント行は見ない", "#ADMIN_PASSWORD=ab$cd\n", nil, false},
		{"空行と = 無しの行", "\nJUST_A_LINE\n", nil, false},
		{"問題のない値", "ADMIN_PASSWORD=abcdefgh1234\nLOG_LEVEL=info\n", nil, false},

		// **綴りの揺れで素通りしないこと。** この repo は PASSWORD /
		// SMTP_PASSWORD / JWT_SECRET / API_KEY と揺れている。
		{"API_KEY も秘密扱い", "CLAUDE_API_KEY=a$b\n", []string{"CLAUDE_API_KEY"}, true},
		{"SMTP_PASS も秘密扱い", "SMTP_PASS=a$b\n", []string{"SMTP_PASS"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs, err := Check(strings.NewReader(tc.env))
			if err != nil {
				t.Fatalf("Check が失敗: %v", err)
			}
			var got []string
			for _, f := range fs {
				got = append(got, f.Key)
			}
			if len(got) != len(tc.wantKeys) {
				t.Fatalf("指摘のキーが違う: got=%v want=%v (%+v)", got, tc.wantKeys, fs)
			}
			for i := range got {
				if got[i] != tc.wantKeys[i] {
					t.Errorf("指摘のキーが違う: got=%v want=%v", got, tc.wantKeys)
				}
			}
			if HasError(fs) != tc.wantErr {
				t.Errorf("HasError=%v want=%v (%+v)", HasError(fs), tc.wantErr, fs)
			}
		})
	}
}

// 同梱の `.env.example` 自身が指摘ゼロであること。
//
// **例は運用者が写す。** 例が壊れていたら、壊れた値が本番に写る。
func TestShippedExampleIsClean(t *testing.T) {
	f, err := openRepoFile(t, ".env.example")
	if err != nil {
		t.Skipf(".env.example が同梱されていないためスキップします: %v", err)
	}
	defer func() { _ = f.Close() }()

	fs, err := Check(f)
	if err != nil {
		t.Fatalf("Check が失敗: %v", err)
	}
	for _, x := range fs {
		t.Errorf(".env.example:%d %s — %s", x.Line, x.Key, x.Reason)
	}
}
