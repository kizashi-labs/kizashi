package mailhdr

import (
	"net/mail"
	"testing"
)

// 検証 EC2 に実際に入っていた値。2026-09-17〜09-23 の 7 日間、日次
// ダイジェストがこれで配送に失敗し続けた。
const ec2SMTPFrom = "Kizashi <soc@example.com>"

// TestAddress_StripsDisplayName は実害の出た値そのもので確かめる。
//
// 作り物の値だけで通してしまうと、**実際に壊れた形が検査に入らない**。
func TestAddress_StripsDisplayName(t *testing.T) {
	cases := []struct {
		in, want, why string
	}{
		{ec2SMTPFrom, "soc@example.com",
			"検証 EC2 の実値。これが MAIL FROM に裸で渡り 555 になった"},
		{"a@b.example", "a@b.example", "既に裸なら変えない"},
		{"  a@b.example  ", "a@b.example", "前後の空白は落とす"},
		{"日本語表示名 <a@b.example>", "a@b.example", "非 ASCII の表示名"},
		{"<a@b.example>", "a@b.example", "山括弧だけ"},
		{"", "", "未設定はそのまま空"},
	}
	for _, c := range cases {
		if got := Address(c.in); got != c.want {
			t.Errorf("Address(%q) = %q, want %q — %s", c.in, got, c.want, c.why)
		}
	}
}

// TestAddress_KeepsUnparseableInput は解釈できない値を**空にしない**こと。
//
// SMTP の MAIL FROM は空アドレスを「null sender」として正当に受理する。
// 解釈失敗を空文字に丸めると、**設定ミスが配送成功に化けて**、バウンス
// だけが届く状態になる。そのまま渡せば 555 で落ち、理由がログに残る。
func TestAddress_KeepsUnparseableInput(t *testing.T) {
	for _, in := range []string{"これはアドレスではない", "a@b <c@d> e"} {
		if got := Address(in); got == "" {
			t.Errorf("Address(%q) が空になった。設定ミスが null sender に化ける", in)
		}
	}
}

// TestFrom_DoesNotNest は 2 つ目の壊れ方を止める。
//
// `fmt.Sprintf("From: EDR Platform <%s>", from)` に表示名つきの値を入れると
//
//	From: EDR Platform <Kizashi <soc@example.com>>
//
// になる。MAIL FROM が先に落ちていたので**表に出ていなかった**壊れ方で、
// エンベロープだけ直すと「届くが From が壊れている」に化ける。
// 文字列一致では見ない。`mail.Address.String()` は表示名を引用符で囲み
// （`"Kizashi" <a@b>`）、それは RFC 5322 として正しい形。**書式の揺れで
// 落ちる検査にすると、直した側が検査に合わせて書式を崩す**。再解析して
// 意味で比べる。
func TestFrom_DoesNotNest(t *testing.T) {
	got := From("EDR Platform", ec2SMTPFrom)

	// 入れ子の形そのものを弾く。`<` が 2 つ出たら包み直している。
	if n := countByte(got, '<'); n > 1 {
		t.Fatalf("From() = %q に '<' が %d 個。アドレスを二重に包んでいる", got, n)
	}
	a, err := mail.ParseAddress(got)
	if err != nil {
		t.Fatalf("From() = %q が From ヘッダとして解釈できない: %v", got, err)
	}
	if a.Address != "soc@example.com" {
		t.Errorf("アドレス部 = %q", a.Address)
	}
	if a.Name != "Kizashi" {
		t.Errorf("表示名 = %q, want %q（設定側の表示名を優先する）", a.Name, "Kizashi")
	}
}

// TestFrom_UsesDefaultNameWhenBare は裸のアドレスに既定の表示名が付くこと。
func TestFrom_UsesDefaultNameWhenBare(t *testing.T) {
	if got, want := From("EDR Platform", "a@b.example"), (&mail.Address{Name: "EDR Platform", Address: "a@b.example"}).String(); got != want {
		t.Errorf("From() = %q, want %q", got, want)
	}
	if got, want := From("", "a@b.example"), "a@b.example"; got != want {
		t.Errorf("表示名が無いときは裸のまま: From() = %q, want %q", got, want)
	}
}

// TestDisplay は表示名の取り出し。
func TestDisplay(t *testing.T) {
	if got, want := Display(ec2SMTPFrom), "Kizashi"; got != want {
		t.Errorf("Display() = %q, want %q", got, want)
	}
	if got := Display("a@b.example"); got != "" {
		t.Errorf("表示名が無ければ空: Display() = %q", got)
	}
}

// TestAddressAndFrom_StripHeaderInjection は Sanitize を通していること。
//
// ここを通さないと、`SMTP_FROM` にヘッダインジェクションを書ける経路が
// 1 つ増える（env は運用者が書く値だが、**入力側の検証に頼らない**のが
// このパッケージの前提）。
func TestAddressAndFrom_StripHeaderInjection(t *testing.T) {
	bad := "a@b.example\r\nBcc: attacker@example.com"
	for name, got := range map[string]string{
		"Address": Address(bad),
		"From":    From("EDR Platform", bad),
		"Display": Display(bad),
	} {
		if containsAny(got, "\r\n\x00") {
			t.Errorf("%s(%q) = %q に CR/LF が残っている", name, bad, got)
		}
	}
}

func countByte(s string, b byte) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			n++
		}
	}
	return n
}

func containsAny(s, chars string) bool {
	for i := 0; i < len(s); i++ {
		for j := 0; j < len(chars); j++ {
			if s[i] == chars[j] {
				return true
			}
		}
	}
	return false
}
