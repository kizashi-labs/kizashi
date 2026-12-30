package email

import "testing"

var briefingEnvKeys = []string{
	"BRIEFING_SMTP_HOST", "BRIEFING_SMTP_PORT", "BRIEFING_SMTP_USER", "BRIEFING_SMTP_PASS",
	"BRIEFING_EMAIL_FROM", "BRIEFING_EMAIL_TO",
	"SMTP_HOST", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_USER", "SMTP_PASS", "SMTP_FROM",
}

func TestBriefingSMTPFromEnv(t *testing.T) {
	common := map[string]string{
		"SMTP_HOST": "common.example.com", "SMTP_PORT": "465",
		"SMTP_USERNAME": "common-user", "SMTP_PASSWORD": "test-common", "SMTP_FROM": "EDR <common@example.com>",
	}
	cases := []struct {
		name  string
		extra map[string]string
		want  BriefingSMTP
	}{
		{
			name:  "専用の設定が空なら共通の組を使う",
			extra: nil,
			want:  BriefingSMTP{"common.example.com", "465", "common-user", "test-common", "EDR <common@example.com>"},
		},
		{
			// compose は未設定でも 587 を渡す。それで専用の組と見なさない。
			name:  "ポートとパスワードだけ残っていても共通の組を使う",
			extra: map[string]string{"BRIEFING_SMTP_PORT": "587", "BRIEFING_SMTP_PASS": "test-stale"},
			want:  BriefingSMTP{"common.example.com", "465", "common-user", "test-common", "EDR <common@example.com>"},
		},
		{
			name:  "差出人だけは専用の値を優先する",
			extra: map[string]string{"BRIEFING_EMAIL_FROM": "soc@example.com"},
			want:  BriefingSMTP{"common.example.com", "465", "common-user", "test-common", "soc@example.com"},
		},
		{
			name: "専用の組があればそのまま使う",
			extra: map[string]string{
				"BRIEFING_SMTP_HOST": "own.example.com", "BRIEFING_SMTP_PORT": "2525",
				"BRIEFING_SMTP_USER": "own-user", "BRIEFING_SMTP_PASS": "test-own", "BRIEFING_EMAIL_FROM": "own@example.com",
			},
			want: BriefingSMTP{"own.example.com", "2525", "own-user", "test-own", "own@example.com"},
		},
		{
			// ここで補うと、共通のパスワードを別のサーバへ送ってしまう。
			name:  "別のサーバを指しているときは共通の資格情報を混ぜない",
			extra: map[string]string{"BRIEFING_SMTP_HOST": "own.example.com"},
			want:  BriefingSMTP{Host: "own.example.com", Port: "587"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, k := range briefingEnvKeys {
				t.Setenv(k, "")
			}
			for k, v := range common {
				t.Setenv(k, v)
			}
			for k, v := range tc.extra {
				t.Setenv(k, v)
			}
			if got := BriefingSMTPFromEnv(); got != tc.want {
				t.Errorf("BriefingSMTPFromEnv() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestBriefingEmailEnabled(t *testing.T) {
	cases := []struct {
		name, to, own, common string
		want                  bool
	}{
		{"宛先だけでは送れない", "soc@example.com", "", "", false},
		{"宛先が無い", "", "own.example.com", "common.example.com", false},
		{"共通の接続先で送れる", "soc@example.com", "", "common.example.com", true},
		{"専用の接続先で送れる", "soc@example.com", "own.example.com", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, k := range briefingEnvKeys {
				t.Setenv(k, "")
			}
			t.Setenv("BRIEFING_EMAIL_TO", tc.to)
			t.Setenv("BRIEFING_SMTP_HOST", tc.own)
			t.Setenv("SMTP_HOST", tc.common)
			if got := BriefingEmailEnabled(); got != tc.want {
				t.Errorf("BriefingEmailEnabled() = %v, want %v", got, tc.want)
			}
		})
	}
}
