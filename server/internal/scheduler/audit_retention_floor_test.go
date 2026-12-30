package scheduler

import "testing"

// 監査ログの保持には**下限がある**。容量の都合で決めてよい値ではない。
//
//	docs/ops/ログ管理.md                          監査ログ（認証・操作） 3年   法的要件対応
//	docs/enterprise/データ居住要件.md              3年間保持（技術15）「◎ 対応」
//	docs/legal/セキュリティ質問票テンプレート.md    「保存期間は最低1年間です」
//
// 2026-12-02 まで下限は無かった。`AUDIT_RETAIN_DAYS` を置けばその日数で消え、
// **約束を割ったことはどこにも出なかった**。しかも画面（`data_retention_policies`）
// が 180 日と出していたので、**その数字を env へ写すのは自然な動き**だった
// （表示の方は移行 574 で無期限に直した）。
//
// ここで守りたいのは 2 つ:
//
//  1. 床より短い指定は**消さない側へ寄せる**（起動は止めない）
//  2. 床は**強い方の約束（3 年）**で取る —— 1 年を床にすると、
//     データ居住要件の「◎ 対応」を割ったまま動いてしまう
func TestAuditRetentionHasAFloorFromTheWrittenPromise(t *testing.T) {
	if AuditRetentionFloorDays != 1095 {
		t.Errorf("監査ログの保持の下限が %d 日になっています（3 年 = 1095 日のはず）。"+
			"**下げるときは、この定数ではなく先に約束の側を変えること** —— "+
			"docs/ops/ログ管理.md と docs/enterprise/データ居住要件.md が 3 年、"+
			"docs/legal/セキュリティ質問票テンプレート.md が「最低1年間」と"+
			"顧客に答えています", AuditRetentionFloorDays)
	}

	cases := []struct {
		name         string
		days         int
		wantDays     int
		wantRejected bool
	}{
		{"未設定（0）はそのまま消さない", 0, 0, false},
		{"負数も消さない", -1, 0, false},
		{"★180 日は弾く（表示が 180 だった頃に写されがちな値）", 180, 0, true},
		{"1 年（365）も弾く —— 顧客回答の最低線だが、3 年の約束を割る", 365, 0, true},
		{"床の 1 日前も弾く", 1094, 0, true},
		{"ちょうど 3 年は通す", 1095, 1095, false},
		{"3 年より長いのは通す", 1825, 1825, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, rejected := AuditRetentionOrFloor(tc.days)
			if got != tc.wantDays || rejected != tc.wantRejected {
				t.Errorf("AuditRetentionOrFloor(%d) = (%d, %v), want (%d, %v)",
					tc.days, got, rejected, tc.wantDays, tc.wantRejected)
			}
		})
	}
}

// **検査する関数があることと、それが使われていることは別。**
// `internal/backup/retention_test.go` が同じ戒めを書いている
// （「env を読む関数があることと、それが使われていることは別です」）。
//
// 下限は呼び出し側（cmd/api）ではなく `WithAuditRetention` で見る。
// 組み立て経路が増えても素通りしないため。
func TestTheCleanerItselfRefusesABelowFloorRetention(t *testing.T) {
	c := NewDataRetentionCleaner(nil, 0, 0, 0).WithAuditRetention(180)
	if c.auditRetainDays != 0 {
		t.Errorf("WithAuditRetention(180) のあと auditRetainDays = %d。"+
			"**0（消さない）へ寄せていません** —— 下限を呼び出し側だけで見ると、"+
			"別の組み立て経路が増えたときに素通りします", c.auditRetainDays)
	}

	c = NewDataRetentionCleaner(nil, 0, 0, 0).WithAuditRetention(1095)
	if c.auditRetainDays != 1095 {
		t.Errorf("WithAuditRetention(1095) のあと auditRetainDays = %d。"+
			"床に達している指定は通すこと（通さないと、約束どおり 3 年で"+
			"消す運用ができません）", c.auditRetainDays)
	}
}
