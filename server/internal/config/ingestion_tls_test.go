package config

import (
	"os"
	"testing"
)

// 台帳 P1-13「既定は平文のまま」を閉じた形を固定する。
//
//	既存の配備（.env に値が無い → compose が legacy-unset を渡す）  平文を続ける（切らない）
//	新しい配備（.env.example の true）                               mTLS
//	平文                                                             明示の false のときだけ
//	compose の外（値が無い）                                         mTLS（従来どおり）
func TestIngestionTLS(t *testing.T) {
	for _, tc := range []struct {
		v       string
		want    IngestionTLSMode
		wantErr bool
	}{
		{"legacy-unset", IngestionTLSOffLegacyUnset, false},
		{" Legacy-Unset ", IngestionTLSOffLegacyUnset, false},
		{"true", IngestionTLSOn, false},
		{"1", IngestionTLSOn, false},
		{"false", IngestionTLSOffExplicit, false},
		{"off", IngestionTLSOffExplicit, false},
		// 空は「書き忘れ」。平文に倒さない。
		{"", IngestionTLSOn, false},
		{"   ", IngestionTLSOn, false},
		{"unset", IngestionTLSOn, true},
		{"ture", IngestionTLSOn, true},
	} {
		t.Setenv("EDR_TEST_INGESTION_TLS", tc.v)
		got, err := IngestionTLS("EDR_TEST_INGESTION_TLS")
		if (err != nil) != tc.wantErr {
			t.Errorf("%q: err=%v, wantErr=%v", tc.v, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && got != tc.want {
			t.Errorf("%q: got %v, want %v", tc.v, got, tc.want)
		}
	}
}

func TestIngestionTLS_AbsentIsMTLS(t *testing.T) {
	const name = "EDR_TEST_INGESTION_TLS_ABSENT"
	t.Setenv(name, "x") // t.Setenv で終わりに元へ戻させる
	if err := os.Unsetenv(name); err != nil {
		t.Fatal(err)
	}
	got, err := IngestionTLS(name)
	if err != nil || got != IngestionTLSOn {
		t.Fatalf("値が無いときは mTLS のはず: got %v, %v", got, err)
	}
}

func TestIngestionTLSMode_Enabled(t *testing.T) {
	if !IngestionTLSOn.Enabled() {
		t.Error("On は Enabled のはず")
	}
	if IngestionTLSOffExplicit.Enabled() || IngestionTLSOffLegacyUnset.Enabled() {
		t.Error("平文の 2 つは Enabled ではないはず")
	}
}
