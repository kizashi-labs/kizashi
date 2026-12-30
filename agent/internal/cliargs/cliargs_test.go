package cliargs

import (
	"strings"
	"testing"
)

func TestReject(t *testing.T) {
	if err := Reject("edr-agent", nil, "install-binary"); err != nil {
		t.Errorf("引数が無いのに誤り: %v", err)
	}
	err := Reject("edr-agent", []string{"install-binary2", "--help"}, "install-binary")
	if err == nil {
		t.Fatal("知らないサブコマンドを通しました")
	}
	for _, want := range []string{"install-binary2", "起動しません", "install-binary", "edr-agent --help"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q が案内にありません: %v", want, err)
		}
	}
	if err := Reject("edr-watchdog", []string{"x"}); err == nil || !strings.Contains(err.Error(), "ありません") {
		t.Errorf("サブコマンドを持たない実体の案内: %v", err)
	}
}
