package ingestion

import (
	"reflect"
	"testing"

	"github.com/edr-platform/server/internal/detection"
)

// カスタムルールの保存は、知らない種別を 400 で断る。取り込みが新しい種別を
// 作り始めたのに一覧へ足し忘れると、**正しいルールが保存できなくなる**。
// 逆に、作られない種別が残っていると、鳴らないルールを保存できてしまう。
func TestCustomRuleEventTypesMatchWhatIngestionProduces(t *testing.T) {
	want, got := producibleEventTypes(), detection.CustomRuleEventTypes()
	if !reflect.DeepEqual(want, got) {
		t.Errorf("detection.customRuleEventTypes が取り込みの種別と違います\n取り込み: %v\n一覧:     %v", want, got)
	}
}
