package rules

import "testing"

// image_load の「読み込んだ側」の実体（ingestion の process_image_path）は、AlertPipeline と
// 同じく Sigma の Image に解決されること。EDR_SIGMA_DB_RULES=0 で DB ルールの所有を
// server-detect に戻したときに、ここだけ Image|startswith の除外が空振りしないように。
func TestImageResolvesProcessImagePath(t *testing.T) {
	for _, n := range NewRuleEngine().config.FieldMappings["Image"].TargetNames {
		if n == "process_image_path" {
			return
		}
	}
	t.Fatalf("Image の別名に process_image_path がありません: %v",
		NewRuleEngine().config.FieldMappings["Image"].TargetNames)
}
