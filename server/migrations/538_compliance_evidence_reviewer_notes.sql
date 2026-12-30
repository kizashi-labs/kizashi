-- 証跡のレビューで書いた所見を残す。画面は reviewer_notes を送り、表示もしていたが、
-- 列が無く、ハンドラは読んだ値をどこにも書いていなかった（監査の所見が毎回消えていた）。
ALTER TABLE compliance_evidence_items ADD COLUMN IF NOT EXISTS reviewer_notes TEXT;
