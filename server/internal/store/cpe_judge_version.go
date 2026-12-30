package store

// CPEJudgeVersion は cpe_matches の行を作った判定の世代（judged_by 列）。
//
// **判定の中身（scheduler/cpe_judge.go）を変えて、保存済みの結果が正しくなくなる
// ときに 1 つ上げる。** 違う世代の行は「未照会」と同じ扱いになり、鮮度の期限
// （14 日）を待たずに引き直される。1 周回の上限は変わらないので、照会が一度に
// 増えることは無い。
//
//	0  〜2026-12-22  NVD が返した ID をそのまま保存していた（版を見ていないことがある）
//	1  2026-12-22〜  応答の configurations を手元で評価する
const CPEJudgeVersion = 1
