package handlers

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// opsReportAppendix は運用レポートの付録（技術詳細）。
//
// 付録を表示する画面（/reports/ops-report）はこの版に含まれないので、読まずに
// null を返す。0 件や「正常」のような、測っていない値は返さない。
type opsReportAppendix struct{}

// opsRuleCount は呼び出し側が数えたルールの件数。
type opsRuleCount struct {
	Total   int `json:"total"`
	Enabled int `json:"enabled"`
}

// loadOpsReportAppendix はこの版では常に付録なし（null）を返す。
func loadOpsReportAppendix(_ context.Context, _ *pgxpool.Pool, _ string, _ bool, _ opsRuleCount, _, _ time.Time) (*opsReportAppendix, error) {
	return nil, nil
}
