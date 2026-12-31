package alertstatus_test

import "github.com/edr-platform/server/internal/alertstatus"

// IsClosedForTest — 走査のテストと同じ package から本体を呼ぶための薄い橋。
func IsClosedForTest(s string) bool { return alertstatus.IsClosed(s) }

// ClosedForTest / ClosedSQLForTest — 走査のテストと同じ package から
// 本体を読むための薄い橋。
func ClosedForTest() []string  { return alertstatus.Closed }
func ClosedSQLForTest() string { return alertstatus.ClosedSQL }

// incidents 側の橋。
func IncidentClosedForTest() []string       { return alertstatus.IncidentClosed }
func IncidentClosedSQLForTest() string      { return alertstatus.IncidentClosedSQL }
func IncidentIsClosedForTest(s string) bool { return alertstatus.IncidentIsClosed(s) }

// 解決の 2 つの集合の橋。
func HumanResolvedForTest() []string { return alertstatus.HumanResolved }
func HumanResolvedSQLForTest() string {
	return alertstatus.HumanResolvedSQL
}

// 人がまだ片付けていない集合の橋。
func AwaitingHumanForTest() []string  { return alertstatus.AwaitingHuman }
func AwaitingHumanSQLForTest() string { return alertstatus.AwaitingHumanSQL }
func FalsePositiveSQLForTest() string { return alertstatus.FalsePositiveSQL }

// Active の橋。
func ActiveForTest() []string       { return alertstatus.Active }
func ActiveSQLForTest() string      { return alertstatus.ActiveSQL }
func IsActiveForTest(s string) bool { return alertstatus.IsActive(s) }
