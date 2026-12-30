package ml

import (
	"strings"
	"sync"
)

// ProcessLineageAnalyzer detects suspicious process parent-child relationships.
type ProcessLineageAnalyzer struct {
	mu            sync.RWMutex
	suspiciousMap map[string][]string // parent → suspicious children
	anomalyRules  []lineageRule
}

type lineageRule struct {
	parent   string
	child    string
	reason   string
	severity string
}

// NewProcessLineageAnalyzer creates a new analyzer with built-in rules.
func NewProcessLineageAnalyzer() *ProcessLineageAnalyzer {
	a := &ProcessLineageAnalyzer{
		suspiciousMap: make(map[string][]string),
	}
	// MITRE ATT&CK–based suspicious lineage rules
	a.anomalyRules = []lineageRule{
		// T1059 - Scripting
		{parent: "winword.exe", child: "cmd.exe", reason: "Office macro spawning cmd", severity: "high"},
		{parent: "winword.exe", child: "powershell.exe", reason: "Office macro spawning PowerShell", severity: "critical"},
		{parent: "excel.exe", child: "cmd.exe", reason: "Excel macro spawning cmd", severity: "high"},
		{parent: "excel.exe", child: "powershell.exe", reason: "Excel macro spawning PowerShell", severity: "critical"},
		{parent: "outlook.exe", child: "cmd.exe", reason: "Outlook spawning cmd", severity: "high"},
		{parent: "outlook.exe", child: "powershell.exe", reason: "Outlook spawning PowerShell", severity: "critical"},
		// T1055 - Process Injection
		{parent: "explorer.exe", child: "powershell.exe", reason: "Explorer spawning PowerShell (unusual)", severity: "medium"},
		// T1569 - Service execution
		{parent: "services.exe", child: "cmd.exe", reason: "Services spawning cmd (lateral movement indicator)", severity: "high"},
		// T1203 - Exploitation
		{parent: "iexplore.exe", child: "cmd.exe", reason: "IE spawning cmd (exploit indicator)", severity: "critical"},
		{parent: "chrome.exe", child: "cmd.exe", reason: "Chrome spawning cmd (exploit indicator)", severity: "critical"},
		// T1136 - Persistence via scheduled tasks
		{parent: "schtasks.exe", child: "powershell.exe", reason: "Scheduled task running PowerShell", severity: "high"},
		// Linux equivalents
		{parent: "apache2", child: "bash", reason: "Web server spawning shell (webshell)", severity: "critical"},
		{parent: "nginx", child: "bash", reason: "nginx spawning shell (webshell)", severity: "critical"},
		{parent: "httpd", child: "sh", reason: "httpd spawning shell (webshell)", severity: "critical"},
		// python → bash と sudo → bash は置かない。どちらも運用の道具が毎回作る
		// 系統で、攻撃と区別する材料がこの表（名前の組）には無い。2026-12-07 に
		// 検証 EC2 の直近 7 日を測ると、名前どうしで当たるのは sudo → bash 1,624 件・
		// python(3) → bash 112 件（2 台）で、中身は SSM の `sudo bash run-*.sh` と
		// `bash -c command -v curl` だった。親をパスで渡すと当たらない不具合が
		// これを隠していた（180 日で 20 件）。sudo の乱用は Sigma の規則で見る。
	}
	return a
}

// AnalysisResult contains the result of a lineage check.
type AnalysisResult struct {
	IsSuspicious bool
	Reason       string
	Severity     string
	Rule         string
}

// Analyze checks whether a parent→child process relationship is suspicious.
func (a *ProcessLineageAnalyzer) Analyze(parentProcess, childProcess string) *AnalysisResult {
	// 表は名前（winword.exe・sudo）で書いてある。呼び手はパスを渡すことがある
	// （server-detect は親を ppid から引くとフルパスになる）ので、名前に落としてから
	// 比べる。落とさないと `c:\program files\…\winword` が `winword` に一致せず、
	// 表のどの行も鳴らない（2026-12-07 実測: 検証 EC2 で 180 日間、この表由来の
	// アラートは sudo → bash の 20 件だけで、最後は 2026-10-15）。
	// 大小文字も揃える（Windows の WINWORD.EXE）。
	parent := strings.TrimSuffix(strings.ToLower(processBaseName(parentProcess)), ".exe")
	child := strings.TrimSuffix(strings.ToLower(processBaseName(childProcess)), ".exe")

	// Re-add .exe suffix for Windows matching
	parentExe := parent + ".exe"
	childExe := child + ".exe"

	a.mu.RLock()
	defer a.mu.RUnlock()

	for _, rule := range a.anomalyRules {
		rParent := strings.ToLower(rule.parent)
		rChild := strings.ToLower(rule.child)
		if (parent == rParent || parentExe == rParent) &&
			(child == rChild || childExe == rChild) {
			return &AnalysisResult{
				IsSuspicious: true,
				Reason:       rule.reason,
				Severity:     rule.severity,
				Rule:         rule.parent + " → " + rule.child,
			}
		}
	}
	return &AnalysisResult{IsSuspicious: false}
}

// AddRule adds a custom lineage rule at runtime.
func (a *ProcessLineageAnalyzer) AddRule(parent, child, reason, severity string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.anomalyRules = append(a.anomalyRules, lineageRule{
		parent:   strings.ToLower(parent),
		child:    strings.ToLower(child),
		reason:   reason,
		severity: severity,
	})
}

// processBaseName はパスの最後の要素（Windows の `\` と POSIX の `/` の両方で切る）。
// 名前だけが来たときはそのまま返す。
func processBaseName(p string) string {
	p = strings.TrimSpace(p)
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}
