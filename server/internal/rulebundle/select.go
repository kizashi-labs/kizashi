package rulebundle

import "time"

// Candidate は運用者が管理しているルール 1 本（DB の行や API の行）。
type Candidate struct {
	Name     string
	Content  string
	Severity string
	Tags     []string
	Enabled  bool
}

// Select picks the rules that go into a bundle.
//
// **`edr-cli rules publish` と画面の「公開の状態」は、必ずこれを通す。**
// 規則が 2 か所にあると、片方だけ変えた日に「いま公開すれば入る版」と
// 「実際に公開される版」がずれ、画面が「未公開の変更あり」を出し続ける
// （あるいは、変更があるのに「差分なし」と言う）。
//
// 有効で、本文が空でなく、配らない印（Undistributed: 情報用・誤検知が多い）の
// 無いものだけを入れる。
// 並べ替えは Build がする。
//
// ★**配らない印で外すのもここ。** 以前は publish の側だけが外していたので、
// 情報用のルールが 1 本でも有効なら、画面の版（外さずに計算）と公開した版が
// 永久にずれていた（2026-12-09、AntiDebug を情報用に加えるときに気づいた。
// 検証 EC2 では有効な PECheck・PEiD が 0 本だったので表に出ていなかった）。
func Select(cs []Candidate) []Rule {
	rules, _ := SelectReport(cs)
	return rules
}

// SelectReport は Select と同じものを選び、配らない印で外した名前も返す
// （publish が数えて出す。黙って減らさない）。
func SelectReport(cs []Candidate) (rules []Rule, undistributed []string) {
	out := make([]Rule, 0, len(cs))
	for _, c := range cs {
		if !c.Enabled || c.Content == "" {
			continue
		}
		out = append(out, Rule{
			Name: c.Name, Content: c.Content, Severity: c.Severity, Tags: c.Tags,
		})
	}
	return DropUndistributed(out)
}

// VersionOf returns the version a bundle of these rules would carry.
//
// 版は中身だけから決まる（Build を参照）ので、時刻は版に効かない。
func VersionOf(rules []Rule) (string, error) {
	b, err := Build(rules, timeZero)
	if err != nil {
		return "", err
	}
	return b.Version, nil
}

// timeZero は版の計算にだけ使う時刻（版には効かない）。
var timeZero = time.Time{}
