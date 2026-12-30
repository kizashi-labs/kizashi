// Command yara-corpus は、YARA の一式（/srv/rules の rules.json）を端末と同じ
// 走査器で「正規のファイルの束」に当て、ルールごとの一致数を出す測定の道具。
//
// **端末には配らない**（リリースが組むのは cmd/agent と cmd/watchdog だけ）。
//
// 何のためにあるか（台帳 P4-21「正規ファイルに当たるルール」）:
//
//	2026-12-09、公開中の一式 4b092f95 を検証 EC2 の正規ファイル 4,170 本に当てると
//	569 本のルールが一致した（DebuggerPattern__RDTSC だけで 322 ファイル）。
//	手動スキャンの結果はこれで埋まり、読めなくなっていた。
//
// 端末と同じ読み方をする: 一式を Bundle.RuleText() で 1 本にして ReplaceRules に
// 渡す（private の依存・境の注記も端末と同じ）。署名（-sig）を渡せば Verify も通す。
//
// 使い方:
//
//	go run ./cmd/yara-corpus -bundle rules.json [-sig rules.json.sig] \
//	    -root /usr/bin -root /usr/lib -root /etc -out hits.json
//
// 出力（-out）はルールごとの一致ファイル数・先頭の例・一致した文字列の識別子。
// 2 つの一式の出力を並べれば、外したルールで何が減ったか（と減っていないか）が読める。
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/edr-platform/agent/internal/rulebundle"
	"github.com/edr-platform/agent/internal/scanner"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

type ruleHits struct {
	Rule     string   `json:"rule"`
	Tags     []string `json:"tags,omitempty"`
	Files    int      `json:"files"`
	Examples []string `json:"examples"`
	Strings  []string `json:"strings,omitempty"` // 当たった文字列の識別子（全ファイルの和）
}

type report struct {
	Bundle       string     `json:"bundle"`
	Version      string     `json:"version"`
	RulesInText  int        `json:"rules_in_bundle"`
	Loaded       int        `json:"loaded"`
	Skipped      int        `json:"skipped"`
	FilesScanned int        `json:"files_scanned"`
	FilesHit     int        `json:"files_hit"`
	Unreadable   int        `json:"unreadable"`
	Roots        []string   `json:"roots"`
	Rules        []ruleHits `json:"rules"`
}

func main() {
	var roots multi
	bundlePath := flag.String("bundle", "", "rules.json")
	sigPath := flag.String("sig", "", "rules.json.sig（渡せば署名も検証する）")
	out := flag.String("out", "", "結果の JSON（省略時は標準出力）")
	maxSize := flag.Int64("max-size", 64<<20, "これより大きいファイルは飛ばす")
	examples := flag.Int("examples", 5, "ルールごとに残す例の数")
	jobs := flag.Int("j", runtime.NumCPU(), "並行して走査するファイルの数")
	listPath := flag.String("list", "", "走査するファイルの一覧（1 行 1 パス。-root と併用可）")
	flag.Var(&roots, "root", "走査する場所（複数可。下の階層も辿る）")
	flag.Parse()
	if *bundlePath == "" || (len(roots) == 0 && *listPath == "") {
		flag.Usage()
		os.Exit(2)
	}

	raw, err := os.ReadFile(*bundlePath)
	if err != nil {
		log.Fatal(err)
	}
	var b *rulebundle.Bundle
	if *sigPath != "" {
		sig, err := os.ReadFile(*sigPath)
		if err != nil {
			log.Fatal(err)
		}
		if b, err = rulebundle.Verify(raw, strings.TrimSpace(string(sig)), ""); err != nil {
			log.Fatalf("署名の検証に失敗: %v", err)
		}
	} else {
		b = &rulebundle.Bundle{}
		if err := json.Unmarshal(raw, b); err != nil {
			log.Fatal(err)
		}
	}

	s := scanner.NewYARAScanner()
	if err := s.ReplaceRules(b.RuleText()); err != nil {
		log.Fatalf("読み込みに失敗: %v", err)
	}
	rep := report{
		Bundle: *bundlePath, Version: b.Version, RulesInText: len(b.YARA),
		Loaded: s.RuleCount(), Skipped: len(s.Skipped()), Roots: roots,
	}

	regularUnder := func(p string) bool {
		fi, err := os.Stat(p)
		return err == nil && fi.Mode().IsRegular() && fi.Size() <= *maxSize
	}
	var paths []string
	for _, root := range roots {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			// 読めなかった入口は数えて出す（黙って飛ばすと、走査した本数が
			// 実際より少ないことに気づけない）
			if err != nil {
				rep.Unreadable++
				fmt.Fprintf(os.Stderr, "読めません: %s: %v\n", p, err)
				return nil
			}
			// symlink は辿らない（同じ実体を二度数えない）
			if d.Type().IsRegular() && regularUnder(p) {
				paths = append(paths, p)
			}
			return nil
		})
	}
	if *listPath != "" {
		lb, err := os.ReadFile(*listPath)
		if err != nil {
			log.Fatal(err)
		}
		for _, line := range strings.Split(string(lb), "\n") {
			p := strings.TrimSpace(line)
			if p != "" && regularUnder(p) {
				paths = append(paths, p)
			}
		}
		rep.Roots = append(rep.Roots, "list:"+*listPath)
	}

	// 走査器は読み込んだ後は並行に使える（ScanFile は読み取りの錠だけを取る）
	var mu sync.Mutex
	hits := map[string]*ruleHits{}
	files := map[string][]string{}
	work := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < *jobs; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range work {
				ms, err := s.ScanFile(p)
				mu.Lock()
				if err == nil {
					rep.FilesScanned++
					if len(ms) > 0 {
						rep.FilesHit++
					}
				}
				for _, m := range ms {
					h := hits[m.RuleName]
					if h == nil {
						h = &ruleHits{Rule: m.RuleName, Tags: m.Tags}
						hits[m.RuleName] = h
					}
					for _, sm := range m.Strings {
						h.Strings = appendUniq(h.Strings, sm.Identifier)
					}
					h.Files++
					files[m.RuleName] = append(files[m.RuleName], p)
				}
				mu.Unlock()
			}
		}()
	}
	for _, p := range paths {
		work <- p
	}
	close(work)
	wg.Wait()
	for name, ps := range files {
		sort.Strings(ps)
		if len(ps) > *examples {
			ps = ps[:*examples]
		}
		hits[name].Examples = ps
		sort.Strings(hits[name].Strings)
	}
	for _, h := range hits {
		rep.Rules = append(rep.Rules, *h)
	}
	sort.Slice(rep.Rules, func(i, j int) bool {
		if rep.Rules[i].Files != rep.Rules[j].Files {
			return rep.Rules[i].Files > rep.Rules[j].Files
		}
		return rep.Rules[i].Rule < rep.Rules[j].Rule
	})

	w := os.Stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			log.Fatal(err)
		}
		defer f.Close()
		w = f
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		log.Fatal(err)
	}
	fmt.Fprintf(os.Stderr, "一式 %s: %d 本（読めた %d・未評価 %d）。走査 %d ファイル、一致したファイル %d、一致したルール %d 本、読めなかった入口 %d\n",
		short(b.Version), len(b.YARA), rep.Loaded, rep.Skipped, rep.FilesScanned, rep.FilesHit, len(rep.Rules), rep.Unreadable)
}

func appendUniq(xs []string, x string) []string {
	for _, y := range xs {
		if y == x {
			return xs
		}
	}
	return append(xs, x)
}

func short(v string) string {
	if len(v) > 8 {
		return v[:8]
	}
	return v
}
