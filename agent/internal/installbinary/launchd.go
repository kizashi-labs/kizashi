package installbinary

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ProgramArguments は launchd の plist（XML 形式）から起動コマンドを読む。
// ProgramArguments が無く Program だけがある plist は、それを argv[0] とする。
//
// バイナリ形式の plist（先頭が "bplist00"）は読めないので、呼び出し側が
// plutil -convert xml1 で直してから渡す。
//
// macOS の CI は PR では走らないので、解釈はここ（OS に依存しない場所）に置き、
// Linux で検査する。cmd/agent の installbinary_darwin.go は読み書きだけをする。
func ProgramArguments(plist []byte) ([]string, error) {
	if bytes.HasPrefix(plist, []byte("bplist")) {
		return nil, errors.New("バイナリ形式の plist です（plutil -convert xml1 で直してから読む）")
	}
	dec := xml.NewDecoder(bytes.NewReader(plist))
	// <!DOCTYPE plist …> の外部 DTD は取りに行かない（encoding/xml は元々取りに行かない）。
	dec.Strict = true

	depth := 0     // <plist> の直下を 0 とした dict の深さ
	inTop := false // 最上位の <dict> の中にいるか
	lastKey := ""  // 直前に読んだ最上位の <key>
	var program string
	var args []string
	found := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("plist を解釈できません: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch {
			case t.Name.Local == "dict":
				depth++
				if depth == 1 {
					inTop = true
				}
			case inTop && depth == 1 && t.Name.Local == "key":
				var k string
				if err := dec.DecodeElement(&k, &t); err != nil {
					return nil, fmt.Errorf("plist の key を読めません: %w", err)
				}
				lastKey = strings.TrimSpace(k)
				continue
			case inTop && depth == 1 && lastKey == "Program" && t.Name.Local == "string":
				if err := dec.DecodeElement(&program, &t); err != nil {
					return nil, fmt.Errorf("plist の Program を読めません: %w", err)
				}
				lastKey = ""
				continue
			case inTop && depth == 1 && lastKey == "ProgramArguments" && t.Name.Local == "array":
				var a struct {
					Strings []string `xml:"string"`
				}
				if err := dec.DecodeElement(&a, &t); err != nil {
					return nil, fmt.Errorf("plist の ProgramArguments を読めません: %w", err)
				}
				args, found = a.Strings, true
				lastKey = ""
				continue
			default:
				if depth == 1 {
					lastKey = ""
				}
			}
		case xml.EndElement:
			if t.Name.Local == "dict" {
				depth--
			}
		}
	}
	if found && len(args) > 0 {
		return args, nil
	}
	if program = strings.TrimSpace(program); program != "" {
		return []string{program}, nil
	}
	return nil, errors.New("plist に ProgramArguments も Program もありません")
}

// LaunchctlRunning は `launchctl print system/<label>` の出力から、ジョブが
// 走っているか（"state = running"）を答える。読み込まれていないジョブでは
// launchctl 自体が失敗するので、それは呼び出し側が先に判定する。
func LaunchctlRunning(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && strings.TrimSpace(k) == "state" {
			return strings.TrimSpace(v) == "running"
		}
	}
	return false
}
