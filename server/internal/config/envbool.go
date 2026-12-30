package config

import (
	"fmt"
	"os"
	"strings"
)

// Bool reads a boolean environment variable. Unset or empty gives def.
// true/false, 1/0, yes/no and on/off are accepted in any case; anything else
// is an error.
//
// **読めない値を黙って false にしない。** 以前は `== "true"` で判定していたので、
// `TLS_ENABLED=True` や `=1` は平文になり、それを知らせるものは何も無かった
// （レビュー #1291 の 12）。セキュリティの切り替えに使う値では、取り違えは
// 起動を止めて知らせる。
func Bool(name string, def bool) (bool, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def, nil
	}
	switch strings.ToLower(v) {
	case "true", "1", "yes", "on":
		return true, nil
	case "false", "0", "no", "off":
		return false, nil
	}
	return false, fmt.Errorf("%s=%q を真偽値として読めません（true / false を指定してください）", name, v)
}
