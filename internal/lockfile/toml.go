package lockfile

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"
)

// tomlPackages reads the [[package]] tables of a TOML lockfile (Cargo.lock, uv.lock,
// poetry.lock) into flat maps. It handles exactly what those files use: string, number
// and boolean values, one-line inline tables (flattened as "source.registry"), sub-tables
// such as [package.source] (flattened the same way), and arrays, whose contents are
// skipped. It is not a general TOML parser.
func tomlPackages(data []byte) ([]map[string]string, error) {
	var (
		out    []map[string]string
		cur    map[string]string
		prefix string // sub-table prefix inside the current package
		depth  int    // open [ brackets of a multi-line array value
	)
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")) // a BOM from a Windows editor
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if depth > 0 {
			depth += bracketDelta(line)
			continue
		}
		if line == "" || line[0] == '#' {
			continue
		}
		switch {
		case line == "[[package]]":
			cur, prefix = map[string]string{}, ""
			out = append(out, cur)
			continue
		case strings.HasPrefix(line, "[[") || (strings.HasPrefix(line, "[") && !strings.HasPrefix(line, "[package.")):
			cur = nil // another table: metadata, manifest, options
			continue
		case strings.HasPrefix(line, "[package."):
			prefix = strings.TrimSuffix(strings.TrimPrefix(line, "[package."), "]") + "."
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: want key = value, got %q", n, line)
		}
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		switch {
		case strings.HasPrefix(val, "["):
			depth = bracketDelta(val)
			if cur != nil { // record presence only: "[]" when empty, "array" otherwise
				cur[prefix+key] = "array"
				if strings.ReplaceAll(val, " ", "") == "[]" {
					cur[prefix+key] = "[]"
				}
			}
		case cur == nil:
		case strings.HasPrefix(val, "{"):
			for k, v := range inlineTable(val) {
				cur[prefix+key+"."+k] = v
			}
		default:
			cur[prefix+key] = tomlString(val)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// bracketDelta counts [ minus ] outside double-quoted strings.
func bracketDelta(s string) int {
	d, inStr := 0, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && inStr:
			i++
		case c == '"':
			inStr = !inStr
		case c == '[' && !inStr:
			d++
		case c == ']' && !inStr:
			d--
		}
	}
	return d
}

// inlineTable reads { a = "x", b = 1 } into a map of string values.
func inlineTable(s string) map[string]string {
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(s, "{"), "}"))
	out := map[string]string{}
	for s != "" {
		key, rest, ok := strings.Cut(s, "=")
		if !ok {
			break
		}
		rest = strings.TrimSpace(rest)
		var val string
		if strings.HasPrefix(rest, `"`) {
			end := closingQuote(rest)
			val, rest = rest[:end+1], rest[end+1:]
		} else {
			val, rest, _ = strings.Cut(rest, ",")
			rest = "," + rest
		}
		out[strings.TrimSpace(key)] = tomlString(strings.TrimSpace(val))
		rest = strings.TrimSpace(rest)
		s = strings.TrimSpace(strings.TrimPrefix(rest, ","))
	}
	return out
}

// closingQuote returns the index of the quote that ends the string opening at s[0].
func closingQuote(s string) int {
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return len(s) - 1
}

// tomlString unquotes a basic or literal string and leaves other values as written.
func tomlString(v string) string {
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		inner := v[1 : len(v)-1]
		if v[0] == '"' {
			inner = strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(inner)
		}
		return inner
	}
	return v
}
