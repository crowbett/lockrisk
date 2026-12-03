package lockfile

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"
)

// parseGoSum reads go.sum. A module version that has only a "/go.mod" hash line is
// GraphOnly: Go read its go.mod during resolution but builds none of its code.
func parseGoSum(data []byte) ([]Package, error) {
	type key struct{ mod, ver string }
	code := map[key]bool{}
	var order []key
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for n := 1; sc.Scan(); n++ {
		f := strings.Fields(sc.Text())
		if len(f) == 0 {
			continue
		}
		if len(f) != 3 || !strings.HasPrefix(f[2], "h1:") {
			return nil, fmt.Errorf("line %d: want \"module version h1:hash\", got %q", n, sc.Text())
		}
		ver, modOnly := strings.CutSuffix(f[1], "/go.mod")
		k := key{f[0], ver}
		if _, seen := code[k]; !seen {
			order = append(order, k)
		}
		code[k] = code[k] || !modOnly
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	out := make([]Package, 0, len(order))
	for _, k := range order {
		out = append(out, Package{Ecosystem: Go, Name: k.mod, Version: k.ver, GraphOnly: !code[k]})
	}
	return out, nil
}
