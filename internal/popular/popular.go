// Package popular holds ranked lists of the most-used package names per ecosystem, used to
// spot new dependencies whose names imitate a popular package.
//
// Sources (regenerate with `go generate ./internal/popular`):
//   - npm.txt: npm-high-impact by Titus Wormer (MIT), ranked by downloads and dependents.
//   - pypi.txt: last month's downloads from ClickHouse's public PyPI dataset.
//   - crates.txt: crates.io's all-time download ranking.
package popular

//go:generate go run ./gen

import (
	_ "embed"
	"strings"
	"sync"

	"github.com/crowbett/lockrisk/internal/lockfile"
)

var (
	//go:embed npm.txt
	npmData string
	//go:embed pypi.txt
	pypiData string
	//go:embed crates.txt
	cratesData string
)

// List is one ecosystem's names, most popular first.
type List struct {
	names []string
	rank  map[string]int
	norm  func(string) string
}

var (
	once  sync.Once
	lists map[string]*List
)

// For returns the list for an OSV ecosystem name, or nil when there is none.
func For(ecosystem string) *List {
	once.Do(func() {
		lists = map[string]*List{
			"npm":       build(npmData, strings.ToLower),
			"PyPI":      build(pypiData, lockfile.NormalizePyPI),
			"crates.io": build(cratesData, normalizeCrate),
		}
	})
	return lists[ecosystem]
}

func build(data string, norm func(string) string) *List {
	l := &List{rank: map[string]int{}, norm: norm}
	for name := range strings.FieldsSeq(data) {
		n := norm(name)
		if _, dup := l.rank[n]; !dup {
			l.rank[n] = len(l.names)
			l.names = append(l.names, n)
		}
	}
	return l
}

// Len is the number of names in the list.
func (l *List) Len() int { return len(l.names) }

// Known reports whether name is on the list at all.
func (l *List) Known(name string) bool {
	_, ok := l.rank[l.norm(name)]
	return ok
}

// minLen is the shortest popular name lockrisk compares against. Below it, a single edit
// lands on too many unrelated real packages (ms, qs, ws, nx).
const minLen = 5

// Lookalike returns the popular name, among the top n, that name imitates: one insertion,
// deletion, substitution or adjacent swap away, or the same once separators are removed
// (react_dom, reactdom for react-dom). A name on the list is never a lookalike.
func (l *List) Lookalike(name string, n int) (string, bool) {
	name = l.norm(name)
	if _, ok := l.rank[name]; ok || len(name) < minLen {
		return "", false
	}
	bare := stripSeparators(name)
	for _, p := range l.names[:min(n, len(l.names))] {
		if len(p) < minLen || sameScope(name, p) {
			continue
		}
		if withinOne(name, p) || (bare == stripSeparators(p) && bare != "") {
			return p, true
		}
	}
	return "", false
}

// sameScope: only a scope's owner publishes in an npm scope, so @types/mv cannot squat
// @types/ms.
func sameScope(a, b string) bool {
	sa, _, okA := strings.Cut(a, "/")
	sb, _, okB := strings.Cut(b, "/")
	return okA && okB && strings.HasPrefix(sa, "@") && sa == sb
}

func stripSeparators(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '-' || r == '_' || r == '.' {
			return -1
		}
		return r
	}, s)
}

// withinOne reports whether a and b differ by exactly one edit (optimal string alignment).
func withinOne(a, b string) bool {
	if a == b {
		return false
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	switch len(b) - len(a) {
	case 0:
		i := 0
		for i < len(a) && a[i] == b[i] {
			i++
		}
		if a[i+1:] == b[i+1:] {
			return true // substitution
		}
		return i+1 < len(a) && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:] // swap
	case 1:
		i := 0
		for i < len(a) && a[i] == b[i] {
			i++
		}
		return a[i:] == b[i+1:] // insertion
	}
	return false
}

// normalizeCrate folds case and treats - and _ as the same, as crates.io does.
func normalizeCrate(name string) string {
	return strings.ReplaceAll(strings.ToLower(name), "_", "-")
}
