package popular

import "testing"

func TestLists(t *testing.T) {
	for eco, name := range map[string]string{"npm": "react", "PyPI": "Typing_Extensions", "crates.io": "serde_json"} {
		l := For(eco)
		if l == nil || l.Len() < 1000 || !l.Known(name) {
			t.Errorf("%s: list missing or %q unknown", eco, name)
		}
	}
	if For("Go") != nil {
		t.Error("Go has no list")
	}
}

func TestLookalike(t *testing.T) {
	npm, pypi := For("npm"), For("PyPI")
	for _, tc := range []struct {
		l          *List
		name, want string
	}{
		{npm, "exppress", "express"},    // insertion
		{npm, "lodahs", "lodash"},       // swap
		{npm, "reacr-dom", "react-dom"}, // substitution
		{npm, "react_dom", "react-dom"}, // separator
		{npm, "reactdom", "react-dom"},  // separator removed
		{pypi, "reqeusts", "requests"},  // swap
		{pypi, "python_dateutl", "python-dateutil"},
		{npm, "express", ""},      // the real one
		{npm, "nodx", ""},         // too short to judge
		{npm, "@types/nodee", ""}, // same scope: only the owner publishes there
		{npm, "completely-unrelated", ""},
	} {
		got, _ := tc.l.Lookalike(tc.name, 1000)
		if got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestWithinOne(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"abcde", "abcde", false},
		{"abcde", "abxde", true},
		{"abcde", "abdce", true},
		{"abcde", "abcdef", true},
		{"abcde", "xabcde", true},
		{"abcde", "abced", true},
		{"abcde", "badce", false},
		{"abcde", "abcdefg", false},
		{"abcde", "edcba", false},
	} {
		if withinOne(tc.a, tc.b) != tc.want || withinOne(tc.b, tc.a) != tc.want {
			t.Errorf("withinOne(%q, %q) != %v", tc.a, tc.b, tc.want)
		}
	}
}
