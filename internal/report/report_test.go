package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/crowbett/lockrisk/internal/check"
	"github.com/crowbett/lockrisk/internal/diff"
	"github.com/crowbett/lockrisk/internal/lockfile"
)

func sample() Report {
	up := diff.Change{Lockfile: "package-lock.json", From: "1.0.0", Package: lockfile.Package{Ecosystem: lockfile.NPM, Name: "worm", Version: "1.0.1"}}
	added := diff.Change{Lockfile: "go.sum", Package: lockfile.Package{Ecosystem: lockfile.Go, Name: "example.com/m", Version: "v0.1.0"}}
	graph := diff.Change{Lockfile: "go.sum", Package: lockfile.Package{Ecosystem: lockfile.Go, Name: "example.com/graph", Version: "v1.0.0", GraphOnly: true}}
	return Report{
		Version:   "test",
		Lockfiles: []Lockfile{{"package-lock.json", 1, 1}, {"go.sum", 1, 0}},
		Changes:   []diff.Change{up, added, graph},
		Result: check.Result{
			Findings: []check.Finding{
				{Change: up, Signal: check.InstallScript, Severity: check.High, Detail: "`postinstall` added: `a | b`"},
				{Change: up, Signal: check.PublisherChanged, Severity: check.Medium, Detail: "x"},
			},
			Unchecked: []check.Unchecked{{Change: added, Reason: "publish time: no record"}},
			GraphOnly: 2,
		},
	}
}

func TestMarkdown(t *testing.T) {
	var b bytes.Buffer
	if err := sample().Markdown(&b); err != nil {
		t.Fatal(err)
	}
	md := b.String()
	for _, want := range []string{
		Marker + "\n## lockrisk",
		"**1 high, 1 medium** across 2 added or updated package versions in `package-lock.json`, `go.sum`.",
		"| high | `worm` | 1.0.0 → 1.0.1 | install-script | `postinstall` added: `a \\| b` |",
		"<summary>1 check could not run</summary>",
		"- `example.com/m` new v0.1.0: publish time: no record",
		"2 Go module versions were not checked",
		"<summary>2 package versions added or updated</summary>",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in\n%s", want, md)
		}
	}
	if strings.Contains(md, "example.com/graph") {
		t.Error("graph-only module listed")
	}
}

func TestHeadlineWithGaps(t *testing.T) {
	r := sample()
	r.Result.Findings = nil
	var b bytes.Buffer
	r.Markdown(&b)
	if !strings.Contains(b.String(), "No risk signals in 2 added or updated package versions") ||
		!strings.Contains(b.String(), "**1 check could not run**, so this is not a clean bill of health.") {
		t.Fatal(b.String())
	}
	r = Report{Version: "test"}
	b.Reset()
	r.Markdown(&b)
	if !strings.Contains(b.String(), "No supported lockfile changed.") {
		t.Fatal(b.String())
	}
}

func TestMarkdownTruncates(t *testing.T) {
	r := sample()
	f := r.Result.Findings[1]
	for range maxRows + 5 {
		r.Result.Findings = append(r.Result.Findings, f)
	}
	var b bytes.Buffer
	r.Markdown(&b)
	if !strings.Contains(b.String(), "7 more findings are not shown") {
		t.Fatal("no truncation note")
	}
}

func TestJSON(t *testing.T) {
	var b bytes.Buffer
	if err := sample().JSON(&b); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Counts   map[string]int
		Findings []map[string]string
		Changes  []map[string]any
	}
	if err := json.Unmarshal(b.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Counts["high"] != 1 || got.Counts["unchecked"] != 1 || got.Counts["graph_only"] != 2 {
		t.Errorf("counts %v", got.Counts)
	}
	if f := got.Findings[0]; f["name"] != "worm" || f["from"] != "1.0.0" || f["severity"] != "high" || f["signal"] != "install-script" {
		t.Errorf("finding %v", f)
	}
	if len(got.Changes) != 3 {
		t.Errorf("JSON must keep graph-only changes: %v", got.Changes)
	}
	if _, ok := got.Changes[1]["from"]; ok {
		t.Error("added package has a from")
	}
	b.Reset()
	(Report{}).JSON(&b)
	if !strings.Contains(b.String(), `"findings": []`) || !strings.Contains(b.String(), `"lockfiles": []`) {
		t.Errorf("empty report should use empty arrays: %s", b.String())
	}
}
