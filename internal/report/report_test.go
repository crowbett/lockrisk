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
	if !strings.Contains(b.String(), "7 more rows are not shown") {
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

func TestMarkdownMergesAdvisories(t *testing.T) {
	r := sample()
	up := r.Result.Findings[0].Change
	other := diff.Change{Lockfile: "package-lock.json", Package: lockfile.Package{Ecosystem: lockfile.NPM, Name: "few", Version: "2.0.0"}}
	vuln := func(c diff.Change, id, label string, sev check.Severity) check.Finding {
		return check.Finding{Change: c, Signal: check.KnownVuln, Severity: sev,
			Detail: "[" + id + "](https://osv.dev/vulnerability/" + id + ") (" + label + "): summary of " + id}
	}
	r.Result.Findings = []check.Finding{
		vuln(up, "GHSA-2", "high", check.High),
		vuln(up, "GHSA-1", "critical", check.High),
		vuln(other, "GHSA-9", "high", check.High),
		vuln(up, "GHSA-3", "moderate", check.Medium),
		vuln(up, "GHSA-4", "low", check.Low),
	}
	var b bytes.Buffer
	if err := r.Markdown(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	want := "| high | `worm` | 1.0.0 → 1.0.1 | known-vuln | 4 advisories, worst first: [GHSA-1](https://osv.dev/vulnerability/GHSA-1) (critical), [GHSA-2](https://osv.dev/vulnerability/GHSA-2) (high), [GHSA-3](https://osv.dev/vulnerability/GHSA-3) (moderate), [GHSA-4](https://osv.dev/vulnerability/GHSA-4) (low) |"
	if !strings.Contains(out, want) {
		t.Errorf("no merged row in\n%s", out)
	}
	if !strings.Contains(out, "| high | `few` | new 2.0.0 | known-vuln | [GHSA-9](https://osv.dev/vulnerability/GHSA-9) (high): summary of GHSA-9 |") {
		t.Errorf("a package with few advisories lost its row:\n%s", out)
	}
	if strings.Count(out, "known-vuln") != 2 {
		t.Errorf("want 2 known-vuln rows:\n%s", out)
	}
	var j bytes.Buffer
	if err := r.JSON(&j); err != nil {
		t.Fatal(err)
	}
	if strings.Count(j.String(), `"known-vuln"`) != 5 {
		t.Errorf("JSON must keep every finding:\n%s", j.String())
	}
}
