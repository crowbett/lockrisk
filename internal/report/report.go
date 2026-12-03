// Package report renders a run as Markdown (for PR comments and job summaries) or JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/crowbett/lockrisk/internal/check"
	"github.com/crowbett/lockrisk/internal/diff"
)

// Marker opens every Markdown report so the action can find and update its own PR comment.
const Marker = "<!-- lockrisk -->"

// maxRows caps each Markdown table; GitHub rejects comments over 65,536 characters.
// The JSON output is never truncated.
const maxRows = 150

// Lockfile summarises one compared lockfile.
type Lockfile struct {
	Path    string `json:"path"`
	Changed int    `json:"changed"`
	Removed int    `json:"removed"`
}

// Report is everything a run produced.
type Report struct {
	Version   string
	Lockfiles []Lockfile
	Changes   []diff.Change
	Result    check.Result
}

// Count returns the number of findings at each severity.
func (r Report) Count(s check.Severity) int {
	n := 0
	for _, f := range r.Result.Findings {
		if f.Severity == s {
			n++
		}
	}
	return n
}

// Markdown writes the PR-comment form.
func (r Report) Markdown(w io.Writer) error {
	var b strings.Builder
	b.WriteString(Marker + "\n## lockrisk\n\n")
	b.WriteString(r.headline() + "\n")
	if len(r.Result.Findings) > 0 {
		b.WriteString("\n| Severity | Package | Change | Signal | Detail |\n|---|---|---|---|---|\n")
		rows := rows(r.Result.Findings)
		for i, f := range rows {
			if i == maxRows {
				fmt.Fprintf(&b, "\n%d more rows are not shown; run with `--format json` for all findings.\n", len(rows)-maxRows)
				break
			}
			fmt.Fprintf(&b, "| %s | `%s` | %s | %s | %s |\n", f.Severity, f.Change.Package.Name, change(f.Change), f.Signal, cell(f.Detail))
		}
	}
	if n := len(r.Result.Unchecked); n > 0 {
		fmt.Fprintf(&b, "\n<details><summary>%s could not run</summary>\n\n", plural(n, "check"))
		for i, u := range r.Result.Unchecked {
			if i == maxRows {
				fmt.Fprintf(&b, "- %d more not shown\n", n-maxRows)
				break
			}
			fmt.Fprintf(&b, "- `%s` %s: %s\n", u.Change.Package.Name, change(u.Change), cell(u.Reason))
		}
		b.WriteString("\n</details>\n")
	}
	if built := r.built(); len(built) > 0 {
		n := len(built)
		fmt.Fprintf(&b, "\n<details><summary>%d package versions added or updated</summary>\n\n| Package | Change | Lockfile |\n|---|---|---|\n", n)
		for i, c := range built {
			if i == maxRows {
				fmt.Fprintf(&b, "\n%d more not shown.\n", n-maxRows)
				break
			}
			fmt.Fprintf(&b, "| `%s` | %s | `%s` |\n", c.Package.Name, change(c), c.Lockfile)
		}
		b.WriteString("\n</details>\n")
	}
	if r.Result.GraphOnly > 0 {
		fmt.Fprintf(&b, "\n%d Go module versions were not checked: go.sum lists only their go.mod, so none of their code is built.\n", r.Result.GraphOnly)
	}
	fmt.Fprintf(&b, "\n<sub>lockrisk %s. Signals are documented in docs/signals.md.</sub>\n", r.Version)
	_, err := io.WriteString(w, b.String())
	return err
}

func (r Report) headline() string {
	var files []string
	for _, l := range r.Lockfiles {
		files = append(files, "`"+l.Path+"`")
	}
	if len(files) == 0 {
		return "No supported lockfile changed."
	}
	where := fmt.Sprintf("%d added or updated package versions in %s", len(r.built()), strings.Join(files, ", "))
	var counts []string
	for _, s := range []check.Severity{check.High, check.Medium, check.Low} {
		if n := r.Count(s); n > 0 {
			counts = append(counts, fmt.Sprintf("%d %s", n, s))
		}
	}
	if len(counts) == 0 {
		line := "No risk signals in " + where + "."
		if n := len(r.Result.Unchecked); n > 0 {
			line += fmt.Sprintf(" **%s could not run**, so this is not a clean bill of health.", plural(n, "check"))
		}
		return line
	}
	return fmt.Sprintf("**%s** across %s.", strings.Join(counts, ", "), where)
}

// built drops Go modules that go.sum lists for their go.mod only: no code of theirs is built.
func (r Report) built() []diff.Change {
	var out []diff.Change
	for _, c := range r.Changes {
		if !c.Package.GraphOnly {
			out = append(out, c)
		}
	}
	return out
}

func change(c diff.Change) string {
	if c.Added() {
		return "new " + c.Package.Version
	}
	if c.Alongside {
		return c.Package.Version + " (beside " + c.From + ")"
	}
	return c.From + " → " + c.Package.Version
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// cell keeps text inside one Markdown table cell.
func cell(s string) string {
	return strings.NewReplacer("|", `\|`, "\r", " ", "\n", " ").Replace(s)
}

type jsonPkg struct {
	Lockfile  string `json:"lockfile"`
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	From      string `json:"from,omitempty"`
	To        string `json:"to"`
	GraphOnly bool   `json:"graph_only,omitempty"`
	// Alongside: from is still locked too; this version was added next to it.
	Alongside bool `json:"alongside,omitempty"`
}

func pkg(c diff.Change) jsonPkg {
	return jsonPkg{c.Lockfile, string(c.Package.Ecosystem), c.Package.Name, c.From, c.Package.Version, c.Package.GraphOnly, c.Alongside}
}

// JSON writes the machine-readable form, untruncated.
func (r Report) JSON(w io.Writer) error {
	type finding struct {
		jsonPkg
		Signal   string `json:"signal"`
		Severity string `json:"severity"`
		Detail   string `json:"detail"`
	}
	type unchecked struct {
		jsonPkg
		Reason string `json:"reason"`
	}
	out := struct {
		Version   string         `json:"version"`
		Lockfiles []Lockfile     `json:"lockfiles"`
		Counts    map[string]int `json:"counts"`
		Findings  []finding      `json:"findings"`
		Unchecked []unchecked    `json:"unchecked"`
		Changes   []jsonPkg      `json:"changes"`
	}{
		Version:   r.Version,
		Lockfiles: r.Lockfiles,
		Counts: map[string]int{
			"high": r.Count(check.High), "medium": r.Count(check.Medium), "low": r.Count(check.Low),
			"unchecked": len(r.Result.Unchecked), "graph_only": r.Result.GraphOnly,
		},
		Findings:  []finding{},
		Unchecked: []unchecked{},
		Changes:   []jsonPkg{},
	}
	if out.Lockfiles == nil {
		out.Lockfiles = []Lockfile{}
	}
	for _, f := range r.Result.Findings {
		out.Findings = append(out.Findings, finding{pkg(f.Change), f.Signal, f.Severity.String(), f.Detail})
	}
	for _, u := range r.Result.Unchecked {
		out.Unchecked = append(out.Unchecked, unchecked{pkg(u.Change), u.Reason})
	}
	for _, c := range r.Changes {
		out.Changes = append(out.Changes, pkg(c))
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// maxVulnRows is how many known-vuln rows one package version gets before they collapse
// into a single row listing every advisory.
const maxVulnRows = 3

// advisoryLink matches the "[ID](url) (rating)" start of a known-vuln detail.
var advisoryLink = regexp.MustCompile(`^(\[[^\]]+\]\([^)]+\)) \(([a-z][a-z: -]*)\)`)

// rows merges a package version's known-vuln findings into one row when there are more
// than maxVulnRows of them, listing advisories by rating (critical first). Findings are
// sorted by severity, so the merged row keeps the worst. JSON output keeps every finding.
func rows(fs []check.Finding) []check.Finding {
	key := func(f check.Finding) string {
		return f.Change.Lockfile + "\x00" + f.Change.Package.ID()
	}
	type advisory struct {
		rank int
		link string
	}
	groups := map[string][]advisory{}
	for _, f := range fs {
		if f.Signal != check.KnownVuln {
			continue
		}
		a := advisory{rank: len(ratings), link: f.Detail}
		if m := advisoryLink.FindStringSubmatch(f.Detail); m != nil {
			a.link = m[1] + " (" + m[2] + ")"
			if r := slices.IndexFunc(ratings, func(r string) bool { return strings.HasPrefix(m[2], r) }); r >= 0 {
				a.rank = r
			}
		}
		groups[key(f)] = append(groups[key(f)], a)
	}
	var out []check.Finding
	done := map[string]bool{}
	for _, f := range fs {
		k := key(f)
		g := groups[k]
		if f.Signal != check.KnownVuln || len(g) <= maxVulnRows {
			out = append(out, f)
			continue
		}
		if done[k] {
			continue
		}
		done[k] = true
		slices.SortStableFunc(g, func(a, b advisory) int { return a.rank - b.rank })
		links := make([]string, len(g))
		for i, a := range g {
			links[i] = a.link
		}
		f.Detail = fmt.Sprintf("%d advisories, worst first: %s", len(g), strings.Join(links, ", "))
		out = append(out, f)
	}
	return out
}

// ratings orders advisory ratings as known-vuln details label them, worst first.
var ratings = []string{"critical", "high", "moderate", "medium", "low", "unrated", "informational"}
