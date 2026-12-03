package diff

import (
	"fmt"
	"strings"
	"testing"

	"github.com/crowbett/lockrisk/internal/lockfile"
)

func TestCompare(t *testing.T) {
	ordered := []string{
		"v0.0.0-20220906165146-f3363e06e74c",
		"v0.1.0",
		"1.0.0-alpha",
		"1.0.0-alpha.1",
		"1.0.0-alpha.beta",
		"1.0.0-beta.2",
		"1.0.0-beta.11",
		"1.0.0-rc.1",
		"1.0.0",
		"v1.2.0+incompatible",
		"1.10.0",
		"10.0.0",
		"not-semver",
	}
	for i := range ordered {
		for j := range ordered {
			got := Compare(ordered[i], ordered[j])
			want := cmpInt(i, j)
			if got != want {
				t.Errorf("Compare(%q, %q) = %d, want %d", ordered[i], ordered[j], got, want)
			}
		}
	}
	if Compare("v1.0.0", "1.0.0") != 0 || Compare("1.0.0+a", "1.0.0+b") != 0 {
		t.Error("prefix or build metadata changed precedence")
	}
}

func pkgs(ids ...string) []lockfile.Package {
	var out []lockfile.Package
	for _, id := range ids {
		i := strings.LastIndex(id, "@")
		out = append(out, lockfile.Package{Ecosystem: lockfile.NPM, Name: id[:i], Version: id[i+1:]})
	}
	return out
}

func TestCompute(t *testing.T) {
	old := pkgs("a@1.0.0", "b@2.0.0", "b@3.0.0", "c@1.0.0", "d@5.0.0", "gone@1.0.0")
	cur := pkgs("a@1.0.0", "b@2.0.0", "b@3.1.0", "c@0.9.0", "d@5.0.0", "d@6.0.0", "new@1.0.0")
	res := Compute("package-lock.json", old, cur)
	var got []string
	for _, c := range res.Changes {
		got = append(got, fmt.Sprintf("%s %s->%s", c.Package.Name, c.From, c.Package.Version))
	}
	want := "b 3.0.0->3.1.0|c 1.0.0->0.9.0|d 5.0.0->6.0.0|new ->1.0.0"
	if strings.Join(got, "|") != want {
		t.Fatalf("got %s\nwant %s", strings.Join(got, "|"), want)
	}
	if res.Removed != 3 { // b@3.0.0, c@1.0.0, gone@1.0.0
		t.Fatalf("removed = %d, want 3", res.Removed)
	}
	if !res.Changes[3].Added() || res.Changes[0].Added() {
		t.Fatal("Added() wrong")
	}
	if !res.Changes[2].Alongside || res.Changes[0].Alongside || res.Changes[1].Alongside {
		t.Fatal("Alongside wrong: d@6.0.0 was added beside d@5.0.0, which stays")
	}
	if res.Changes[0].FromPackage.Version != "3.0.0" || res.Changes[0].Lockfile != "package-lock.json" {
		t.Fatalf("FromPackage/Lockfile not carried: %+v", res.Changes[0])
	}
}

func TestComputeKeepsOriginsApart(t *testing.T) {
	reg := lockfile.Package{Ecosystem: lockfile.Crates, Name: "foo", Version: "1.0.0"}
	git := reg
	git.Source = "git+https://github.com/x/foo#abc"
	res := Compute("Cargo.lock", []lockfile.Package{reg}, []lockfile.Package{reg, git})
	if len(res.Changes) != 1 || res.Changes[0].Package.Source != git.Source || !res.Changes[0].Alongside || res.Removed != 0 {
		t.Fatalf("got %+v", res)
	}
	res = Compute("Cargo.lock", []lockfile.Package{reg, git}, []lockfile.Package{reg})
	if len(res.Changes) != 0 || res.Removed != 1 {
		t.Fatalf("dropping the git copy: %+v", res)
	}
}
