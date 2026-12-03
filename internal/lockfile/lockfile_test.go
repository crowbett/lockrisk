package lockfile

import (
	"strings"
	"testing"
)

const npmLockV3 = `{
  "name": "app", "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0"},
    "node_modules/chalk": {"version": "5.4.1", "resolved": "https://registry.npmjs.org/chalk/-/chalk-5.4.1.tgz"},
    "node_modules/@types/node": {"version": "22.0.0", "resolved": "https://registry.npmjs.org/@types/node/-/node-22.0.0.tgz"},
    "node_modules/esbuild": {"version": "0.24.0", "resolved": "https://registry.npmjs.org/esbuild/-/esbuild-0.24.0.tgz", "hasInstallScript": true},
    "node_modules/old-chalk": {"name": "chalk", "version": "4.1.2", "resolved": "https://registry.npmjs.org/chalk/-/chalk-4.1.2.tgz"},
    "node_modules/a/node_modules/chalk": {"version": "4.1.2", "resolved": "https://registry.npmjs.org/chalk/-/chalk-4.1.2.tgz"},
    "node_modules/gitdep": {"version": "1.0.0", "resolved": "git+ssh://git@github.com/x/gitdep.git#abc"},
    "packages/web": {"name": "web", "version": "0.0.1"},
    "node_modules/web": {"resolved": "packages/web", "link": true}
  }
}`

func TestParseNPM(t *testing.T) {
	pkgs, err := Parse("sub/package-lock.json", []byte(npmLockV3))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range pkgs {
		s := p.ID()
		if p.InstallScript {
			s += " script"
		}
		if p.Source != "" {
			s += " src=" + p.Source
		}
		got = append(got, s)
	}
	want := []string{
		"@types/node@22.0.0",
		"chalk@4.1.2",
		"chalk@5.4.1",
		"esbuild@0.24.0 script",
		"gitdep@1.0.0 src=git+ssh://git@github.com/x/gitdep.git#abc",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestParseNPMRejectsV1(t *testing.T) {
	_, err := Parse("package-lock.json", []byte(`{"lockfileVersion": 1, "dependencies": {}}`))
	if err == nil || !strings.Contains(err.Error(), "lockfileVersion 1 is not supported") {
		t.Fatalf("err = %v", err)
	}
}

func TestParseGoSum(t *testing.T) {
	sum := `github.com/google/uuid v1.6.0 h1:AAA=
github.com/google/uuid v1.6.0/go.mod h1:BBB=
golang.org/x/text v0.3.0/go.mod h1:CCC=

github.com/BurntSushi/toml v1.4.0/go.mod h1:DDD=
github.com/BurntSushi/toml v1.4.0 h1:EEE=
`
	pkgs, err := Parse("go.sum", []byte(sum))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"github.com/BurntSushi/toml@v1.4.0": false,
		"github.com/google/uuid@v1.6.0":     false,
		"golang.org/x/text@v0.3.0":          true,
	}
	if len(pkgs) != len(want) {
		t.Fatalf("got %d packages: %+v", len(pkgs), pkgs)
	}
	for _, p := range pkgs {
		g, ok := want[p.ID()]
		if !ok || g != p.GraphOnly || p.Ecosystem != Go {
			t.Errorf("unexpected %+v", p)
		}
	}
}

func TestParseGoSumMalformed(t *testing.T) {
	_, err := Parse("go.sum", []byte("a v1.0.0 h1:x=\nbroken line\n"))
	if err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("err = %v", err)
	}
}

func TestSupported(t *testing.T) {
	for p, want := range map[string]bool{
		"package-lock.json": true, "a/b/npm-shrinkwrap.json": true, "go.sum": true,
		"yarn.lock": true, "pnpm-lock.yaml": true, "go.mod": false, "package.json": false, "bun.lockb": false,
		`C:\work\package-lock.json`: true, `dir\go.sum`: true,
	} {
		if Supported(p) != want {
			t.Errorf("Supported(%q) = %v", p, !want)
		}
	}
}
