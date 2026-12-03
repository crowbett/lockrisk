package lockfile

import (
	"os"
	"strings"
	"testing"
)

// The fixtures in testdata are real lockfiles that pnpm 9.15, pnpm 8.15, yarn 1.22 and
// yarn 4.5 generated for one package.json: chalk, @types/node, esbuild, a codeload
// tarball or git dependency named left-pad, and the alias strip-ansi-cjs -> strip-ansi.
func TestJSLockfiles(t *testing.T) {
	for _, tc := range []struct {
		fixture, name, leftPadSource string
		esbuildScript                bool
	}{
		{"pnpm-v9.yaml", "pnpm-lock.yaml", "https://codeload.github.com/stevemao/left-pad/tar.gz/v1.3.0", false},
		{"pnpm-v6.yaml", "pnpm-lock.yaml", "https://codeload.github.com/stevemao/left-pad/tar.gz/v1.3.0", true},
		{"yarn-classic.lock", "yarn.lock", "https://codeload.github.com/stevemao/left-pad/tar.gz/ff8e7ba8b4122829cf66125ca8445cac7f073bce", false},
		{"yarn-berry.lock", "yarn.lock", "https://github.com/stevemao/left-pad.git#commit=eb115f2f0bee68ee3534eac37f50218778ca4507", false},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			data, err := os.ReadFile("testdata/" + tc.fixture)
			if err != nil {
				t.Fatal(err)
			}
			pkgs, err := Parse(tc.name, data)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			platform := 0
			for _, p := range pkgs {
				if strings.HasPrefix(p.Name, "@esbuild/") {
					platform++
					if p.Source != "" {
						t.Errorf("%s: registry package has source %q", p.ID(), p.Source)
					}
					continue
				}
				got = append(got, p.ID())
				switch p.Name {
				case "left-pad":
					if p.Source != tc.leftPadSource {
						t.Errorf("left-pad source = %q", p.Source)
					}
				case "esbuild":
					if p.InstallScript != tc.esbuildScript {
						t.Errorf("esbuild InstallScript = %v", p.InstallScript)
					}
				default:
					if p.Source != "" {
						t.Errorf("%s: source %q", p.ID(), p.Source)
					}
				}
			}
			want := "@types/node@22.0.0 ansi-regex@5.0.1 chalk@5.4.1 esbuild@0.24.0 left-pad@1.3.0 strip-ansi@6.0.1 undici-types@6.11.1"
			if strings.Join(got, " ") != want {
				t.Errorf("got  %s\nwant %s", strings.Join(got, " "), want)
			}
			if platform != 24 {
				t.Errorf("%d @esbuild platform packages, want 24", platform)
			}
		})
	}
}

func TestPNPMv5AndPeers(t *testing.T) {
	lock := `lockfileVersion: 5.4

packages:

  /@types/node/18.0.0:
    resolution: {integrity: sha512-x}
    dev: true

  /react-dom/18.2.0_react@18.2.0:
    resolution: {integrity: sha512-y}
`
	pkgs, err := Parse("pnpm-lock.yaml", []byte(lock))
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 2 || pkgs[0].ID() != "@types/node@18.0.0" || pkgs[1].ID() != "react-dom@18.2.0" {
		t.Fatalf("got %+v", pkgs)
	}

	v6 := `lockfileVersion: '6.0'
packages:
  /react-dom@18.2.0(react@18.2.0):
    resolution: {integrity: sha512-y}
  /react-dom@18.2.0(react@18.3.0):
    resolution: {integrity: sha512-y}
  /local@1.0.0:
    resolution: {directory: packages/local, type: directory}
  /gitdep@1.0.0:
    resolution: {commit: abc123, repo: https://github.com/x/gitdep, type: git}
`
	pkgs, err = Parse("pnpm-lock.yaml", []byte(v6))
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 2 || pkgs[0].ID() != "gitdep@1.0.0" || pkgs[0].Source != "git+https://github.com/x/gitdep#abc123" || pkgs[1].ID() != "react-dom@18.2.0" {
		t.Fatalf("got %+v", pkgs)
	}
	if _, err := Parse("pnpm-lock.yaml", []byte("lockfileVersion: '10.0'\n")); err == nil {
		t.Error("accepted an unknown lockfileVersion")
	}
	if _, err := Parse("pnpm-lock.yaml", []byte("foo: bar\n")); err == nil {
		t.Error("accepted a file with no lockfileVersion")
	}
}
