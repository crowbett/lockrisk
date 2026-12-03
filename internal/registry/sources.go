package registry

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"
)

// NPMVersion is what lockrisk reads from one version's npm registry document.
type NPMVersion struct {
	// Publisher is the npm account that published it ("GitHub Actions" under trusted publishing).
	Publisher string
	// InstallScripts holds the preinstall, install and postinstall scripts, by name.
	InstallScripts map[string]string
	// Provenance is true when the registry holds a provenance attestation for it.
	Provenance bool
}

// Endpoints are the base URLs, overridable for tests and mirrors.
type Endpoints struct {
	NPM     string // https://registry.npmjs.org
	GoProxy string // https://proxy.golang.org
	DepsDev string // https://api.deps.dev
	OSV     string // https://api.osv.dev
}

// DefaultEndpoints are the public services.
var DefaultEndpoints = Endpoints{
	NPM:     "https://registry.npmjs.org",
	GoProxy: "https://proxy.golang.org",
	DepsDev: "https://api.deps.dev",
	OSV:     "https://api.osv.dev",
}

// Client reads every source.
type Client struct {
	h  *httpClient
	ep Endpoints
}

// New returns a client for ep that sends userAgent.
func New(ep Endpoints, userAgent string) *Client {
	return &Client{h: newHTTPClient(userAgent), ep: ep}
}

// NPMVersion reads one version document from the npm registry.
func (c *Client) NPMVersion(ctx context.Context, name, version string) (NPMVersion, error) {
	var doc struct {
		NPMUser struct {
			Name string `json:"name"`
		} `json:"_npmUser"`
		Scripts map[string]string `json:"scripts"`
		Dist    struct {
			Attestations *struct {
				Provenance *struct {
					PredicateType string `json:"predicateType"`
				} `json:"provenance"`
			} `json:"attestations"`
		} `json:"dist"`
	}
	u := c.ep.NPM + "/" + npmName(name) + "/" + url.PathEscape(version)
	if err := c.h.getJSON(ctx, u, &doc); err != nil {
		return NPMVersion{}, err
	}
	v := NPMVersion{
		Publisher:  doc.NPMUser.Name,
		Provenance: doc.Dist.Attestations != nil && doc.Dist.Attestations.Provenance != nil,
	}
	for _, s := range []string{"preinstall", "install", "postinstall"} {
		if cmd, ok := doc.Scripts[s]; ok {
			if v.InstallScripts == nil {
				v.InstallScripts = map[string]string{}
			}
			v.InstallScripts[s] = cmd
		}
	}
	return v, nil
}

// PublishedAt returns when a version was published. Go uses the module proxy, which is
// authoritative. npm uses deps.dev, falling back to the registry's full packument for
// versions deps.dev has not ingested yet (the newest ones, which matter most).
func (c *Client) PublishedAt(ctx context.Context, eco, name, version string) (time.Time, error) {
	switch eco {
	case "Go":
		var info struct{ Time time.Time }
		u := fmt.Sprintf("%s/%s/@v/%s.info", c.ep.GoProxy, goEscape(name), goEscape(version))
		if err := c.h.getJSON(ctx, u, &info); err != nil {
			return time.Time{}, err
		}
		return info.Time, nil
	case "npm":
		var dd struct {
			PublishedAt time.Time `json:"publishedAt"`
		}
		u := fmt.Sprintf("%s/v3/systems/npm/packages/%s/versions/%s", c.ep.DepsDev, url.PathEscape(name), url.PathEscape(version))
		err := c.h.getJSON(ctx, u, &dd)
		if err == nil && !dd.PublishedAt.IsZero() {
			return dd.PublishedAt, nil
		}
		var doc struct {
			Time map[string]time.Time `json:"time"`
		}
		if err := c.h.getJSON(ctx, c.ep.NPM+"/"+npmName(name), &doc); err != nil {
			return time.Time{}, err
		}
		t, ok := doc.Time[version]
		if !ok {
			return time.Time{}, ErrNotFound
		}
		return t, nil
	}
	return time.Time{}, fmt.Errorf("unsupported ecosystem %q", eco)
}

// npmName escapes a scoped name's slash: @scope/name -> @scope%2fname.
func npmName(name string) string {
	return strings.Replace(url.PathEscape(name), "%2F", "%2f", 1)
}

// goEscape applies the module proxy's case encoding: each upper-case letter becomes '!'
// followed by its lower-case form.
func goEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsUpper(r) {
			b.WriteByte('!')
			r = unicode.ToLower(r)
		}
		b.WriteRune(r)
	}
	return b.String()
}
