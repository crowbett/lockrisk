package registry

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// CrateVersion is what the crates.io sparse index records for one version.
type CrateVersion struct {
	// Published is zero for versions published before the index carried pubtime.
	Published time.Time
	Yanked    bool
}

// CrateVersion reads one version from the crates.io sparse index, the same static files
// cargo itself downloads.
func (c *Client) CrateVersion(ctx context.Context, name, version string) (CrateVersion, error) {
	data, err := c.h.get(ctx, c.ep.Crates+"/"+crateIndexPath(name))
	if err != nil {
		return CrateVersion{}, err
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var e struct {
			Vers    string    `json:"vers"`
			Yanked  bool      `json:"yanked"`
			Pubtime time.Time `json:"pubtime"`
		}
		if json.Unmarshal(sc.Bytes(), &e) == nil && e.Vers == version {
			return CrateVersion{Published: e.Pubtime, Yanked: e.Yanked}, nil
		}
	}
	return CrateVersion{}, ErrNotFound
}

// crateIndexPath is the sparse index layout: 1/a, 2/ab, 3/a/abc, ab/cd/abcd...
func crateIndexPath(name string) string {
	n := strings.ToLower(name)
	switch len(n) {
	case 1:
		return "1/" + n
	case 2:
		return "2/" + n
	case 3:
		return "3/" + n[:1] + "/" + n
	}
	return n[:2] + "/" + n[2:4] + "/" + n
}

// PyPIVersion is what PyPI's JSON API records for one release.
type PyPIVersion struct {
	// Published is the earliest file upload.
	Published    time.Time
	Yanked       bool
	YankedReason string
	HasWheel     bool
	HasSdist     bool
	// File is the file whose provenance lockrisk checks: the sdist when there is one.
	File string
}

// PyPIVersion reads one release from PyPI.
func (c *Client) PyPIVersion(ctx context.Context, name, version string) (PyPIVersion, error) {
	var doc struct {
		Info struct {
			Yanked       bool   `json:"yanked"`
			YankedReason string `json:"yanked_reason"`
		} `json:"info"`
		URLs []struct {
			Filename    string    `json:"filename"`
			PackageType string    `json:"packagetype"`
			Uploaded    time.Time `json:"upload_time_iso_8601"`
		} `json:"urls"`
	}
	u := fmt.Sprintf("%s/pypi/%s/%s/json", c.ep.PyPI, url.PathEscape(name), url.PathEscape(version))
	if err := c.h.getJSON(ctx, u, &doc); err != nil {
		return PyPIVersion{}, err
	}
	v := PyPIVersion{Yanked: doc.Info.Yanked, YankedReason: doc.Info.YankedReason}
	for _, f := range doc.URLs {
		if v.Published.IsZero() || f.Uploaded.Before(v.Published) {
			v.Published = f.Uploaded
		}
		switch f.PackageType {
		case "sdist":
			v.HasSdist = true
			v.File = f.Filename
		case "bdist_wheel":
			v.HasWheel = true
			if v.File == "" {
				v.File = f.Filename
			}
		}
	}
	return v, nil
}

// PyPIProvenance reports whether PyPI holds a PEP 740 provenance attestation for a file.
func (c *Client) PyPIProvenance(ctx context.Context, name, version, file string) (bool, error) {
	u := fmt.Sprintf("%s/integrity/%s/%s/%s/provenance", c.ep.PyPI, url.PathEscape(name), url.PathEscape(version), url.PathEscape(file))
	var doc struct {
		Bundles []json.RawMessage `json:"attestation_bundles"`
	}
	err := c.h.getJSON(ctx, u, &doc)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil && len(doc.Bundles) > 0, err
}
