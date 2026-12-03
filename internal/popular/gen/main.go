// Command gen refreshes the popular-package lists embedded in package popular.
// Run it with `go generate ./internal/popular` from the repository root. It needs network
// access; nothing else in lockrisk does at build or test time.
package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

const (
	userAgent = "lockrisk-generate"
	npmCount  = 10000
	pypiCount = 10000
	crateN    = 3000
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	for _, src := range []struct {
		file string
		get  func(context.Context) ([]string, error)
	}{
		{"npm.txt", npmNames},
		{"pypi.txt", pypiNames},
		{"crates.txt", crateNames},
	} {
		names, err := src.get(ctx)
		if err == nil && len(names) < 1000 {
			err = fmt.Errorf("only %d names", len(names))
		}
		if err != nil {
			return fmt.Errorf("%s: %w", src.file, err)
		}
		if err := os.WriteFile(src.file, []byte(strings.Join(names, "\n")+"\n"), 0o644); err != nil { //nolint:gosec // a data file in the repo
			return err
		}
		fmt.Printf("%s: %d names\n", src.file, len(names))
	}
	return nil
}

func get(ctx context.Context, method, u string, body io.Reader) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s %s: HTTP %d: %.200s", method, u, resp.StatusCode, data)
	}
	return data, nil
}

// npmNames reads npm-high-impact (MIT, Titus Wormer), which ranks packages by downloads
// and dependents, from its published tarball.
func npmNames(ctx context.Context) ([]string, error) {
	var meta struct {
		Dist struct {
			Tarball string `json:"tarball"`
		} `json:"dist"`
	}
	data, err := get(ctx, http.MethodGet, "https://registry.npmjs.org/npm-high-impact/latest", nil)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &meta); err != nil {
		return nil, err
	}
	data, err = get(ctx, http.MethodGet, meta.Dist.Tarball, nil)
	if err != nil {
		return nil, err
	}
	gz, err := gzip.NewReader(strings.NewReader(string(data)))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, errors.New("lib/top.js not in the tarball")
		}
		if err != nil {
			return nil, err
		}
		if h.Name != "package/lib/top.js" {
			continue
		}
		js, err := io.ReadAll(io.LimitReader(tr, 16<<20))
		if err != nil {
			return nil, err
		}
		var names []string
		for _, m := range regexp.MustCompile(`'([^']+)'`).FindAllStringSubmatch(string(js), -1) {
			names = append(names, m[1])
		}
		return first(names, npmCount), nil
	}
}

// pypiNames ranks projects by last month's downloads in ClickHouse's public PyPI dataset,
// the source behind hugovk/top-pypi-packages.
func pypiNames(ctx context.Context) ([]string, error) {
	month := time.Now().UTC().AddDate(0, -1, 0).Format("2006-01") + "-01"
	q := fmt.Sprintf(`SELECT project FROM pypi.pypi_downloads_per_month WHERE month = '%s'
		GROUP BY project ORDER BY SUM(count) DESC, project LIMIT %d`, month, pypiCount)
	data, err := get(ctx, http.MethodPost, "https://sql-clickhouse.clickhouse.com/?user=demo&default_format=JSONCompact", strings.NewReader(q))
	if err != nil {
		return nil, err
	}
	var res struct {
		Data [][]string `json:"data"`
	}
	if err := json.Unmarshal(data, &res); err != nil {
		return nil, err
	}
	var names []string
	for _, row := range res.Data {
		if len(row) == 1 {
			names = append(names, row[0])
		}
	}
	return names, nil
}

// crateNames pages through crates.io's download ranking at its crawler limit of one
// request a second.
func crateNames(ctx context.Context) ([]string, error) {
	var names []string
	for page := 1; len(names) < crateN; page++ {
		if page > 1 {
			time.Sleep(time.Second)
		}
		u := "https://crates.io/api/v1/crates?" + url.Values{"sort": {"downloads"}, "per_page": {"100"}, "page": {fmt.Sprint(page)}}.Encode()
		data, err := get(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		var res struct {
			Crates []struct {
				Name string `json:"name"`
			} `json:"crates"`
		}
		if err := json.Unmarshal(data, &res); err != nil {
			return nil, err
		}
		if len(res.Crates) == 0 {
			break
		}
		for _, c := range res.Crates {
			names = append(names, c.Name)
		}
	}
	return first(names, crateN), nil
}

func first(s []string, n int) []string {
	return s[:min(n, len(s))]
}
