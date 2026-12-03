package registry

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
)

// Query asks OSV about one package version.
type Query struct {
	Ecosystem, Name, Version string
}

// Vuln is an OSV advisory.
type Vuln struct {
	ID      string
	Summary string
	// Severity is the advisory's own rating (LOW, MODERATE, HIGH, CRITICAL), or "" when
	// unrated (the Go vulnerability database does not rate severity).
	Severity string
	// Aliases are other IDs for the same issue (CVE, GHSA, PYSEC...).
	Aliases []string
	// Informational is RustSec's kind for a notice that is not a vulnerability
	// (unmaintained, unsound, notice), or "".
	Informational string
}

// osvBatch is OSV's documented maximum queries per querybatch call.
const osvBatch = 1000

// Vulns returns the advisories affecting each query, in query order.
func (c *Client) Vulns(ctx context.Context, qs []Query) ([][]Vuln, error) {
	ids := make([][]string, len(qs))
	for start := 0; start < len(qs); start += osvBatch {
		end := min(start+osvBatch, len(qs))
		if err := c.queryBatch(ctx, qs[start:end], ids[start:end]); err != nil {
			return nil, err
		}
	}
	details, err := c.vulnDetails(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := make([][]Vuln, len(qs))
	for i, list := range ids {
		for _, id := range list {
			out[i] = append(out[i], details[id])
		}
	}
	return out, nil
}

type osvQuery struct {
	Package   osvPackage `json:"package"`
	Version   string     `json:"version"`
	PageToken string     `json:"page_token,omitempty"`
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvResult struct {
	Vulns []struct {
		ID string `json:"id"`
	} `json:"vulns"`
	NextPageToken string `json:"next_page_token"`
}

// queryBatch fills ids for one batch, following each result's page token until it is exhausted.
func (c *Client) queryBatch(ctx context.Context, qs []Query, ids [][]string) error {
	pending := make([]int, len(qs))
	tokens := make([]string, len(qs))
	for i := range pending {
		pending[i] = i
	}
	for len(pending) > 0 {
		req := struct {
			Queries []osvQuery `json:"queries"`
		}{}
		for _, i := range pending {
			req.Queries = append(req.Queries, osvQuery{
				Package:   osvPackage{Name: qs[i].Name, Ecosystem: qs[i].Ecosystem},
				Version:   qs[i].Version,
				PageToken: tokens[i],
			})
		}
		var resp struct {
			Results []osvResult `json:"results"`
		}
		if err := c.h.postJSON(ctx, c.ep.OSV+"/v1/querybatch", req, &resp); err != nil {
			return err
		}
		if len(resp.Results) != len(pending) {
			return errShortBatch
		}
		var next []int
		for j, r := range resp.Results {
			i := pending[j]
			for _, v := range r.Vulns {
				ids[i] = append(ids[i], v.ID)
			}
			if r.NextPageToken != "" {
				tokens[i] = r.NextPageToken
				next = append(next, i)
			}
		}
		pending = next
	}
	return nil
}

var errShortBatch = errors.New("OSV querybatch returned a different number of results than queries")

// vulnDetails fetches each distinct advisory once, a few at a time.
func (c *Client) vulnDetails(ctx context.Context, ids [][]string) (map[string]Vuln, error) {
	uniq := map[string]Vuln{}
	var todo []string
	for _, list := range ids {
		for _, id := range list {
			if _, ok := uniq[id]; !ok {
				uniq[id] = Vuln{ID: id}
				todo = append(todo, id)
			}
		}
	}
	var (
		mu       sync.Mutex
		firstErr error
		wg       sync.WaitGroup
		sem      = make(chan struct{}, 8)
	)
	for _, id := range todo {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			var doc struct {
				Summary          string   `json:"summary"`
				Details          string   `json:"details"`
				Aliases          []string `json:"aliases"`
				DatabaseSpecific struct {
					Severity string `json:"severity"`
				} `json:"database_specific"`
				Affected []struct {
					DatabaseSpecific struct {
						Informational string `json:"informational"`
					} `json:"database_specific"`
				} `json:"affected"`
			}
			err := c.h.getJSON(ctx, c.ep.OSV+"/v1/vulns/"+id, &doc)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			summary := strings.TrimSpace(doc.Summary)
			if summary == "" {
				summary = firstSentence(doc.Details)
			}
			v := Vuln{ID: id, Summary: summary, Severity: strings.ToUpper(doc.DatabaseSpecific.Severity), Aliases: doc.Aliases}
			for _, a := range doc.Affected {
				if a.DatabaseSpecific.Informational != "" {
					v.Informational = a.DatabaseSpecific.Informational
				}
			}
			uniq[id] = v
		}()
	}
	wg.Wait()
	return uniq, firstErr
}

// maxSummary bounds a summary taken from an advisory's details.
const maxSummary = 160

// firstSentence shortens advisory details to their first sentence, cut at a word boundary.
func firstSentence(details string) string {
	s, _, _ := strings.Cut(strings.TrimSpace(details), "\n")
	if i := strings.Index(s, ". "); i > 0 {
		s = s[:i+1]
	}
	if len(s) <= maxSummary {
		return s
	}
	cut := strings.LastIndexByte(s[:maxSummary], ' ')
	if cut < maxSummary/2 {
		cut = maxSummary
	}
	return s[:cut] + "…"
}

// Dedupe collapses advisories that alias one another (a GHSA, its PYSEC copy, the CVE)
// into one, keeping the best-known ID and any severity rating the group has.
func Dedupe(vs []Vuln) []Vuln {
	parent := map[string]string{}
	var find func(string) string
	find = func(x string) string {
		if p, ok := parent[x]; ok && p != x {
			r := find(p)
			parent[x] = r
			return r
		}
		parent[x] = x
		return x
	}
	for _, v := range vs {
		for _, a := range v.Aliases {
			parent[find(a)] = find(v.ID)
		}
	}
	best := map[string]Vuln{}
	var order []string
	for _, v := range vs {
		root := find(v.ID)
		cur, seen := best[root]
		if !seen {
			order = append(order, root)
			best[root] = v
			continue
		}
		keep, other := cur, v
		if idRank(v.ID) < idRank(cur.ID) {
			keep, other = v, cur
		}
		if keep.Severity == "" {
			keep.Severity = other.Severity
		}
		keep.Aliases = append(slices.Clone(keep.Aliases), other.ID)
		keep.Aliases = append(keep.Aliases, other.Aliases...)
		best[root] = keep
	}
	out := make([]Vuln, 0, len(order))
	for _, r := range order {
		out = append(out, best[r])
	}
	return out
}

// idRank prefers reviewed, rated databases: GHSA, then the ecosystem databases, then the rest.
func idRank(id string) int {
	for i, p := range []string{"GHSA-", "GO-", "RUSTSEC-", "PYSEC-"} {
		if strings.HasPrefix(id, p) {
			return i
		}
	}
	return 9
}
