package loader

import (
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"

	"github.com/gutehall/Sightline/internal/graph"
)

// secretPattern matches a private-key header or an access-key id. It matches the pattern
// the graph schema rejects (schemas/common.schema.json), so a loaded graph always validates.
var secretPattern = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----|AKIA[0-9A-Z]{16}`)

// Dropped records that a secret-shaped value was removed. It holds where, never the value.
type Dropped struct {
	Address string `json:"address"`
	Path    string `json:"path"`
}

// Report is what a load tells the caller beyond the graph.
type Report struct {
	Dropped []Dropped
}

// SkippedCounts returns the number of skipped resources per type.
func SkippedCounts(g *graph.Graph) map[string]int {
	counts := map[string]int{}
	for _, s := range g.Skipped {
		counts[s.Type]++
	}
	return counts
}

// WriteSummary prints skipped resource types as names and counts, and how many secret-shaped
// values were dropped. It never prints plan JSON or a dropped value.
func (r *Report) WriteSummary(w io.Writer, g *graph.Graph) {
	counts := SkippedCounts(g)
	types := make([]string, 0, len(counts))
	for t := range counts {
		types = append(types, t)
	}
	sort.Strings(types)
	for _, t := range types {
		fmt.Fprintf(w, "skipped type: %s (%d)\n", t, counts[t])
	}
	if r != nil && len(r.Dropped) > 0 {
		fmt.Fprintf(w, "dropped %d secret-shaped value(s)\n", len(r.Dropped))
	}
}

// errSecretRequired is wrapped by ErrInvalidPlan when a required field was a secret.
var errSecretRequired = errors.New("required field held a secret-shaped value")

func hasSecret(s string) bool { return secretPattern.MatchString(s) }

// scrub removes secret-shaped values from v and records each removal. A map entry is removed
// when its key or its string value is secret-shaped; a list element likewise. Containers are
// scrubbed in place.
func scrub(v any, address, path string, rep *Report) any {
	switch t := v.(type) {
	case string:
		return t
	case map[string]any:
		for k, child := range t {
			p := path + "." + safeKey(k)
			if hasSecret(k) {
				delete(t, k)
				rep.Dropped = append(rep.Dropped, Dropped{Address: address, Path: path + ".<key>"})
				continue
			}
			if s, ok := child.(string); ok && hasSecret(s) {
				delete(t, k)
				rep.Dropped = append(rep.Dropped, Dropped{Address: address, Path: p})
				continue
			}
			t[k] = scrub(child, address, p, rep)
		}
		return t
	case []any:
		out := t[:0]
		for i, child := range t {
			p := fmt.Sprintf("%s[%d]", path, i)
			if s, ok := child.(string); ok && hasSecret(s) {
				rep.Dropped = append(rep.Dropped, Dropped{Address: address, Path: p})
				continue
			}
			out = append(out, scrub(child, address, p, rep))
		}
		return out
	}
	return v
}

func safeKey(k string) string {
	if hasSecret(k) {
		return "<key>"
	}
	return k
}

// requiredMissing names the first required field that is empty, or "".
func requiredMissing(r *graph.Resource) string {
	need := func(pairs ...any) string {
		for i := 0; i < len(pairs); i += 2 {
			name := pairs[i].(string)
			switch v := pairs[i+1].(type) {
			case string:
				if v == "" {
					return name
				}
			case []byte:
				if len(v) == 0 {
					return name
				}
			case *graph.SGRule:
				if v == nil {
					return name
				}
			}
		}
		return ""
	}
	switch r.Type {
	case graph.TypeS3BucketPolicy:
		return need("bucket", r.Bucket, "policy", []byte(r.Policy))
	case graph.TypeIAMPolicy:
		return need("policy", []byte(r.Policy))
	case graph.TypeIAMPolicyAttach:
		return need("role", r.Role, "policy_arn", r.PolicyARN)
	case graph.TypeSecurityGroupRule:
		return need("security_group", r.SecurityGroup, "rule", r.Rule)
	case graph.TypeRoute, graph.TypeTransitGatewayRoute:
		return need("route_table", r.RouteTable, "destination", r.Destination)
	}
	return ""
}
