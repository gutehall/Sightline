package loader

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	"github.com/gutehall/Sightline/internal/graph"
)

// LoadSCP reads a service control policy from a local file the user passes. It is never fetched.
// Secret-shaped values are dropped as in the plan loaders. A file with no Statement is an invalid
// plan, because an SCP the review cannot read must not be treated as absent.
func LoadSCP(path string) (graph.RawPolicy, *Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	return ParseSCP(data)
}

// ParseSCP is LoadSCP on bytes.
func ParseSCP(data []byte) (graph.RawPolicy, *Report, error) {
	var doc map[string]any
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&doc); err != nil {
		return nil, nil, fmt.Errorf("%w: SCP file: %v", ErrInvalidPlan, err)
	}
	if _, ok := doc["Statement"]; !ok {
		return nil, nil, fmt.Errorf("%w: SCP file has no Statement", ErrInvalidPlan)
	}
	rep := &Report{}
	scrub(doc, "scp", "scp", rep)
	if _, ok := doc["Statement"]; !ok {
		return nil, nil, fmt.Errorf("%w: SCP Statement held a secret-shaped value", ErrInvalidPlan)
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, nil, err
	}
	return out, rep, nil
}
