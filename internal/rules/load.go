// Package rules loads the architect's rule file and judges the verdict against it.
package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"

	"github.com/gutehall/Sightline/schemas"
)

// ErrInvalid means the rule file is not valid. The review exits 2.
var ErrInvalid = errors.New("invalid rule file")

// Rule kinds, as in schemas/rules.schema.json.
const (
	KindAllowedRegions   = "allowed_regions"
	KindNoPublicPath     = "no_public_path"
	KindBanCrossAccount  = "ban_cross_account_principal"
	KindAllowPrincipalOn = "allow_principal_action"
	KindRequirePath      = "require_path"
)

// Rule is one architect rule. Which fields are set depends on Kind.
type Rule struct {
	ID   string
	Kind string

	Regions   []string // allowed_regions
	Bucket    string   // pattern; no_public_path, ban_cross_account_principal, allow_principal_action
	Resource  string   // pattern; allow_principal_action, no_public_path, ban_cross_account_principal on a key, secret, or table
	Role      string   // pattern; ban_cross_account_principal on an IAM role trust policy
	Principal string   // pattern; allow_principal_action
	Action    string   // allow_principal_action
	Service   string   // require_path: s3, kms, secretsmanager, or dynamodb
	Subnet    string   // pattern; require_path
}

const schemaBase = "https://sightline.dev/schemas/"

var rulesSchema = func() *jsonschema.Schema {
	c := jsonschema.NewCompiler()
	for _, name := range []string{"common.schema.json", "rules.schema.json"} {
		raw, err := schemas.FS.ReadFile(name)
		if err != nil {
			panic(err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			panic(err)
		}
		if err := c.AddResource(schemaBase+name, doc); err != nil {
			panic(err)
		}
	}
	s, err := c.Compile(schemaBase + "rules.schema.json")
	if err != nil {
		panic(err)
	}
	return s
}()

// Load reads a rule file, YAML or JSON, validates it against the rule schema, and returns its rules.
// A missing or unreadable file returns the file error. An invalid file returns ErrInvalid.
func Load(path string) ([]Rule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse is Load on bytes. The document is validated against the schema before anything is
// decoded into rules, and the error names where the document is wrong, never what it holds.
func Parse(data []byte) ([]Rule, error) {
	var doc any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%w: not YAML or JSON", ErrInvalid)
	}
	if doc == nil {
		return nil, fmt.Errorf("%w: the file is empty", ErrInvalid)
	}
	// Round-trip through JSON so the validator sees plain JSON types.
	js, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("%w: keys must be strings", ErrInvalid)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(js))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if err := rulesSchema.Validate(inst); err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalid, where(err))
	}

	var typed struct {
		Rules []struct {
			ID        string   `json:"id"`
			Kind      string   `json:"kind"`
			Regions   []string `json:"regions"`
			Bucket    string   `json:"bucket"`
			Resource  string   `json:"resource"`
			Role      string   `json:"role"`
			Principal string   `json:"principal"`
			Action    string   `json:"action"`
			Service   string   `json:"service"`
			Subnet    string   `json:"subnet"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(js, &typed); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	seen := map[string]bool{}
	out := make([]Rule, 0, len(typed.Rules))
	for i, r := range typed.Rules {
		if seen[r.ID] {
			return nil, fmt.Errorf("%w: /rules/%d/id: duplicate rule id", ErrInvalid, i)
		}
		seen[r.ID] = true
		out = append(out, Rule{ID: r.ID, Kind: r.Kind, Regions: r.Regions, Bucket: r.Bucket, Resource: r.Resource, Role: r.Role, Principal: r.Principal, Action: r.Action, Service: r.Service, Subnet: r.Subnet})
	}
	return out, nil
}

// where describes a validation failure by location only. Validator messages can quote the value,
// and a rule file is user input that may hold a secret-shaped string.
func where(err error) string {
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return "does not match the rule schema"
	}
	locs := map[string]bool{}
	var walk func(*jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		if len(e.Causes) == 0 {
			locs["/"+strings.Join(e.InstanceLocation, "/")] = true
			return
		}
		for _, c := range e.Causes {
			walk(c)
		}
	}
	walk(ve)
	list := make([]string, 0, len(locs))
	for l := range locs {
		list = append(list, l)
	}
	sort.Strings(list)
	if len(list) > 5 {
		list = append(list[:5], "...")
	}
	return "does not match the rule schema at " + strings.Join(list, ", ")
}
