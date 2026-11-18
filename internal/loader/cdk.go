package loader

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/gutehall/Sightline/internal/graph"
)

type cdkManifest struct {
	Artifacts *map[string]struct {
		Type        string `json:"type"`
		Environment string `json:"environment"`
		Properties  struct {
			TemplateFile string `json:"templateFile"`
		} `json:"properties"`
	} `json:"artifacts"`
}

var cdkEnv = regexp.MustCompile(`^aws://([0-9]{12})/([a-z0-9-]+)$`)

// LoadCDKSynth loads a `cdk synth` output directory. It reads manifest.json, finds each stack's
// template, and loads each through the CloudFormation loader into one graph. The CDK app is not
// parsed and synth is not run. Addresses are prefixed with the stack name ("Stack/LogicalId").
//
// A stack's account and region come from the manifest environment when opts leaves them empty
// and the manifest names a real account and region (not "unknown-account").
func LoadCDKSynth(dir string, opts CFNOptions) (*graph.Graph, *Report, error) {
	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, nil, err
	}
	var m cdkManifest
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&m); err != nil {
		return nil, nil, fmt.Errorf("%w: manifest.json: %v", ErrInvalidPlan, err)
	}
	if m.Artifacts == nil {
		return nil, nil, fmt.Errorf("%w: manifest.json has no artifacts", ErrInvalidPlan)
	}

	stacks := make([]string, 0, len(*m.Artifacts))
	for name, a := range *m.Artifacts {
		if a.Type == "aws:cloudformation:stack" {
			stacks = append(stacks, name)
		}
	}
	sort.Strings(stacks)
	if len(stacks) == 0 {
		return nil, nil, fmt.Errorf("%w: manifest.json lists no stacks", ErrInvalidPlan)
	}

	out := &graph.Graph{Version: graph.Version, Source: graph.Source{Kind: "cdk"}, Resources: []graph.Resource{}}
	rep := &Report{}
	for _, name := range stacks {
		a := (*m.Artifacts)[name]
		file := a.Properties.TemplateFile
		if file == "" || filepath.IsAbs(file) || !filepath.IsLocal(file) {
			return nil, nil, fmt.Errorf("%w: stack %s: templateFile must be a path inside the synth directory", ErrInvalidPlan, name)
		}
		tpl, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			return nil, nil, fmt.Errorf("stack %s: %w", name, err)
		}
		o := opts
		if m := cdkEnv.FindStringSubmatch(a.Environment); m != nil {
			if o.AccountID == "" {
				o.AccountID = m[1]
			}
			if o.Region == "" {
				o.Region = m[2]
			}
		}
		g, r, err := parseCloudFormation(tpl, nil, o, "cdk", cdkPrefix(name))
		if err != nil {
			return nil, nil, fmt.Errorf("stack %s: %w", name, err)
		}
		out.Resources = append(out.Resources, g.Resources...)
		out.Skipped = append(out.Skipped, g.Skipped...)
		rep.Dropped = append(rep.Dropped, r.Dropped...)
	}
	return out, rep, nil
}

func cdkPrefix(stack string) string {
	if hasSecret(stack) {
		return "<stack>/"
	}
	return strings.TrimSpace(stack) + "/"
}
