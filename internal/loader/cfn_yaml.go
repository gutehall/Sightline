package loader

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// cfnShort is a CloudFormation YAML tag and the JSON key it stands for.
// https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/intrinsic-function-reference.html
var cfnShort = map[string]string{
	"Ref":         "Ref",
	"Condition":   "Condition",
	"Base64":      "Fn::Base64",
	"Cidr":        "Fn::Cidr",
	"And":         "Fn::And",
	"Equals":      "Fn::Equals",
	"If":          "Fn::If",
	"Not":         "Fn::Not",
	"Or":          "Fn::Or",
	"FindInMap":   "Fn::FindInMap",
	"GetAtt":      "Fn::GetAtt",
	"GetAZs":      "Fn::GetAZs",
	"ImportValue": "Fn::ImportValue",
	"Join":        "Fn::Join",
	"Select":      "Fn::Select",
	"Split":       "Fn::Split",
	"Sub":         "Fn::Sub",
	"Transform":   "Fn::Transform",
}

// templateJSON returns the template as JSON bytes. JSON is returned unchanged so a JSON
// template keeps the bytes the loader already accepted. YAML, including short-form tags
// such as !Ref and !Sub, is converted to the long JSON form the rest of the loader reads.
func templateJSON(data []byte) ([]byte, error) {
	if json.Valid(data) {
		return data, nil
	}
	v, err := decodeCFNYAML(data)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return b, nil
}

func decodeCFNYAML(data []byte) (any, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if err == io.EOF {
			return nil, fmt.Errorf("empty template")
		}
		return nil, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("template has more than one YAML document")
		}
		return nil, err
	}
	return cfnValue(&doc, map[*yaml.Node]bool{})
}

func cfnValue(n *yaml.Node, visiting map[*yaml.Node]bool) (any, error) {
	if n == nil {
		return nil, fmt.Errorf("empty template")
	}
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) != 1 {
			return nil, fmt.Errorf("empty template")
		}
		return cfnValue(n.Content[0], visiting)
	case yaml.AliasNode:
		if n.Alias == nil {
			return nil, fmt.Errorf("unresolved YAML alias")
		}
		if visiting[n.Alias] {
			return nil, fmt.Errorf("YAML alias cycle")
		}
		visiting[n.Alias] = true
		defer delete(visiting, n.Alias)
		return cfnValue(n.Alias, visiting)
	}
	fn, isFn, err := cfnTag(n.Tag)
	if err != nil {
		return nil, err
	}
	inner, err := cfnPlain(n, visiting)
	if err != nil {
		return nil, err
	}
	if isFn {
		return map[string]any{fn: inner}, nil
	}
	return inner, nil
}

// cfnTag reports the JSON intrinsic name for a CloudFormation short tag.
// Standard YAML tags are not intrinsics. Any other tag is an error, so an
// unknown function is not stored as a plain string.
func cfnTag(tag string) (name string, isFn bool, err error) {
	switch tag {
	case "", "!", "!!str", "!!int", "!!float", "!!bool", "!!null", "!!map", "!!seq", "!!timestamp", "!!merge":
		return "", false, nil
	}
	if strings.HasPrefix(tag, "!!") || !strings.HasPrefix(tag, "!") {
		return "", false, fmt.Errorf("unsupported YAML tag %s", tag)
	}
	fn, ok := cfnShort[strings.TrimPrefix(tag, "!")]
	if !ok {
		return "", false, fmt.Errorf("unsupported CloudFormation tag %s", tag)
	}
	return fn, true, nil
}

func cfnPlain(n *yaml.Node, visiting map[*yaml.Node]bool) (any, error) {
	switch n.Kind {
	case yaml.ScalarNode:
		return cfnScalar(n)
	case yaml.SequenceNode:
		out := make([]any, len(n.Content))
		for i, c := range n.Content {
			v, err := cfnValue(c, visiting)
			if err != nil {
				return nil, err
			}
			out[i] = v
		}
		return out, nil
	case yaml.MappingNode:
		return cfnMapping(n, visiting)
	default:
		return nil, fmt.Errorf("unsupported YAML node")
	}
}

func cfnMapping(n *yaml.Node, visiting map[*yaml.Node]bool) (any, error) {
	if len(n.Content)%2 != 0 {
		return nil, fmt.Errorf("YAML mapping has a dangling key")
	}
	out := map[string]any{}
	var merges []any
	for i := 0; i < len(n.Content); i += 2 {
		k := n.Content[i]
		v, err := cfnValue(n.Content[i+1], visiting)
		if err != nil {
			return nil, err
		}
		if isMergeKey(k) {
			merges = append(merges, v)
			continue
		}
		if k.Kind != yaml.ScalarNode {
			return nil, fmt.Errorf("YAML mapping key must be a string")
		}
		out[k.Value] = v
	}
	// Keys written on the mapping win. Earlier merge keys win over later ones.
	for _, m := range merges {
		if err := mergeInto(out, m); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func isMergeKey(n *yaml.Node) bool {
	return n.Kind == yaml.ScalarNode && n.Value == "<<" &&
		(n.Tag == "" || n.Tag == "!" || n.Tag == "!!merge" || n.Tag == "!!str")
}

func mergeInto(dst map[string]any, v any) error {
	switch m := v.(type) {
	case map[string]any:
		for k, val := range m {
			if _, ok := dst[k]; !ok {
				dst[k] = val
			}
		}
		return nil
	case []any:
		for _, item := range m {
			if err := mergeInto(dst, item); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("YAML merge key must be a mapping")
	}
}

func cfnScalar(n *yaml.Node) (any, error) {
	// A short tag's argument is text (!Ref Bucket, !GetAtt Bucket.Arn, !Sub ...).
	if n.Tag != "" && !strings.HasPrefix(n.Tag, "!!") {
		return n.Value, nil
	}
	switch n.Tag {
	case "!!null":
		return nil, nil
	case "!!bool":
		switch strings.ToLower(n.Value) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		default:
			return nil, fmt.Errorf("invalid YAML boolean")
		}
	case "!!int":
		return yamlInt(n.Value)
	case "!!float":
		return yamlFloat(n.Value)
	case "!!str", "!!timestamp", "!!merge", "":
		return n.Value, nil
	default:
		return nil, fmt.Errorf("unsupported YAML tag %s", n.Tag)
	}
}

func yamlInt(s string) (int64, error) {
	plain := strings.ReplaceAll(s, "_", "")
	i, err := strconv.ParseInt(plain, 0, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid YAML integer")
	}
	return i, nil
}

func yamlFloat(s string) (float64, error) {
	lower := strings.ToLower(s)
	if strings.Contains(lower, "inf") || strings.Contains(lower, "nan") {
		return 0, fmt.Errorf("unsupported YAML number")
	}
	f, err := strconv.ParseFloat(strings.ReplaceAll(s, "_", ""), 64)
	if err != nil {
		return 0, fmt.Errorf("invalid YAML number")
	}
	return f, nil
}
