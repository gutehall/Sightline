package policy

import (
	"encoding/json"
	"testing"
)

func TestGlob(t *testing.T) {
	for _, c := range []struct {
		p, s string
		want bool
	}{
		{"*", "anything", true},
		{"s3:Get*", "s3:GetObject", true},
		{"s3:Get*", "s3:PutObject", false},
		{"a?c", "abc", true},
		{"a?c", "ac", false},
		{"a*b*c", "aXXbYYc", true},
		{"a*b*c", "aXXbYY", false},
		{"", "", true},
		{"abc", "ab", false},
		{"arn:aws:s3:::b/*", "arn:aws:s3:::b/", true},
	} {
		if got := Glob(c.p, c.s); got != c.want {
			t.Errorf("Glob(%q, %q) = %v, want %v", c.p, c.s, got, c.want)
		}
	}
}

func TestResourceRelation(t *testing.T) {
	const objs = "arn:aws:s3:::b/*"
	for _, c := range []struct {
		pattern, q string
		want       Match
	}{
		{"*", objs, Yes},
		{"arn:aws:s3:::b/*", objs, Yes},
		{"arn:aws:s3:::*", objs, Yes},
		{"arn:aws:s3:::b/reports/*", objs, Maybe},
		{"arn:aws:s3:::b/*.txt", objs, Maybe},
		{"arn:aws:s3:::b/?", objs, Maybe},
		{"arn:aws:s3:::other/*", objs, No},
		{"arn:aws:s3:::b", objs, No},
		{"arn:aws:s3:::b", "arn:aws:s3:::b", Yes},
		{"arn:aws:s3:::b/*", "arn:aws:s3:::b", No},
		{"${unresolved:Fn::If}", objs, Maybe},
		// A family with wildcards of its own (an ARN the plan does not give).
		{"arn:aws:secretsmanager:*:*:secret:app/db-*", "arn:aws:secretsmanager:*:*:secret:app/db-*", Yes},
		{"arn:aws:secretsmanager:*:*:secret:*", "arn:aws:secretsmanager:*:*:secret:app/db-*", Yes},
		{"arn:aws:secretsmanager:eu-north-1:1:secret:app/db-*", "arn:aws:secretsmanager:*:*:secret:app/db-*", Maybe},
		{"arn:aws:secretsmanager:eu-north-1:1:secret:app/db-AbCdEf", "arn:aws:secretsmanager:*:*:secret:app/db-*", Maybe},
		// Conservative: the literal prefixes before the first wildcard are the same, so overlap cannot be ruled out.
		{"arn:aws:secretsmanager:*:*:secret:app/other-*", "arn:aws:secretsmanager:*:*:secret:app/db-*", Maybe},
		{"arn:aws:secretsmanager:*:*:secret:app/db-?", "arn:aws:secretsmanager:*:*:secret:app/db-*", Maybe},
	} {
		if got := relation(c.pattern, c.q); got != c.want {
			t.Errorf("relation(%q, %q) = %v, want %v", c.pattern, c.q, got, c.want)
		}
	}
}

func TestParseShapesAndErrors(t *testing.T) {
	one, err := Parse(json.RawMessage(`{"Statement":{"Effect":"Allow","Action":"s3:*","Principal":{"AWS":["a","b"],"Service":"x"}}}`), "p")
	if err != nil || len(one) != 1 || len(one[0].AWS) != 2 || !one[0].OtherPrinc {
		t.Fatalf("one = %+v err = %v", one, err)
	}
	for name, doc := range map[string]string{
		"bad effect":  `{"Statement":[{"Effect":"Perhaps","Action":"s3:*"}]}`,
		"no action":   `{"Statement":[{"Effect":"Allow"}]}`,
		"not json":    `nope`,
		"bad action":  `{"Statement":[{"Effect":"Allow","Action":5}]}`,
		"bad princip": `{"Statement":[{"Effect":"Allow","Action":"s3:*","Principal":"someone"}]}`,
	} {
		if _, err := Parse(json.RawMessage(doc), "p"); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestPrincipalMatching(t *testing.T) {
	role := "arn:aws:iam::1:role/r"
	for name, c := range map[string]struct {
		st   Statement
		want Match
	}{
		"any":           {Statement{AnyPrincipal: true}, Yes},
		"exact":         {Statement{AWS: []string{role}}, Yes},
		"account root":  {Statement{AWS: []string{"arn:aws:iam::1:root"}}, Yes},
		"bare account":  {Statement{AWS: []string{"1"}}, Yes},
		"other account": {Statement{AWS: []string{"arn:aws:iam::2:root"}}, No},
		"wildcard":      {Statement{AWS: []string{"arn:aws:iam::1:role/*"}}, Yes},
		"service only":  {Statement{OtherPrinc: true}, No},
		"not principal": {Statement{NotPrincipal: true}, Maybe},
		"placeholder":   {Statement{AWS: []string{"arn:aws:iam::${AWS::AccountId}:role/r"}}, Maybe},
	} {
		if got := c.st.Principal(role); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	if got := (Statement{AWS: []string{"x"}}).Principal("arn:aws:iam::${AWS::AccountId}:role/r"); got != Maybe {
		t.Errorf("placeholder principal: %v, want Maybe", got)
	}
}

func TestConditionDowngradesYesToMaybe(t *testing.T) {
	s := Statement{HasCondition: true}
	if got := s.Applies(Yes, Yes); got != Maybe {
		t.Fatalf("got %v", got)
	}
	if got := s.Applies(Yes, No); got != No {
		t.Fatalf("got %v", got)
	}
}

func TestPrincipalDirectNamesTheRoleItselfNotTheAccountRoot(t *testing.T) {
	role := "arn:aws:iam::1:role/r"
	for name, c := range map[string]struct {
		st   Statement
		want Match
	}{
		"anyone":               {Statement{AnyPrincipal: true}, Yes},
		"exact":                {Statement{AWS: []string{role}}, Yes},
		"star in the AWS list": {Statement{AWS: []string{"*"}}, Yes},
		"wildcard":             {Statement{AWS: []string{"arn:aws:iam::1:role/*"}}, Yes},
		"account root":         {Statement{AWS: []string{"arn:aws:iam::1:root"}}, No},
		"bare account":         {Statement{AWS: []string{"1"}}, No},
		"another role":         {Statement{AWS: []string{"arn:aws:iam::1:role/other"}}, No},
		"not principal":        {Statement{NotPrincipal: true}, Maybe},
		"placeholder":          {Statement{AWS: []string{"arn:aws:iam::${AWS::AccountId}:role/r"}}, Maybe},
	} {
		if got := c.st.PrincipalDirect(role); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}
