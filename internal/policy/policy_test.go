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

func condStatement(t *testing.T, cond string) Statement {
	t.Helper()
	sts, err := Parse([]byte(`{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*","Condition":`+cond+`}]}`), "p")
	if err != nil {
		t.Fatal(err)
	}
	return sts[0]
}

func TestAClosedSetOfConditionsIsDecidedFromTheFacts(t *testing.T) {
	f := Facts{PrincipalAccount: "111111111111", RequestedRegion: "eu-north-1", SourceVpce: "vpce-1", SourceVpc: "vpc-1"}
	cases := map[string]struct {
		cond string
		want Match
	}{
		"account equals":                     {`{"StringEquals":{"aws:PrincipalAccount":"111111111111"}}`, Yes},
		"account differs":                    {`{"StringEquals":{"aws:PrincipalAccount":"222222222222"}}`, No},
		"one of a list":                      {`{"StringEquals":{"aws:SourceVpce":["vpce-9","vpce-1"]}}`, Yes},
		"not equals true":                    {`{"StringNotEquals":{"aws:RequestedRegion":"us-east-1"}}`, Yes},
		"not equals false":                   {`{"StringNotEquals":{"aws:RequestedRegion":"eu-north-1"}}`, No},
		"for any value":                      {`{"ForAnyValue:StringEquals":{"aws:SourceVpc":["vpc-1"]}}`, Yes},
		"key case is ignored":                {`{"StringEquals":{"AWS:SourceVpce":"vpce-1"}}`, Yes},
		"two keys both hold":                 {`{"StringEquals":{"aws:SourceVpce":"vpce-1","aws:RequestedRegion":"eu-north-1"}}`, Yes},
		"a fact the graph lacks":             {`{"StringEquals":{"aws:SourceAccount":"111111111111"}}`, Maybe},
		"a key outside the set":              {`{"StringEquals":{"aws:PrincipalOrgID":"o-1"}}`, Maybe},
		"an operator outside":                {`{"StringLike":{"aws:RequestedRegion":"eu-*"}}`, Maybe},
		"Null":                               {`{"Null":{"aws:SourceVpce":"false"}}`, Maybe},
		"ForAllValues":                       {`{"ForAllValues:StringEquals":{"aws:SourceVpce":"vpce-1"}}`, Maybe},
		"SecureTransport":                    {`{"Bool":{"aws:SecureTransport":"true"}}`, Maybe},
		"one undecided key":                  {`{"StringEquals":{"aws:SourceVpce":"vpce-1","aws:PrincipalOrgID":"o-1"}}`, Maybe},
		"a false key beats an undecided one": {`{"StringEquals":{"aws:SourceVpce":"vpce-9","aws:PrincipalOrgID":"o-1"}}`, No},
		"a placeholder value":                {`{"StringEquals":{"aws:SourceVpce":"${Endpoint}"}}`, Maybe},
		"an unreadable block":                {`"x"`, Maybe},
	}
	for name, c := range cases {
		if got := condStatement(t, c.cond).Condition(f); got != c.want {
			t.Errorf("%s: got %v, want %v", name, got, c.want)
		}
	}
	s := condStatement(t, `{"StringEquals":{"aws:SourceVpce":"vpce-1"}}`)
	if got := s.AppliesWith(f, Yes, Yes); got != Yes {
		t.Errorf("a proved condition keeps Yes: %v", got)
	}
	if got := s.AppliesWith(Facts{}, Yes, Yes); got != Maybe {
		t.Errorf("an undecided condition downgrades Yes: %v", got)
	}
	if got := condStatement(t, `{"StringEquals":{"aws:SourceVpce":"vpce-9"}}`).AppliesWith(f, Yes, Yes); got != No {
		t.Errorf("a false condition makes the statement not apply: %v", got)
	}
	if got := (Statement{}).AppliesWith(f, Yes, Yes); got != Yes {
		t.Errorf("no Condition keeps today's result: %v", got)
	}
}

func TestActionWithPlaceholderStillProvesMatchWhenLaterEntryMatches(t *testing.T) {
	sts, err := Parse([]byte(`{"Statement":[{"Effect":"Deny","Action":["${var.extra}","s3:GetObject"],"Resource":"*"}]}`), "p")
	if err != nil {
		t.Fatal(err)
	}
	if got := sts[0].Action("s3:GetObject"); got != Yes {
		t.Fatalf("Action with matching entry after placeholder = %v, want Yes", got)
	}
	if got := sts[0].Action("s3:PutObject"); got != Maybe {
		t.Fatalf("Action with unmatched entry and placeholder = %v, want Maybe", got)
	}
}
