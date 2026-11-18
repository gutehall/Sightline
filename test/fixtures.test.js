import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import Ajv2020 from "ajv/dist/2020.js";

const read = (rel) => JSON.parse(readFileSync(new URL(rel, import.meta.url), "utf8"));
const schema = (n) => read(`../schemas/${n}.schema.json`);

const ajv = new Ajv2020({ allErrors: true, strict: false });
ajv.addSchema(schema("common"));
const validate = ajv.compile(schema("graph"));
const validateVerdict = ajv.compile(schema("verdict"));
const validateRules = ajv.compile(schema("rules"));

// Golden graphs are written by the Go loader (go test ./internal/loader -update).
const passing = () => read("./golden/passing.graph.json");
const failing = () => read("./golden/failing.graph.json");
const scp = () => read("./fixtures/passing/scp.json");
const byType = (g, t) => g.resources.filter((r) => r.type === t);

test("golden graphs validate against the graph schema", () => {
  for (const n of ["passing", "failing", "secret", "cfn-passing", "cfn-failing", "cdk-passing", "tgw-egress", "interface-endpoint", "v2-passing", "v2-failing", "v2-acl-allow", "v2-acl-deny", "v2-acl-partial", "v2-cfn-passing", "v2-cfn-failing", "v2-cdk-passing", "v2-cdk-failing"]) { const g = read(`./golden/${n}.graph.json`); assert.ok(validate(g), `${n}: ${JSON.stringify(validate.errors)}`); }
});

test("a graph with the SCP attached validates", () => {
  const g = passing();
  g.scp = scp();
  assert.ok(validate(g), JSON.stringify(validate.errors));
});

test("passing fixture: private subnet, gateway endpoint route, one skipped type", () => {
  const g = passing();
  assert.deepEqual(g.skipped, [{ address: "aws_cloudwatch_log_group.app", type: "aws_cloudwatch_log_group" }]);
  assert.equal(byType(g, "subnet").length, 1);
  assert.equal(byType(g, "vpc_gateway_endpoint").length, 1);
  assert.equal(byType(g, "internet_gateway").length, 0);
  assert.equal(byType(g, "route")[0].target_kind, "vpc_gateway_endpoint");
});

test("passing fixture: role may GetObject, bucket policy names no other account, SCP does not deny", () => {
  const g = passing();
  const [bp] = byType(g, "s3_bucket_policy");
  const principals = [bp.policy.Statement].flat().flatMap((s) => [s.Principal.AWS].flat());
  assert.deepEqual(principals, ["arn:aws:iam::111111111111:role/app"]);
  const [ip] = byType(g, "iam_policy");
  assert.equal(ip.policy.Statement[0].Action, "s3:GetObject");
  const denied = [scp().Statement].flat().filter((s) => s.Effect === "Deny").flatMap((s) => [s.Action].flat());
  assert.ok(!denied.includes("s3:GetObject") && !denied.includes("s3:*") && !denied.includes("*"));
});

test("failing fixture: internet route and cross-account allow", () => {
  const g = failing();
  assert.ok(byType(g, "route").some((r) => r.destination === "0.0.0.0/0" && r.target_kind === "internet_gateway"));
  const st = [byType(g, "s3_bucket_policy")[0].policy.Statement].flat()[0];
  assert.equal(st.Effect, "Allow");
  assert.match(st.Principal.AWS, /:222222222222:/);
  assert.equal(st.Action, "s3:GetObject");
});

test("an AKIA-shaped value in a graph fails validation", () => {
  const g = passing();
  g.resources[0].name = "AKIA" + "IOSFODNN7EXAMPLE";
  assert.equal(validate(g), false);
});

test("golden verdicts validate against the verdict schema and are ordered", () => {
  for (const n of ["identity-passing", "identity-failing", "identity-passing-scp-deny", "identity-boundary", "path-passing", "path-failing", "path-noroute", "path-nat", "path-nacl", "path-tgw", "path-firewall", "path-v2-acl-allow", "path-v2-acl-deny", "path-v2-acl-partial", "path-tgw-egress", "path-interface-endpoint", "path-privatelink", "review-passing", "review-failing", "review-rules-failing", "rules-passing", "rules-failing", "identity-v2-passing", "identity-v2-failing", "identity-v2-session-deny", "identity-v2-rcp-deny", "review-v2-passing", "review-v2-failing", "review-v2-session-deny"]) {
    const v = read(`./golden/${n}.verdict.json`);
    assert.ok(validateVerdict(v), `${n}: ${JSON.stringify(validateVerdict.errors)}`);
    const key = (f) => [f.kind, f.subject, f.resource, f.action].join("\u0000");
    const sorted = [...v.findings].sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0));
    assert.deepEqual(v.findings, sorted, `${n}: findings not in kind, subject, resource, action order`);
  }
});

test("a graph with the deny-GetObject SCP attached validates", () => {
  const g = passing();
  g.scp = read("./fixtures/scp/deny-get-object.json");
  assert.ok(validate(g), JSON.stringify(validate.errors));
});

test("the passing verdict allows GetObject for the app role; the failing one for the other account", () => {
  const get = (n, subject) => read(`./golden/identity-${n}.verdict.json`).findings.find((f) => f.subject === subject && f.action === "s3:GetObject");
  assert.equal(get("passing", "arn:aws:iam::111111111111:role/app").result, "allow");
  assert.equal(get("failing", "arn:aws:iam::222222222222:root").result, "allow");
});

test("path verdicts: passing is reachable, no route is unreachable, a route to the internet is unknown", () => {
  const result = (n, subject) => read(`./golden/path-${n}.verdict.json`).findings.find((f) => f.subject === subject).result;
  assert.equal(result("passing", "aws_subnet.private"), "reachable");
  assert.equal(result("noroute", "aws_subnet.private"), "unreachable");
  assert.equal(result("failing", "aws_subnet.private"), "unknown");
  assert.equal(result("nat", "aws_subnet.private"), "reachable");
});

test("unmodeled hops are unknown, never reachable, and say why", () => {
  for (const n of ["nacl", "tgw", "firewall"]) {
    const f = read(`./golden/path-${n}.verdict.json`).findings[0];
    assert.equal(f.result, "unknown", n);
    assert.ok(f.evidence.some((e) => e.startsWith("unknown:")), n);
  }
});

test("the fixture rule files validate against the rule schema", () => {
  for (const f of ["architect.json", "architect-v2.json", "empty.json"]) {
    const doc = read(`./fixtures/rules/${f}`);
    assert.ok(validateRules(doc), `${f}: ${JSON.stringify(validateRules.errors)}`);
  }
});

test("rule findings carry a rule id; the failing fixture fails three rules", () => {
  const rule = (n) => read(`./golden/rules-${n}.verdict.json`).findings.filter((f) => f.kind === "rule");
  for (const f of rule("passing")) { assert.ok(f.rule_id); assert.equal(f.result, "allow"); }
  const failed = rule("failing").filter((f) => f.result !== "allow").map((f) => f.rule_id).sort();
  assert.deepEqual(failed, ["app-reads", "no-cross-account", "no-public-data"]);
});
