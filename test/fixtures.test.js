import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import Ajv2020 from "ajv/dist/2020.js";

const read = (rel) => JSON.parse(readFileSync(new URL(rel, import.meta.url), "utf8"));
const schema = (n) => read(`../schemas/${n}.schema.json`);

const ajv = new Ajv2020({ allErrors: true, strict: false });
ajv.addSchema(schema("common"));
const validate = ajv.compile(schema("graph"));

// Golden graphs are written by the Go loader (go test ./internal/loader -update).
const passing = () => read("./golden/passing.graph.json");
const failing = () => read("./golden/failing.graph.json");
const scp = () => read("./fixtures/passing/scp.json");
const byType = (g, t) => g.resources.filter((r) => r.type === t);

test("golden graphs validate against the graph schema", () => {
  for (const n of ["passing", "failing", "secret", "cfn-passing", "cfn-failing", "cdk-passing"]) { const g = read(`./golden/${n}.graph.json`); assert.ok(validate(g), `${n}: ${JSON.stringify(validate.errors)}`); }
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
