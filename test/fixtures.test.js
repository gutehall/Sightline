import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import Ajv2020 from "ajv/dist/2020.js";
import { loadPlan } from "./helpers/plan-to-graph.js";

const schema = (n) => JSON.parse(readFileSync(new URL(`../schemas/${n}.schema.json`, import.meta.url)));
const fx = (p) => new URL(`./fixtures/${p}`, import.meta.url).pathname;

const ajv = new Ajv2020({ allErrors: true, strict: false });
ajv.addSchema(schema("common"));
const validate = ajv.compile(schema("graph"));

const passing = () => loadPlan(fx("passing/plan.json"), fx("passing/scp.json"));
const failing = () => loadPlan(fx("failing/plan.json"));
const byType = (g, t) => g.resources.filter((r) => r.type === t);

test("passing fixture loads and validates", () => {
  const g = passing();
  assert.ok(validate(g), JSON.stringify(validate.errors));
  assert.deepEqual(g.skipped, [{ address: "aws_cloudwatch_log_group.app", type: "aws_cloudwatch_log_group" }]);
  assert.equal(byType(g, "subnet").length, 1);
  assert.equal(byType(g, "vpc_gateway_endpoint").length, 1);
  assert.equal(byType(g, "internet_gateway").length, 0);
  assert.ok(g.scp);
});

test("passing fixture: role may GetObject, bucket policy names no other account, SCP does not deny", () => {
  const g = passing();
  const [bp] = byType(g, "s3_bucket_policy");
  const principals = [bp.policy.Statement].flat().flatMap((s) => [s.Principal.AWS].flat());
  assert.deepEqual(principals, ["arn:aws:iam::111111111111:role/app"]);
  const [ip] = byType(g, "iam_policy");
  assert.equal(ip.policy.Statement[0].Action, "s3:GetObject");
  const denied = [g.scp.Statement].flat().filter((s) => s.Effect === "Deny").flatMap((s) => [s.Action].flat());
  assert.ok(!denied.includes("s3:GetObject") && !denied.includes("s3:*") && !denied.includes("*"));
  const route = byType(g, "route")[0];
  assert.equal(route.target_kind, "vpc_gateway_endpoint");
});

test("failing fixture loads and validates, with internet route and cross-account allow", () => {
  const g = failing();
  assert.ok(validate(g), JSON.stringify(validate.errors));
  assert.ok(byType(g, "route").some((r) => r.destination === "0.0.0.0/0" && r.target_kind === "internet_gateway"));
  const [bp] = byType(g, "s3_bucket_policy");
  const st = [bp.policy.Statement].flat()[0];
  assert.equal(st.Effect, "Allow");
  assert.match(st.Principal.AWS, /:222222222222:/);
  assert.equal(st.Action, "s3:GetObject");
});

test("a plan with an AKIA-shaped string fails graph validation once loaded", () => {
  const key = "AKIA" + "IOSFODNN7EXAMPLE";
  const dir = new URL("./fixtures/passing/plan.json", import.meta.url).pathname;
  const plan = JSON.parse(readFileSync(dir, "utf8"));
  plan.resource_changes[0].change.after.bucket = key;
  const tmp = new URL(`./fixtures/.tmp-akia-${process.pid}.json`, import.meta.url).pathname;
  return import("node:fs").then(({ writeFileSync, rmSync }) => {
    writeFileSync(tmp, JSON.stringify(plan));
    try {
      const g = loadPlan(tmp);
      assert.equal(validate(g), false);
    } finally {
      rmSync(tmp, { force: true });
    }
  });
});
