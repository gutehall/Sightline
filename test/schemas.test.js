import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import Ajv2020 from "ajv/dist/2020.js";

const load = (n) => JSON.parse(readFileSync(new URL(`../schemas/${n}.schema.json`, import.meta.url)));

const ajv = new Ajv2020({ allErrors: true, strict: false });
ajv.addSchema(load("common"));
const graph = ajv.compile(load("graph"));
const verdict = ajv.compile(load("verdict"));
const rules = ajv.compile(load("rules"));

const FAKE_KEY = "AKIA" + "ABCDEFGHIJKLMNOP";
const PEM = "-----BEGIN RSA PRIVATE KEY-----";

const bucket = { address: "aws_s3_bucket.a", type: "s3_bucket", name: "a" };
const okGraph = () => ({
  version: 1,
  source: { kind: "terraform" },
  resources: [
    bucket,
    {
      address: "aws_s3_bucket_policy.a",
      type: "s3_bucket_policy",
      bucket: "a",
      policy: {
        Version: "2012-10-17",
        Statement: [{ Sid: "S1", Effect: "Allow", Principal: { AWS: "arn:aws:iam::1:role/r" }, Action: "s3:GetObject", Resource: "arn:aws:s3:::a/*" }],
      },
    },
    { address: "r", type: "route", route_table: "rt", destination: "0.0.0.0/0", target_kind: "internet_gateway", target: "igw" },
  ],
  skipped: [{ address: "aws_lambda_function.x", type: "aws_lambda_function" }],
});
const okVerdict = () => ({
  version: 1,
  findings: [{ id: "f1", kind: "identity", subject: "role/r", action: "s3:GetObject", resource: "a", result: "allow", evidence: "S1" }],
});

test("valid documents pass", () => {
  assert.ok(graph(okGraph()), JSON.stringify(graph.errors));
  assert.ok(verdict(okVerdict()), JSON.stringify(verdict.errors));
  assert.ok(rules({ version: 1, rules: [] }), JSON.stringify(rules.errors));
  assert.ok(
    rules({
      version: 1,
      rules: [
        { id: "r1", kind: "allowed_regions", regions: ["eu-north-1"] },
        { id: "r2", kind: "no_public_path", bucket: "logs-*" },
        { id: "r3", kind: "ban_cross_account_principal", bucket: "a" },
        { id: "r4", kind: "allow_principal_action", principal: "arn:aws:iam::1:role/app-*", action: "s3:GetObject", bucket: "a" },
      ],
    }),
    JSON.stringify(rules.errors),
  );
});

test("version is required", () => {
  for (const [v, doc] of [[graph, okGraph()], [verdict, okVerdict()], [rules, { version: 1, rules: [] }]]) {
    delete doc.version;
    assert.equal(v(doc), false);
  }
});

test("unknown fields fail", () => {
  const g = okGraph(); g.extra = 1; assert.equal(graph(g), false);
  const g2 = okGraph(); g2.resources[0].extra = 1; assert.equal(graph(g2), false);
  const g3 = okGraph(); g3.resources[1].policy.Statement[0].Extra = 1; assert.equal(graph(g3), false);
  const v = okVerdict(); v.findings[0].extra = 1; assert.equal(verdict(v), false);
  assert.equal(rules({ version: 1, rules: [{ id: "x", kind: "no_public_path", bucket: "a", extra: 1 }] }), false);
});

test("unsupported resource type fails in graph", () => {
  const g = okGraph(); g.resources.push({ address: "x", type: "lambda_function" });
  assert.equal(graph(g), false);
});

test("verdict result words and kinds are closed", () => {
  for (const r of ["allow", "deny", "reachable", "unreachable", "unknown"]) {
    const v = okVerdict(); v.findings[0].result = r; assert.ok(verdict(v), r);
  }
  const bad = okVerdict(); bad.findings[0].result = "maybe"; assert.equal(verdict(bad), false);
  const badKind = okVerdict(); badKind.findings[0].kind = "other"; assert.equal(verdict(badKind), false);
});

test("rule patterns: one trailing wildcard only", () => {
  const r = (bucket) => rules({ version: 1, rules: [{ id: "x", kind: "no_public_path", bucket }] });
  assert.ok(r("a")); assert.ok(r("a*"));
  assert.equal(r("*a"), false); assert.equal(r("a*b"), false); assert.equal(r("a**"), false);
});

test("unknown rule kind fails", () => {
  assert.equal(rules({ version: 1, rules: [{ id: "x", kind: "shell", command: "ls" }] }), false);
});

test("private key header or AKIA string fails in every schema", () => {
  const g = okGraph(); g.resources[0].name = `x ${PEM} y`; assert.equal(graph(g), false);
  const g2 = okGraph(); g2.resources[0].name = FAKE_KEY; assert.equal(graph(g2), false);
  const g3 = okGraph(); g3.resources[1].policy.Statement[0].Sid = FAKE_KEY; assert.equal(graph(g3), false);
  const v = okVerdict(); v.findings[0].evidence = [PEM]; assert.equal(verdict(v), false);
  const v2 = okVerdict(); v2.findings[0].subject = FAKE_KEY; assert.equal(verdict(v2), false);
  assert.equal(rules({ version: 1, rules: [{ id: FAKE_KEY, kind: "no_public_path", bucket: "a" }] }), false);
  assert.equal(rules({ version: 1, rules: [{ id: "x", kind: "no_public_path", bucket: FAKE_KEY }] }), false);
});
