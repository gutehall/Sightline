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
const FAKE_TEMP_KEY = "ASIA" + "ABCDEFGHIJKLMNOP";
const PEM = "-----BEGIN RSA PRIVATE KEY-----";

const bucket = () => ({ address: "aws_s3_bucket.a", type: "s3_bucket", name: "a" });
const okGraph = () => ({
  version: 1,
  source: { kind: "terraform" },
  resources: [
    bucket(),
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

test("require_path takes a service and a subnet pattern and nothing else", () => {
  assert.ok(rules({ version: 1, rules: [{ id: "p", kind: "require_path", service: "kms", subnet: "aws_subnet.private*" }] }), JSON.stringify(rules.errors));
  assert.equal(rules({ version: 1, rules: [{ id: "p", kind: "require_path", service: "rds", subnet: "a" }] }), false);
  assert.equal(rules({ version: 1, rules: [{ id: "p", kind: "require_path", service: "kms" }] }), false);
  assert.equal(rules({ version: 1, rules: [{ id: "p", kind: "require_path", service: "kms", subnet: "a", bucket: "b" }] }), false);
});

test("unknown rule kind fails", () => {
  assert.equal(rules({ version: 1, rules: [{ id: "x", kind: "shell", command: "ls" }] }), false);
});

test("private key header or AKIA string fails in every schema", () => {
  const g = okGraph(); g.resources[0].name = `x ${PEM} y`; assert.equal(graph(g), false);
  const g2 = okGraph(); g2.resources[0].name = FAKE_KEY; assert.equal(graph(g2), false);
  const g3 = okGraph(); g3.resources[1].policy.Statement[0].Sid = FAKE_KEY; assert.equal(graph(g3), false);
  const g4 = okGraph(); g4.resources[0].name = FAKE_TEMP_KEY; assert.equal(graph(g4), false);
  const v3 = okVerdict(); v3.findings[0].subject = FAKE_TEMP_KEY; assert.equal(verdict(v3), false);
  assert.equal(rules({ version: 1, rules: [{ id: "x", kind: "no_public_path", bucket: FAKE_TEMP_KEY }] }), false);
  const v = okVerdict(); v.findings[0].evidence = [PEM]; assert.equal(verdict(v), false);
  const v2 = okVerdict(); v2.findings[0].subject = FAKE_KEY; assert.equal(verdict(v2), false);
  assert.equal(rules({ version: 1, rules: [{ id: FAKE_KEY, kind: "no_public_path", bucket: "a" }] }), false);
  assert.equal(rules({ version: 1, rules: [{ id: "x", kind: "no_public_path", bucket: FAKE_KEY }] }), false);
});

// ---- v2 ----

const kmsKey = () => ({ address: "aws_kms_key.k", type: "kms_key", id: "k-1", arn: "arn:aws:kms:eu-north-1:1:key/k-1", policy: { Statement: [{ Sid: "A", Effect: "Allow", Principal: { AWS: "arn:aws:iam::1:root" }, Action: "kms:*", Resource: "*" }] } });
const secret = () => ({ address: "aws_secretsmanager_secret.s", type: "secret", name: "app/db", arn: "arn:aws:secretsmanager:eu-north-1:1:secret:app/db-AbCdEf", policy: { Statement: [{ Effect: "Deny", Principal: "*", Action: "secretsmanager:GetSecretValue", Resource: "*" }] } });
const table = () => ({ address: "aws_dynamodb_table.t", type: "dynamodb_table", name: "orders", arn: "arn:aws:dynamodb:eu-north-1:1:table/orders" });
const acl = () => ({
  address: "aws_network_acl.a", type: "network_acl", id: "acl-1", vpc_id: "vpc-1", subnets: ["subnet-1"], stated_directions: ["ingress", "egress"],
  entries: [
    { rule_number: 100, direction: "egress", action: "allow", protocol: "tcp", cidr_block: "0.0.0.0/0", from_port: 443, to_port: 443 },
    { rule_number: 100, direction: "ingress", action: "allow", protocol: "tcp", cidr_block: "0.0.0.0/0", from_port: 1024, to_port: 65535 },
    { direction: "egress", partial: true },
  ],
});
const v2Graph = () => ({ ...okGraph(), resources: [kmsKey(), secret(), table(), acl()] });

test("a prefix list node validates and takes only its own fields", () => {
  const g = okGraph();
  g.resources.push({ address: "aws_ec2_managed_prefix_list.corp", type: "prefix_list", id: "pl-0a", name: "corp", cidrs: ["10.1.0.0/16"] });
  assert.ok(graph(g), JSON.stringify(graph.errors));
  g.resources[g.resources.length - 1].subnets = ["s"];
  assert.equal(graph(g), false);
});

test("v2 graph nodes validate: KMS keys, secrets, tables, network ACLs", () => {
  assert.ok(graph(v2Graph()), JSON.stringify(graph.errors));
  const g = okGraph();
  g.resources.push(kmsKey(), secret(), table(), acl());
  assert.ok(graph(g), "v1 and v2 nodes in one graph: " + JSON.stringify(graph.errors));
});

test("a v1 document still validates", () => {
  assert.ok(graph(okGraph()) && verdict(okVerdict()) && rules({ version: 1, rules: [] }));
});

test("v2 nodes reject unknown fields, bad values, and secret-shaped strings", () => {
  for (const [name, mutate] of [
    ["key extra field", (g) => { g.resources[0].extra = 1; }],
    ["secret extra field", (g) => { g.resources[1].extra = 1; }],
    ["table extra field", (g) => { g.resources[2].extra = 1; }],
    ["acl extra field", (g) => { g.resources[3].extra = 1; }],
    ["acl entry extra field", (g) => { g.resources[3].entries[0].extra = 1; }],
    ["acl entry bad direction", (g) => { g.resources[3].entries[0].direction = "both"; }],
    ["acl entry bad action", (g) => { g.resources[3].entries[0].action = "reject"; }],
    ["acl entry rule number zero", (g) => { g.resources[3].entries[0].rule_number = 0; }],
    ["acl entry port out of range", (g) => { g.resources[3].entries[0].to_port = 70000; }],
    ["acl bad stated direction", (g) => { g.resources[3].stated_directions = ["sideways"]; }],
    ["key policy unknown field", (g) => { g.resources[0].policy.Statement[0].Extra = 1; }],
    ["secret key header in a name", (g) => { g.resources[1].name = PEM; }],
    ["table AKIA in a name", (g) => { g.resources[2].name = FAKE_KEY; }],
    ["acl AKIA in a cidr", (g) => { g.resources[3].entries[0].cidr_block = FAKE_KEY; }],
    ["key policy AKIA sid", (g) => { g.resources[0].policy.Statement[0].Sid = FAKE_KEY; }],
  ]) {
    const g = v2Graph();
    mutate(g);
    assert.equal(graph(g), false, name);
  }
});

test("the verdict schema allows the v2 actions and the new evidence layers", () => {
  for (const action of ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey", "secretsmanager:GetSecretValue", "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:Scan", "s3:ListBucket", "reach-s3", "no_public_path"]) {
    const v = okVerdict();
    v.findings[0].action = action;
    v.findings[0].evidence = ["session:Deny1", "rcp:not-applied", "network-acl:aws_network_acl.a", "key:policy-absent"];
    assert.ok(verdict(v), `${action}: ${JSON.stringify(verdict.errors)}`);
  }
  for (const action of ["kms:ScheduleKeyDeletion", "ec2:RunInstances", "s3:GetObject ", "Kms:Decrypt", "dynamodb:*"]) {
    const v = okVerdict();
    v.findings[0].action = action;
    assert.equal(verdict(v), false, action);
  }
  const bad = okVerdict();
  bad.findings[0].action = FAKE_KEY;
  assert.equal(verdict(bad), false);
});

test("the rule schema names the v2 actions with no new rule kind", () => {
  const rule = (extra) => ({ version: 1, rules: [{ id: "x", kind: "allow_principal_action", principal: "arn:aws:iam::1:role/app*", ...extra }] });
  for (const action of ["kms:Decrypt", "secretsmanager:GetSecretValue", "dynamodb:Scan", "s3:GetObject"]) {
    assert.ok(rules(rule({ action, resource: "data-*" })), `${action}: ${JSON.stringify(rules.errors)}`);
  }
  assert.ok(rules(rule({ action: "s3:GetObject", bucket: "b" })));
  assert.equal(rules(rule({ action: "kms:Decrypt" })), false, "a resource or bucket is required");
  assert.equal(rules(rule({ action: "kms:ScheduleKeyDeletion", resource: "k" })), false);
  assert.equal(rules({ version: 1, rules: [{ id: "x", kind: "no_such_kind", resource: "k" }] }), false);
});
