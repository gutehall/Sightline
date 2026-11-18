// Test-only stand-in for the Terraform loader (DM3-887). Handles only the fields the
// fixtures use. Replace with the real loader when it exists.
import { readFileSync } from "node:fs";

const MAP = {
  aws_s3_bucket: "s3_bucket",
  aws_s3_bucket_policy: "s3_bucket_policy",
  aws_iam_role: "iam_role",
  aws_iam_role_policy: "iam_policy",
  aws_iam_policy: "iam_policy",
  aws_iam_role_policy_attachment: "iam_policy_attachment",
  aws_security_group: "security_group",
  aws_subnet: "subnet",
  aws_route_table: "route_table",
  aws_route: "route",
  aws_nat_gateway: "nat_gateway",
  aws_internet_gateway: "internet_gateway",
  aws_vpc_endpoint: "vpc_gateway_endpoint",
};

const change = (actions) => (actions.includes("delete") ? "delete" : actions.includes("create") ? "create" : actions.includes("update") ? "update" : "no-op");
const drop = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined));

function convert(rc) {
  const a = rc.change.after ?? {};
  const base = { address: rc.address, change: change(rc.change.actions) };
  switch (rc.type) {
    case "aws_s3_bucket": return drop({ ...base, type: "s3_bucket", name: a.bucket, arn: a.arn });
    case "aws_s3_bucket_policy": return { ...base, type: "s3_bucket_policy", bucket: a.bucket, policy: JSON.parse(a.policy) };
    case "aws_iam_role": return drop({ ...base, type: "iam_role", name: a.name, arn: a.arn, assume_role_policy: a.assume_role_policy && JSON.parse(a.assume_role_policy) });
    case "aws_iam_role_policy": return drop({ ...base, type: "iam_policy", name: a.name, role: a.role, policy: JSON.parse(a.policy) });
    case "aws_subnet": return drop({ ...base, type: "subnet", id: a.id, vpc_id: a.vpc_id, cidr_block: a.cidr_block, availability_zone: a.availability_zone, route_table: a.route_table_id });
    case "aws_route_table": return drop({ ...base, type: "route_table", id: a.id, vpc_id: a.vpc_id });
    case "aws_internet_gateway": return drop({ ...base, type: "internet_gateway", id: a.id, vpc_id: a.vpc_id });
    case "aws_vpc_endpoint":
      if (a.vpc_endpoint_type !== "Gateway") return null;
      return drop({ ...base, type: "vpc_gateway_endpoint", id: a.id, vpc_id: a.vpc_id, service: a.service_name, route_tables: a.route_table_ids });
    case "aws_route": {
      const [target_kind, target] = a.gateway_id ? ["internet_gateway", a.gateway_id]
        : a.nat_gateway_id ? ["nat_gateway", a.nat_gateway_id]
        : a.vpc_endpoint_id ? ["vpc_gateway_endpoint", a.vpc_endpoint_id] : ["other", undefined];
      return drop({ ...base, type: "route", route_table: a.route_table_id, destination: a.destination_cidr_block ?? a.destination_prefix_list_id, target_kind, target });
    }
    default: return undefined;
  }
}

export function loadPlan(planPath, scpPath) {
  const plan = JSON.parse(readFileSync(planPath, "utf8"));
  const resources = [];
  const skipped = [];
  for (const rc of plan.resource_changes) {
    const r = convert(rc);
    if (r) resources.push(r);
    else skipped.push({ address: rc.address, type: rc.type });
  }
  const graph = { version: 1, source: { kind: "terraform" }, resources, skipped };
  if (scpPath) graph.scp = JSON.parse(readFileSync(scpPath, "utf8"));
  return graph;
}

export { MAP };
