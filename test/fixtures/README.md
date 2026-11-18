# Plan fixtures (DM3-886)

Terraform plan JSON, trimmed to the v1 resource types plus one skipped type (`aws_cloudwatch_log_group`) in `passing/`.
Policies are JSON strings, as in a real plan. No account, no network.

Trimming: `aws_subnet.after.route_table_id` stands in for `aws_route_table_association`, which is outside the v1 set.

| Fixture | Shape | Expected verdict |
|---------|-------|------------------|
| `passing/` | Private subnet, gateway endpoint route to S3, role allowed `s3:GetObject`, bucket policy names only that role, SCP that denies only `s3:DeleteBucket` | role `allow`, subnet to S3 `reachable`, no public or cross-account path |
| `failing/` | Route `0.0.0.0/0` to an internet gateway, bucket policy allows account `222222222222` `s3:GetObject` | cross-account `allow`, internet route present |

`test/helpers/plan-to-graph.js` is a stand-in normalizer for these fixtures until the loader (DM3-887) lands. Replace it then.
