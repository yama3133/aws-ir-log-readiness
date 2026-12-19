# aws-ir-log-readiness

English | [日本語](README.ja.md)

Checks whether an AWS account is collecting the logs you need for security incident response. It works as a Claude Code skill and as a standalone script.

The checks follow the log sources described in the AWS Security Blog post "[Logging strategies for security incident response](https://aws.amazon.com/blogs/security/logging-strategies-for-security-incident-response/)". Each missing log is reported together with the question you could not answer during an incident.

The report and SKILL.md are currently in Japanese.

## Features

- Calls only the read-only AWS CLI operations listed in the script's allow list (`ALLOWED`). The real guarantee comes from IAM, so run it with a profile that has no write permissions.
- Needs only Python 3.9+ and AWS CLI v2 (no boto3). It follows your AWS CLI configuration, including endpoints and aliases.
- Prints a Markdown table or JSON. The output includes your account ID, the caller ARN, and resource names, so review it before sharing.

## Usage

```bash
python3 -I scripts/ir_log_readiness.py
```

```bash
python3 -I scripts/ir_log_readiness.py --profile readonly --regions ap-northeast-1,us-east-1 --format json
```

Without `--regions`, it checks your AWS CLI default Region and us-east-1. Use `--all-regions` to check every enabled Region.

Exit codes: 0 when nothing is missing, 1 when something is missing or could not be checked, and 2 when the script could not run (authentication error, AWS CLI not found).

### As a Claude Code skill

Place this folder in your skills folder.

```bash
git clone https://github.com/yama3133/aws-ir-log-readiness.git
ln -s "$(pwd)/aws-ir-log-readiness" ~/.claude/skills/aws-ir-log-readiness
```

Then ask Claude Code something like "Check whether this account has the logs we need for incident response."

## What it checks

| Layer | Check | Scope |
|---|---|---|
| Account | CloudTrail trail (all Regions, logging) | Account |
| Account | CloudTrail data events (S3, Lambda, DynamoDB) | Account |
| Account | AWS Config recording | Per Region |
| Network | VPC Flow Logs, Route 53 Resolver query logs | Per VPC |
| Network | Route 53 public DNS query logs | Per public hosted zone |
| Access | ALB access logs, AWS WAF logs | Per resource |
| Access | CloudFront standard logs (legacy and CloudWatch Logs delivery) | Per distribution |
| Access | S3 server access logs | Per bucket |
| Database | RDS / Aurora log exports | Per database |
| OS and apps | EC2 OS logs | Running instance count only (check manually) |

Not covered: subnet- or ENI-level flow logs, Classic Load Balancer and NLB access logs, which resources CloudTrail data events cover, log retention, and protection of the log buckets.

## Permissions

The AWS managed policy `SecurityAudit` should be enough (not yet verified).

## Tests

These tests check the decision logic without calling AWS.

```bash
python3 -m unittest discover -s tests
```

## License

[MIT](LICENSE)

This project is not affiliated with or endorsed by AWS.
