# Kintsugi Defender — Tech Steering

## Stack

| Layer | Technology |
|-------|-----------|
| Runtime | Python 3.12 |
| AI Agents | Fixed-order attacker; defender uses Bedrock `converse` |
| LLM | Amazon Bedrock — Claude Haiku 4.5 (`us.anthropic.claude-haiku-4-5-20251001-v1:0`), model ID configurable via `BEDROCK_MODEL_ID` env var |
| Orchestration | AWS Step Functions Standard Workflow (required for `waitForTaskToken` human approval) |
| API | Amazon API Gateway HTTP API + AWS Lambda |
| Log Source | AWS CloudTrail (management events + data events on decoy bucket) |
| Log Query | Amazon Athena with partition projection |
| Evidence Storage | Amazon S3 with Object Lock (governance mode) |
| Run Repository | Amazon DynamoDB |
| Kill Switch | AWS SSM Parameter Store or DynamoDB flag |
| Guardrails | Amazon Bedrock Guardrails |
| Infrastructure | AWS CDK in Python (single unified stack) |
| Events | Amazon EventBridge (optional internal routing) |
| Default region | `us-east-1`, configurable via `AWS_DEFAULT_REGION` env var |

## Architecture: Light Hexagonal

The codebase follows a strict layered hexagonal architecture. The import rules below are enforced and must not be violated.

```
src/
  domain/           # Pure domain: entities and port interfaces (typing.Protocol)
  application/      # Use cases: orchestrate domain through ports
  adapters/
    inbound/        # Lambda handlers for API Gateway and Step Functions tasks
    outbound/       # AWS adapter implementations of the ports
  shared/           # Config (env vars), exceptions, constants
infra/              # AWS CDK stack (Python)
tests/
  unit/             # Domain + application tested with port fakes, no AWS
  integration/      # Adapter tests against real AWS
```

### Import Rules

- `src/domain/` — zero external dependencies. No boto3, no botocore, no AWS SDK of any kind.
- `src/application/` — may import `src/domain/` only. No boto3, no botocore, no AWS SDK.
- `src/adapters/inbound/` — may import `src/application/` and `src/shared/`.
- `src/adapters/outbound/` — may import `src/domain/`, `src/shared/`, and boto3/botocore.
- `src/shared/` — no imports from other `src/` layers.
- `infra/` — CDK only; no application code.

Violations of these rules are considered bugs, not style issues.

## Configuration via Environment Variables

All tuneable parameters are set via environment variables. Never hardcode limits, model IDs, region, or thresholds.

| Variable | Purpose | Default |
|----------|---------|---------|
| `BEDROCK_MODEL_ID` | Bedrock model for both agents | `us.anthropic.claude-haiku-4-5-20251001-v1:0` |
| `AWS_DEFAULT_REGION` | Deployment region | `us-east-1` |
| `LAB_ACCOUNT_ID` | Expected lab account ID for allowlist validation | required |
| `ATTACKER_MAX_STEPS` | Max steps per attacker execution | `10` |
| `DEFENDER_MAX_STEPS` | Max steps per defender execution | `20` |
| `MAX_TOKENS_PER_INVOKE` | Max Bedrock tokens per invocation | `4096` |
| `CLOUDTRAIL_POLL_TIMEOUT_SECONDS` | CloudTrail polling timeout in live mode | `300` |
| `REPLAY_DATASET_S3_PATH` | S3 URI of the replay log dataset | required in replay mode |
| `BUDGET_ALERT_THRESHOLD_USD` | Monthly spend alert threshold | `10` |

## Development Environment

The primary development environment is Windows with PowerShell. Where shell scripts are used (e.g., `scripts/teardown.sh`), provide a PowerShell equivalent or note the commands inline.

Use `python -m pytest tests/unit/` to run unit tests. Unit tests must complete without AWS credentials or network access to external services.

## Closed Attack Catalog

The attacker is restricted to exactly these five techniques. An LLM picks the order (T1078.004 first); the code validates and logs every decision. This list is also the fallback order:

1. **T1078.004** — Use of leaked IAM access key from a low-privilege user
2. **T1087.004** — Account discovery (`sts:GetCallerIdentity`, `iam:ListUsers`)
3. **T1526** — Cloud service discovery (`s3:ListBuckets`)
4. **T1530** — Data from cloud storage (`s3:GetObject` on decoy bucket)
5. **Privilege escalation attempt** — `iam:AttachUserPolicy` → must result in `AccessDenied`

No technique outside this list may be executed. Any attempt to execute an unlisted technique must be blocked and logged.
