# Kintsugi Defender — Project Structure Steering

## Directory Layout

```
kintsugi-defender-backend/
├── src/
│   ├── domain/                        # Pure domain layer — no AWS, no boto3
│   │   ├── entities/
│   │   │   ├── run.py                 # Run entity
│   │   │   ├── attack_technique.py   # Attack technique entity
│   │   │   ├── finding.py             # Finding entity
│   │   │   ├── recommendation.py      # Recommendation entity
│   │   │   └── evidence.py            # Evidence entity
│   │   └── ports/
│   │       ├── run_repository.py      # RunRepository Protocol
│   │       ├── reasoning_engine.py    # ReasoningEngine Protocol
│   │       ├── log_query_port.py      # LogQueryPort Protocol
│   │       ├── evidence_store.py      # EvidenceStore Protocol
│   │       ├── attack_tools_port.py   # AttackToolsPort Protocol
│   │       └── kill_switch_port.py    # KillSwitchPort Protocol
│   ├── application/                   # Use cases — no AWS, no boto3
│   │   ├── execute_attack.py
│   │   ├── investigate_incident.py
│   │   ├── generate_recommendation.py
│   │   ├── calculate_score.py
│   │   ├── verify_evidence.py
│   │   ├── approve_recommendation.py
│   │   └── apply_recommendations.py
│   ├── adapters/
│   │   ├── inbound/                   # Lambda handlers — translate AWS events to use case calls
│   │   │   ├── api_handler.py         # API Gateway HTTP API handler
│   │   │   └── task_handler.py        # Step Functions task handler
│   │   └── outbound/                  # AWS adapter implementations of the ports
│   │       ├── dynamo_run_repository.py
│   │       ├── bedrock_reasoning.py
│   │       ├── athena_log_query.py
│   │       ├── s3_evidence_store.py
│   │       ├── boto3_attack_tools.py
│   │       └── ssm_kill_switch.py
│   └── shared/
│       ├── config.py                  # Env var config (no business logic)
│       └── exceptions.py              # Custom domain exceptions
├── tests/
│   ├── unit/                          # Fakes only — no AWS credentials required
│   │   ├── fakes/
│   │   │   ├── fake_run_repository.py
│   │   │   ├── fake_reasoning_engine.py
│   │   │   ├── fake_log_query_port.py
│   │   │   ├── fake_evidence_store.py
│   │   │   ├── fake_attack_tools_port.py
│   │   │   └── fake_kill_switch_port.py
│   │   └── test_*.py
│   └── integration/                   # Requires real AWS credentials
│       └── test_*.py
├── infra/
│   ├── app.py                         # CDK app entry point
│   └── kintsugi_stack.py              # Single unified CDK stack
├── agents/
│   ├── code_review.md                 # Agent: code quality review
│   └── security_review.md            # Agent: security review
├── docs/
│   ├── api.md                         # REST API contract for the frontend team
│   └── scoring-formula.md             # Score formula documentation
├── scripts/
│   └── teardown.sh                    # Pre-destroy cleanup script
├── .kiro/
│   ├── steering/
│   │   ├── product.md
│   │   ├── tech.md
│   │   └── structure.md
│   ├── hooks/
│   │   └── compile-check.json
│   └── specs/
│       └── kintsugi-defender-backend/
├── pyproject.toml                     # Project metadata and dependencies
└── README.md
```

## Naming Conventions

- **Domain entities and ports**: named in Spanish using domain vocabulary (e.g., `RunInvestigacion`, not `Manager`, `Handler`, or `Service`).
- **Use cases**: named as verb phrases in English (e.g., `execute_attack`, `investigate_incident`).
- **Language**: all backend code — identifiers, comments, docstrings and log messages — is English. The
  only Spanish left is the wire contract the dashboard reads: HTTP response keys, enum `.value`
  strings and the `score_breakdown` keys.
- **Adapters and infrastructure**: named in English, descriptive of the AWS service they wrap.
- **Test files**: prefixed with `test_`, named after the module they test.
- **Fake implementations**: prefixed with `fake_`, mirror the port they implement.

## Layer Import Rules (enforced)

| Module | May import | Must NOT import |
|--------|-----------|----------------|
| `src/domain/` | stdlib, `src/domain/` | boto3, botocore, any AWS SDK, `src/application/`, `src/adapters/` |
| `src/application/` | `src/domain/`, `src/shared/`, stdlib | boto3, botocore, any AWS SDK, `src/adapters/` |
| `src/adapters/inbound/` | `src/application/`, `src/shared/`, stdlib, boto3 | `src/adapters/outbound/` directly |
| `src/adapters/outbound/` | `src/domain/`, `src/shared/`, stdlib, boto3 | `src/application/` |
| `src/shared/` | stdlib | any other `src/` layer |
| `infra/` | aws-cdk-lib, constructs | any `src/` layer |

## Key Correctness Properties

These five properties must hold at all times and are enforced by unit tests:

1. **Allowlist**: Every attacker action target ARN is on the allowlist before execution.
2. **Kill switch**: No attacker step executes when the kill switch is active.
3. **Evidence hash**: SHA-256 recalculated from S3 matches the stored manifest hash.
4. **Approval before apply**: Every applied recommendation has a recorded human approval entry.
5. **No boto3 in domain/application**: Verified by static analysis in CI.
