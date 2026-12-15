"""Environment variables (D1, D14) and DynamoDB keys shared by the adapters and the CDK stack."""

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass


@dataclass(frozen=True)
class Config:
    region: str
    lab_account_id: str
    allowlist_arns: tuple[str, ...]
    bedrock_model_id: str
    bedrock_region: str
    guardrail_id: str
    attacker_max_steps: int
    defender_max_steps: int
    max_tokens_per_invoke: int
    cloudtrail_poll_timeout_seconds: int
    replay_dataset_s3_path: str
    runs_table: str
    findings_table: str
    recommendations_table: str
    custody_table: str
    evidence_bucket: str
    decoy_bucket: str
    decoy_user_name: str
    decoy_key_secret: str
    operator_token_secret: str
    killswitch_param: str
    state_machine_arn: str
    athena_database: str
    athena_workgroup: str
    athena_cloudtrail_table: str
    athena_replay_table: str
    simulated_lab: bool

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> "Config":
        get = env.get
        return cls(
            region=get("AWS_DEFAULT_REGION", "us-east-1"),
            lab_account_id=get("LAB_ACCOUNT_ID", ""),
            allowlist_arns=tuple(json.loads(get("ALLOWLIST_ARNS", "[]"))),
            bedrock_model_id=get("BEDROCK_MODEL_ID", "us.anthropic.claude-haiku-4-5-20251001-v1:0"),
            bedrock_region=get("BEDROCK_REGION") or get("AWS_DEFAULT_REGION", "us-east-1"),
            guardrail_id=get("GUARDRAIL_ID", ""),
            attacker_max_steps=int(get("ATTACKER_MAX_STEPS", "10")),
            defender_max_steps=int(get("DEFENDER_MAX_STEPS", "20")),
            max_tokens_per_invoke=int(get("MAX_TOKENS_PER_INVOKE", "4096")),
            cloudtrail_poll_timeout_seconds=int(get("CLOUDTRAIL_POLL_TIMEOUT_SECONDS", "300")),
            replay_dataset_s3_path=get("REPLAY_DATASET_S3_PATH", ""),
            runs_table=get("RUNS_TABLE", "KintsugiRuns"),
            findings_table=get("FINDINGS_TABLE", "KintsugiFindings"),
            recommendations_table=get("RECOMMENDATIONS_TABLE", "KintsugiRecommendations"),
            custody_table=get("CUSTODY_TABLE", "KintsugiEvidenceChain"),
            evidence_bucket=get("EVIDENCE_BUCKET", ""),
            decoy_bucket=get("DECOY_BUCKET", ""),
            decoy_user_name=get("DECOY_USER_NAME", "kintsugi-decoy"),
            decoy_key_secret=get("DECOY_KEY_SECRET", "kintsugi/decoy-key"),
            operator_token_secret=get("OPERATOR_TOKEN_SECRET", "kintsugi/operator-token"),
            killswitch_param=get("KILLSWITCH_PARAM", "/kintsugi/killswitch"),
            state_machine_arn=get("STATE_MACHINE_ARN", ""),
            athena_database=get("ATHENA_DATABASE", "kintsugi"),
            athena_workgroup=get("ATHENA_WORKGROUP", "kintsugi"),
            athena_cloudtrail_table=get("ATHENA_CLOUDTRAIL_TABLE", "cloudtrail_logs"),
            athena_replay_table=get("ATHENA_REPLAY_TABLE", "cloudtrail_replay"),
            simulated_lab=get("SIMULATED_LAB") == "1",
        )


# Every table uses the "PK" and "SK" keys.
def pk(run_id: str) -> str:
    return f"RUN#{run_id}"


SK_METADATA = "METADATA"  # runs table
SK_EVIDENCE = "EVIDENCE"  # runs table


def sk_technique(phase: str, technique_id: str) -> str:  # runs table
    return f"TECHNIQUE#{phase}#{technique_id}"


def sk_finding(finding_id: str) -> str:
    return f"FINDING#{finding_id}"


def sk_recommendation(rec_id: str) -> str:
    return f"REC#{rec_id}"


def sk_custody(timestamp_iso: str, unique_id: str) -> str:
    return f"CUSTODY#{timestamp_iso}#{unique_id}"


def sk_decision(phase: str, step: int) -> str:  # runs table
    return f"DECISION#{phase}#{step:03d}"
