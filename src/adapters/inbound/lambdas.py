"""AWS Lambda entry points: build the real adapters and dispatch.

``api`` serves the HTTP API; ``task`` runs the Step Functions states.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
from datetime import datetime, timezone, timedelta
from functools import lru_cache
from typing import Any

import boto3
from botocore.config import Config as BotoConfig
from botocore.exceptions import ClientError

from src.adapters.inbound.api_handler import ApiHandler
from src.adapters.inbound.task_handler import TaskHandler
from src.adapters.outbound.athena_log_query import AthenaLogQuery
from src.adapters.outbound.bedrock_chat import BedrockChat
from src.adapters.outbound.bedrock_reasoning import BedrockReasoning
from src.adapters.outbound.external_llm import WithFallback
from src.adapters.outbound.boto3_attack_tools import Boto3AttackTools
from src.adapters.outbound.dynamo_run_repository import DynamoRunRepository
from src.adapters.outbound.s3_evidence_store import S3EvidenceStore
from src.adapters.outbound.simulated_lab import SimulatedLab
from src.adapters.outbound.ssm_kill_switch import SSMKillSwitch
from src.shared.config import Config

logging.getLogger().setLevel(logging.INFO)


class _BedrockRole:
    """Warm Lambda instances can outlive STS credentials."""

    def __init__(self, role, options):
        self.role = role
        self.options = options
        self.client = None

    def converse(self, **kwargs):
        if self.client is None or self.expires <= datetime.now(timezone.utc) + timedelta(minutes=2):
            credentials = boto3.client("sts").assume_role(
                RoleArn=self.role, RoleSessionName="KintsugiNova"
            )["Credentials"]
            self.client = boto3.client(
                "bedrock-runtime", **self.options,
                aws_access_key_id=credentials["AccessKeyId"],
                aws_secret_access_key=credentials["SecretAccessKey"],
                aws_session_token=credentials["SessionToken"],
            )
            self.expires = credentials["Expiration"]
        return self.client.converse(**kwargs)


def _bedrock(**options):
    role = os.environ.get("BEDROCK_ROLE_ARN")
    return _BedrockRole(role, options) if role else boto3.client("bedrock-runtime", **options)


def _llm(config):
    """Bedrock, with the external provider from ``LLM_SECRET_ID`` as fallback."""
    client = _bedrock(
        region_name=config.bedrock_region,
        config=BotoConfig(retries={"max_attempts": 1}),
    )
    secret = os.environ.get("LLM_SECRET_ID")
    if secret:
        client = WithFallback(client, boto3.client("secretsmanager"), secret)
    return BedrockReasoning(config, client=client)


@lru_cache(maxsize=None)
def _adapters() -> dict[str, Any]:
    config = Config.from_env()
    repo = DynamoRunRepository(config)
    # The lab (real or simulated) is both the attacker and the remediator.
    lab = SimulatedLab(config, repo) if config.simulated_lab else Boto3AttackTools(config)
    return {
        "config": config,
        "repo": repo,
        "lab": lab,
        "kill_switch": SSMKillSwitch(config),
        "evidence": S3EvidenceStore(config),
        "llm": _llm(config),
        "logs": AthenaLogQuery(config, expected_events=5),  # catalog: 5 techniques
    }


@lru_cache(maxsize=None)
def _operator_token() -> str:
    secrets = boto3.client("secretsmanager")
    return secrets.get_secret_value(SecretId=_adapters()["config"].operator_token_secret)["SecretString"]


def _validate_token(token: str | None) -> bool:
    return token is not None and hmac.compare_digest(token.encode(), _operator_token().encode())


def _start_execution(payload: dict) -> str:
    return boto3.client("stepfunctions").start_execution(
        stateMachineArn=_adapters()["config"].state_machine_arn,
        name=payload["run_id"],
        input=json.dumps(payload),
    )["executionArn"]


def _resume(task_token: str) -> None:
    try:
        boto3.client("stepfunctions").send_task_success(taskToken=task_token, output="{}")
    except ClientError as exc:
        # Two decisions can resume at once: the second one arrives too late.
        if exc.response["Error"]["Code"] not in ("TaskDoesNotExist", "TaskTimedOut", "InvalidToken"):
            raise


@lru_cache(maxsize=None)
def _api_handler() -> ApiHandler:
    a = _adapters()
    # The chat answers inside a 29s request, so both hops are kept short:
    # 4s for Bedrock, 20s for the provider and no wait before a retry.
    client: Any = _bedrock(
        region_name=a["config"].bedrock_region,
        config=BotoConfig(connect_timeout=2, read_timeout=4, retries={"total_max_attempts": 1}),
    )
    review_explainer = BedrockReasoning(a["config"], client)
    secret = os.environ.get("LLM_SECRET_ID")
    if secret:
        client = WithFallback(
            client, boto3.client("secretsmanager"), secret, timeout=20, retry_wait=0
        )
    return ApiHandler(
        a["repo"], a["kill_switch"], a["evidence"], _start_execution, _validate_token,
        a["llm"], a["logs"], a["lab"], chat_engine=BedrockChat(a["config"], client), resume_workflow=_resume,
        review_explainer=review_explainer,
    )


@lru_cache(maxsize=None)
def _task_handler() -> TaskHandler:
    a = _adapters()
    return TaskHandler(
        a["repo"], a["kill_switch"], a["config"], a["llm"], a["lab"], a["logs"], a["lab"], a["evidence"],
    )


def api(event: dict, context: Any) -> dict:
    return _api_handler().lambda_handler(event, context)


def task(event: dict, context: Any) -> dict:
    """Exceptions bubble up as-is so Step Functions can retry or catch them."""
    handler = _task_handler()
    lab = _adapters()["lab"]
    if isinstance(lab, SimulatedLab):
        lab.set_run_id(event["run_id"])
    response = handler.dispatch(event["action"], event)
    if response["statusCode"] != 200:
        raise RuntimeError(response["body"])
    return {"run_id": event["run_id"]}

