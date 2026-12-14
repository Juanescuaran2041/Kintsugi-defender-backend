"""Puntos de entrada de AWS Lambda: construye los adaptadores reales y despacha.

``api``  atiende la HTTP API; ``task`` ejecuta los estados de Step Functions.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
from functools import lru_cache
from typing import Any

import boto3
from botocore.config import Config as BotoConfig
from botocore.exceptions import ClientError

from src.adapters.inbound.api_handler import ApiHandler
from src.adapters.inbound.task_handler import TaskHandler
from src.adapters.outbound.athena_log_query import AthenaLogQuery
from src.adapters.outbound.bedrock_reasoning import BedrockReasoning
from src.adapters.outbound.external_llm import ConRespaldo
from src.adapters.outbound.boto3_attack_tools import Boto3AttackTools
from src.adapters.outbound.dynamo_run_repository import DynamoRunRepository
from src.adapters.outbound.s3_evidence_store import S3EvidenceStore
from src.adapters.outbound.simulated_lab import SimulatedLab
from src.adapters.outbound.ssm_kill_switch import SSMKillSwitch
from src.shared.config import Config

logging.getLogger().setLevel(logging.INFO)


def _llm(config):
    """Bedrock, con el proveedor externo de ``LLM_SECRET_ID`` como respaldo."""
    cliente = boto3.client(
        "bedrock-runtime", region_name=config.bedrock_region,
        config=BotoConfig(retries={"max_attempts": 1}),
    )
    secreto = os.environ.get("LLM_SECRET_ID")
    if secreto:
        cliente = ConRespaldo(cliente, boto3.client("secretsmanager"), secreto)
    return BedrockReasoning(config, client=cliente)


@lru_cache(maxsize=None)
def _adaptadores() -> dict[str, Any]:
    config = Config.from_env()
    repo = DynamoRunRepository(config)
    # El laboratorio (real o simulado) es a la vez atacante y remediador.
    lab = SimulatedLab(config, repo) if config.simulated_lab else Boto3AttackTools(config)
    return {
        "config": config,
        "repo": repo,
        "lab": lab,
        "kill_switch": SSMKillSwitch(config),
        "evidence": S3EvidenceStore(config),
        "llm": _llm(config),
        "logs": AthenaLogQuery(config, eventos_esperados=5),  # catálogo: 5 técnicas
    }


@lru_cache(maxsize=None)
def _token_operador() -> str:
    secretos = boto3.client("secretsmanager")
    return secretos.get_secret_value(SecretId=_adaptadores()["config"].operator_token_secret)["SecretString"]


def _validar_token(token: str | None) -> bool:
    return token is not None and hmac.compare_digest(token.encode(), _token_operador().encode())


def _iniciar_ejecucion(entrada: dict) -> str:
    return boto3.client("stepfunctions").start_execution(
        stateMachineArn=_adaptadores()["config"].state_machine_arn,
        name=entrada["run_id"],
        input=json.dumps(entrada),
    )["executionArn"]


def _reanudar(task_token: str) -> None:
    try:
        boto3.client("stepfunctions").send_task_success(taskToken=task_token, output="{}")
    except ClientError as exc:
        # Dos decisiones simultáneas pueden reanudar a la vez: la segunda llega tarde.
        if exc.response["Error"]["Code"] not in ("TaskDoesNotExist", "TaskTimedOut", "InvalidToken"):
            raise


@lru_cache(maxsize=None)
def _api_handler() -> ApiHandler:
    a = _adaptadores()
    return ApiHandler(
        a["repo"], a["kill_switch"], a["evidence"], _iniciar_ejecucion, _validar_token,
        a["llm"], a["logs"], a["lab"], resume_workflow=_reanudar,
    )


@lru_cache(maxsize=None)
def _task_handler() -> TaskHandler:
    a = _adaptadores()
    return TaskHandler(
        a["repo"], a["kill_switch"], a["config"], a["llm"], a["lab"], a["logs"], a["lab"], a["evidence"],
    )


def api(event: dict, context: Any) -> dict:
    return _api_handler().lambda_handler(event, context)


def task(event: dict, context: Any) -> dict:
    """Las excepciones salen tal cual para que Step Functions las reintente o capture."""
    handler = _task_handler()
    lab = _adaptadores()["lab"]
    if isinstance(lab, SimulatedLab):
        lab.set_run_id(event["run_id"])
    respuesta = handler.dispatch(event["action"], event)
    if respuesta["statusCode"] != 200:
        raise RuntimeError(respuesta["body"])
    return {"run_id": event["run_id"]}

