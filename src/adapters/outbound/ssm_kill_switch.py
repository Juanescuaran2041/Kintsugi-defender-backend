"""Adaptador SSM para KillSwitchPort (G2, tarea 2.4).

Almacena el estado del kill switch en AWS SSM Parameter Store.
El parámetro se crea con el nombre configurado en `config.killswitch_param`
(por defecto `/kintsugi/killswitch`).

- Valor "1": kill switch activado (todos los runs se interrumpen).
- Valor "0" o parámetro inexistente: kill switch desactivado.

D2: Kill switch en SSM.
"""

from __future__ import annotations

import logging
from typing import Any

import boto3
from botocore.exceptions import ClientError

from src.domain.ports.kill_switch_port import KillSwitchPort
from src.shared.config import Config

logger = logging.getLogger(__name__)

VALOR_ACTIVO = "1"
VALOR_INACTIVO = "0"


class SSMKillSwitch(KillSwitchPort):
    """Implementación de KillSwitchPort sobre SSM Parameter Store."""

    def __init__(self, config: Config, client: Any | None = None) -> None:
        self._config = config
        self._param_name = config.killswitch_param
        self._client = client or boto3.client("ssm", region_name=config.region)

    # --- KillSwitchPort -------------------------------------------------

    def is_active(self) -> bool:
        """Retorna True si el kill switch está activo en SSM."""
        try:
            resp = self._client.get_parameter(Name=self._param_name, WithDecryption=False)
            valor = resp["Parameter"]["Value"]
            return valor == VALOR_ACTIVO
        except ClientError as exc:
            error_code = exc.response.get("Error", {}).get("Code", "")
            if error_code == "ParameterNotFound":
                # Parámetro inexistente = kill switch desactivado.
                return False
            logger.error(
                "Error consultando kill switch en SSM: %s",
                exc.response.get("Error", {}).get("Message", str(exc)),
            )
            return False

    def activate(self) -> None:
        """Activa el kill switch estableciendo el parámetro en "1"."""
        self._client.put_parameter(
            Name=self._param_name,
            Value=VALOR_ACTIVO,
            Type="String",
            Overwrite=True,
        )
        logger.info("Kill switch activado en SSM: %s", self._param_name)

    def deactivate(self) -> None:
        """Desactiva el kill switch estableciendo el parámetro en "0"."""
        self._client.put_parameter(
            Name=self._param_name,
            Value=VALOR_INACTIVO,
            Type="String",
            Overwrite=True,
        )
        logger.info("Kill switch desactivado en SSM: %s", self._param_name)
