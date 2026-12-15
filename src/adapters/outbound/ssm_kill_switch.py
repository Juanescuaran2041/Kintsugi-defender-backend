"""SSM adapter for KillSwitchPort (G2, task 2.4).

Keeps the kill switch state in AWS SSM Parameter Store. The parameter is created
under the name configured in `config.killswitch_param` (`/kintsugi/killswitch` by
default).

- Value "1": kill switch on (every run is interrupted).
- Value "0", or no parameter at all: kill switch off.

D2: kill switch in SSM.
"""

from __future__ import annotations

import logging
from typing import Any

import boto3
from botocore.exceptions import ClientError

from src.domain.ports.kill_switch_port import KillSwitchPort
from src.shared.config import Config

logger = logging.getLogger(__name__)

VALUE_ACTIVE = "1"
VALUE_INACTIVE = "0"


class SSMKillSwitch(KillSwitchPort):
    """KillSwitchPort implemented on SSM Parameter Store."""

    def __init__(self, config: Config, client: Any | None = None) -> None:
        self._config = config
        self._param_name = config.killswitch_param
        self._client = client or boto3.client("ssm", region_name=config.region)

    # --- KillSwitchPort -------------------------------------------------

    def is_active(self) -> bool:
        """Returns True when the kill switch is on in SSM."""
        try:
            resp = self._client.get_parameter(Name=self._param_name, WithDecryption=False)
            value = resp["Parameter"]["Value"]
            return value == VALUE_ACTIVE
        except ClientError as exc:
            error_code = exc.response.get("Error", {}).get("Code", "")
            if error_code == "ParameterNotFound":
                # No parameter at all means the kill switch is off.
                return False
            logger.error(
                "Failed reading the kill switch from SSM: %s",
                exc.response.get("Error", {}).get("Message", str(exc)),
            )
            return False

    def activate(self) -> None:
        """Turns the kill switch on by setting the parameter to "1"."""
        self._client.put_parameter(
            Name=self._param_name,
            Value=VALUE_ACTIVE,
            Type="String",
            Overwrite=True,
        )
        logger.info("Kill switch turned on in SSM: %s", self._param_name)

    def deactivate(self) -> None:
        """Turns the kill switch off by setting the parameter to "0"."""
        self._client.put_parameter(
            Name=self._param_name,
            Value=VALUE_INACTIVE,
            Type="String",
            Overwrite=True,
        )
        logger.info("Kill switch turned off in SSM: %s", self._param_name)
