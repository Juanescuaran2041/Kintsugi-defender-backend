"""Tests for SSMKillSwitch (G2, task 2.4) with a boto3 SSM mock."""

from unittest.mock import MagicMock

import pytest

from src.adapters.outbound.ssm_kill_switch import SSMKillSwitch
from src.shared.config import Config
from src.shared.exceptions import KillSwitchActiveError


def _make_config() -> Config:
    return Config.from_env({
        "KILLSWITCH_PARAM": "/kintsugi/killswitch-test",
        "AWS_DEFAULT_REGION": "us-east-1",
    })


def _make_mock_ssm(parameter_value: str | None = None, raise_on_get: bool = False):
    """Builds a mock SSM client."""
    ssm = MagicMock()

    if raise_on_get:
        from botocore.exceptions import ClientError

        ssm.get_parameter.side_effect = ClientError(
            {"Error": {"Code": "ParameterNotFound", "Message": "Parameter not found"}},
            "GetParameter",
        )
    else:
        ssm.get_parameter.return_value = {
            "Parameter": {"Value": parameter_value or "0"}
        }

    ssm.put_parameter.return_value = {}
    return ssm


def _make_killswitch(ssm=None):
    config = _make_config()
    if ssm is None:
        ssm = _make_mock_ssm()
    return SSMKillSwitch(config, client=ssm)


def test_is_active_false_by_default():
    """With no parameter in SSM, is_active returns False."""
    ssm = _make_mock_ssm(parameter_value="0")
    ks = _make_killswitch(ssm)
    assert ks.is_active() is False


def test_is_active_true_with_value_1():
    """With value "1" in SSM, is_active returns True."""
    ssm = _make_mock_ssm(parameter_value="1")
    ks = _make_killswitch(ssm)
    assert ks.is_active() is True


def test_is_active_false_when_the_parameter_is_missing():
    """When the parameter is missing (ParameterNotFound), is_active returns False."""
    ssm = _make_mock_ssm(raise_on_get=True)
    ks = _make_killswitch(ssm)
    assert ks.is_active() is False


def test_activate_stores_value_1():
    """activate() calls put_parameter with Value="1"."""
    ssm = _make_mock_ssm()
    ks = _make_killswitch(ssm)
    ks.activate()

    ssm.put_parameter.assert_called_once()
    call_kwargs = ssm.put_parameter.call_args.kwargs
    assert call_kwargs["Name"] == "/kintsugi/killswitch-test"
    assert call_kwargs["Value"] == "1"
    assert call_kwargs["Type"] == "String"
    assert call_kwargs["Overwrite"] is True


def test_deactivate_stores_value_0():
    """deactivate() calls put_parameter with Value="0"."""
    ssm = _make_mock_ssm()
    ks = _make_killswitch(ssm)
    ks.deactivate()

    ssm.put_parameter.assert_called_once()
    call_kwargs = ssm.put_parameter.call_args.kwargs
    assert call_kwargs["Value"] == "0"


def test_activate_deactivate_cycle():
    """Activating and deactivating flip the state correctly."""
    status = {"valor": "0"}

    def get_parameter_side_effect(Name, **kwargs):
        return {"Parameter": {"Value": status["valor"]}}

    def put_parameter_side_effect(Name, Value, **kwargs):
        status["valor"] = Value

    ssm = MagicMock()
    ssm.get_parameter.side_effect = get_parameter_side_effect
    ssm.put_parameter.side_effect = put_parameter_side_effect

    ks = SSMKillSwitch(_make_config(), client=ssm)

    assert ks.is_active() is False
    ks.activate()
    assert ks.is_active() is True
    ks.deactivate()
    assert ks.is_active() is False


if __name__ == "__main__":
    import sys
    sys.exit(pytest.main([__file__, "-v"]))
