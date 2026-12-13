"""Tests para SSMKillSwitch (G2, tarea 2.4) usando mock de boto3 SSM."""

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
    """Crea un cliente SSM mock."""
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


def test_is_active_false_por_defecto():
    """Sin parámetro en SSM, is_active retorna False."""
    ssm = _make_mock_ssm(parameter_value="0")
    ks = _make_killswitch(ssm)
    assert ks.is_active() is False


def test_is_active_true_con_valor_1():
    """Con valor "1" en SSM, is_active retorna True."""
    ssm = _make_mock_ssm(parameter_value="1")
    ks = _make_killswitch(ssm)
    assert ks.is_active() is True


def test_is_active_false_quando_parametro_no_existe():
    """Si el parámetro no existe (ParameterNotFound), is_active retorna False."""
    ssm = _make_mock_ssm(raise_on_get=True)
    ks = _make_killswitch(ssm)
    assert ks.is_active() is False


def test_activate_guarda_valor_1():
    """activate() llama a put_parameter con Value="1"."""
    ssm = _make_mock_ssm()
    ks = _make_killswitch(ssm)
    ks.activate()

    ssm.put_parameter.assert_called_once()
    call_kwargs = ssm.put_parameter.call_args.kwargs
    assert call_kwargs["Name"] == "/kintsugi/killswitch-test"
    assert call_kwargs["Value"] == "1"
    assert call_kwargs["Type"] == "String"
    assert call_kwargs["Overwrite"] is True


def test_deactivate_guarda_valor_0():
    """deactivate() llama a put_parameter con Value="0"."""
    ssm = _make_mock_ssm()
    ks = _make_killswitch(ssm)
    ks.deactivate()

    ssm.put_parameter.assert_called_once()
    call_kwargs = ssm.put_parameter.call_args.kwargs
    assert call_kwargs["Value"] == "0"


def test_ciclo_activar_desactivar():
    """Activar y desactivar cambian el estado correctamente."""
    estado = {"valor": "0"}

    def get_parameter_side_effect(Name, **kwargs):
        return {"Parameter": {"Value": estado["valor"]}}

    def put_parameter_side_effect(Name, Value, **kwargs):
        estado["valor"] = Value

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
