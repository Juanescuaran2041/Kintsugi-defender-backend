import json
from unittest.mock import Mock

import pytest

from src.application.predict_review import MODEL, predict_review, probability
from src.shared.exceptions import InfrastructureError, ValidationError
from tests.unit.test_api_handler import _event, _make_handler

EXAMPLE = {"mfa_percent": 60, "unencrypted_percent": 25, "key_age_days": 120}


def test_prediction_matches_sagemaker_sample():
    sample = MODEL["sample"]
    assert probability(sample["inputs"]) == pytest.approx(sample["probability"])
    assert MODEL["metrics"]["roc_auc"] > 0.7


@pytest.mark.parametrize("bad", [None, True, -1, 101, 2.4, "5", float("nan")])
def test_invalid_input(bad):
    with pytest.raises(ValidationError):
        predict_review({**EXAMPLE, "mfa_percent": bad}, None)


def test_review_uses_auth_and_does_not_start_a_run():
    handler, _, _, starts = _make_handler()
    def post(data, token="operator-token"):
        return handler.lambda_handler(_event("POST", "/review", data, token), None)
    assert post(EXAMPLE, None)["statusCode"] == 401
    for item in ({}, [], dict(EXAMPLE, extra=0), dict(EXAMPLE, key_age_days=366)):
        assert post(item)["statusCode"] == 400
    result = post(EXAMPLE)
    assert result["statusCode"] == 200
    assert json.loads(result["body"])["synthetic"]
    assert not starts


def test_advice_tracks_largest_change_and_survives_bedrock_failure():
    llm = Mock()
    llm.invoke.return_value = "Así proteges el acceso."
    weak = predict_review(dict(EXAMPLE, mfa_percent=5), llm)
    assert weak["explanation"] == llm.invoke.return_value
    assert "dos pasos" in weak["action"]
    assert "mfa_percent" not in llm.invoke.call_args.args[1]
    llm.invoke.side_effect = InfrastructureError("offline")
    better = predict_review(dict(EXAMPLE, mfa_percent=100), llm)
    assert 0 < better["probability"] < weak["probability"] < 1
    assert "cifrar" in better["action"]
    assert better["explanation"] is None
    assert "clave" in predict_review(dict(EXAMPLE, mfa_percent=100, unencrypted_percent=0), None)["action"]
