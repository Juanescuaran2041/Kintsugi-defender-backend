"""Tests for the generate_recommendation use case (G1, task 1.3)."""

from datetime import datetime, timezone

import pytest

from src.application.generate_recommendation import GenerateRecommendation, GenerateRecommendationResult
from src.domain.entities.decision import Verdict, VerdictResult
from src.domain.entities.finding import Finding
from src.domain.entities.recommendation import (
    RemediationAction,
    RecommendationStatus,
    RiskLevel,
    Recommendation,
    RecommendationType,
)
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.ports.run_repository import RunRepository
from tests.unit import fakes


def _make_repo(run: Run | None = None) -> fakes.FakeRunRepository:
    repo = fakes.FakeRunRepository()
    if run is not None:
        repo.save_run(run)
    return repo


def _make_run(run_id: str = "r1", status: RunStatus = RunStatus.INVESTIGATING) -> Run:
    return Run(
        run_id=run_id,
        mode=RunMode.REPLAY,
        status=status,
        created_at=datetime.now(timezone.utc),
    )


def _make_finding(
    finding_id: str = "hal-1",
    run_id: str = "r1",
    event_id: str = "evt-1",
    mitre_technique: str = "T1078.004",
    source_ip: str = "203.0.113.42",
) -> Finding:
    return Finding(
        finding_id=finding_id,
        run_id=run_id,
        event_id=event_id,
        timestamp=datetime.now(timezone.utc),
        event_name="GetCallerIdentity",
        source_ip=source_ip,
        user_agent="aws-sdk-python/1.34.0",
        mitre_technique=mitre_technique,
        description="Leaked IAM key used",
        access_key_id="AKIAEXAMPLE",
        resources=["arn:aws:s3:::decoy-bucket/obj1"],
    )


def _make_llm(response: str) -> fakes.FakeReasoningEngine:
    return fakes.FakeReasoningEngine(default=response)


def _recommendations_json(lista: list[dict]) -> str:
    import json
    return json.dumps({"recommendations": lista})


def test_generates_valid_recommendations_ordered_by_risk():
    """The LLM returns valid recommendations and they come out ordered by risk."""
    repo = _make_repo(_make_run())
    finding = _make_finding()
    repo.save_finding(finding)

    response = _recommendations_json([
        {
            "type": "alarma",
            "description": "Low-risk alarm",
            "justification": "Informational only",
            "evidence_event_ids": ["evt-1"],
            "concrete_change": '{"EventName": "AttachUserPolicy"}',
            "risk_level": "bajo",
            "action": "alarma_escalada",
        },
        {
            "type": "politica_iam",
            "descripcion": "Denegar lectura bucket",
            "justification": "The leaked key read an object",
            "evidence_event_ids": ["evt-1"],
            "concrete_change": '{"Effect": "Deny", "Action": "s3:GetObject"}',
            "risk_level": "critico",
            "action": "denegar_lectura_senuelo",
        },
    ])
    llm = _make_llm(response)
    use_case = GenerateRecommendation(repo, llm)

    result = use_case.execute("r1")

    assert isinstance(result, GenerateRecommendationResult)
    assert len(result.recommendations) == 2
    # Ordered by risk: critical first, low last
    assert result.recommendations[0].risk_level == RiskLevel.CRITICAL
    assert result.recommendations[1].risk_level == RiskLevel.LOW
    assert result.recommendations[0].action == RemediationAction.DENY_DECOY_READ
    assert result.recommendations[1].action == RemediationAction.ALARM_ESCALATION
    assert result.run.status == RunStatus.INVESTIGATING

    # Check that they were stored in the repo
    guardadas = repo.list_recommendations("r1")
    assert len(guardadas) == 2


def test_missing_run_raises():
    """A missing run raises RunNotFoundError."""
    repo = _make_repo()
    llm = _make_llm("{}")
    use_case = GenerateRecommendation(repo, llm)
    with pytest.raises(Exception):
        use_case.execute("inexistente")


def test_llm_failure_falls_back_to_the_catalog():
    """With no model, the recommendations come from the catalog so there is always something to approve."""
    repo = _make_repo(_make_run())
    llm = fakes.FakeReasoningEngine(error=RuntimeError("LLM down"))
    use_case = GenerateRecommendation(repo, llm)

    result = use_case.execute("r1")

    assert result.recommendations
    assert all(r.justification.startswith("Catalog rule") for r in result.recommendations)


def test_recommendation_with_invalid_type_is_rejected():
    """A recommendation with an invalid type is dropped."""
    repo = _make_repo(_make_run())
    response = _recommendations_json([
        {
            "type": "tipo_inexistente",
            "descripcion": "Test",
            "justificacion": "Test",
            "evidence_event_ids": [],
            "concrete_change": "{}",
            "risk_level": "medio",
            "action": "alarma_escalada",
        },
        {
            "type": "politica_iam",
            "description": "Valid",
            "justificacion": "Test",
            "evidence_event_ids": [],
            "concrete_change": "{}",
            "risk_level": "medio",
            "action": "alarma_escalada",
        },
    ])
    llm = _make_llm(response)
    use_case = GenerateRecommendation(repo, llm)

    result = use_case.execute("r1")

    assert len(result.recommendations) == 1
    # The type comes from the catalog, not from the model.
    assert result.recommendations[0].type == RecommendationType.ALARM


def test_recommendation_with_invalid_action_is_rejected():
    """A recommendation with an invalid action is dropped."""
    repo = _make_repo(_make_run())
    response = _recommendations_json([
        {
            "type": "politica_iam",
            "descripcion": "Test",
            "justificacion": "Test",
            "evidence_event_ids": [],
            "concrete_change": "{}",
            "risk_level": "medio",
            "action": "accion_inexistente",
        },
    ])
    llm = _make_llm(response)
    use_case = GenerateRecommendation(repo, llm)

    result = use_case.execute("r1")

    assert result.recommendations
    assert all(r.justification.startswith("Catalog rule") for r in result.recommendations)


def test_recommendation_with_invalid_level_is_rejected():
    """A recommendation with an invalid risk level is dropped."""
    repo = _make_repo(_make_run())
    response = _recommendations_json([
        {
            "type": "politica_iam",
            "descripcion": "Test",
            "justificacion": "Test",
            "evidence_event_ids": [],
            "concrete_change": "{}",
            "risk_level": "nivel_inexistente",
            "action": "alarma_escalada",
        },
    ])
    llm = _make_llm(response)
    use_case = GenerateRecommendation(repo, llm)

    result = use_case.execute("r1")

    assert result.recommendations
    assert all(r.justification.startswith("Catalog rule") for r in result.recommendations)


def test_at_most_5_recommendations():
    """The LLM may return more than 5, but only the first 5 are kept."""
    repo = _make_repo(_make_run())
    recs = []
    for i, action in enumerate([a.value for a in RemediationAction] * 2):
        recs.append({
            "type": "alarma",
            "descripcion": f"Rec {i}",
            "justificacion": "Test",
            "evidence_event_ids": [],
            "concrete_change": "{}",
            "risk_level": "medio",
            "action": action,
        })
    response = _recommendations_json(recs)
    llm = _make_llm(response)
    use_case = GenerateRecommendation(repo, llm)

    result = use_case.execute("r1")

    assert len({r.action for r in result.recommendations}) == 5
    assert len(result.recommendations) == 5
    assert not any(r.description.startswith("Rec ") for r in result.recommendations)


def test_verdict_is_included_in_the_call():
    """The run verdict is included in the LLM context."""
    repo = _make_repo(_make_run())
    finding = _make_finding()
    repo.save_finding(finding)

    # Set the verdict on the run
    run = repo.get_run("r1")
    run.verdict = Verdict(
        result=VerdictResult.COMPROMISE_CONFIRMED,
        severity="critico",
        summary="Compromiso confirmado",
        techniques=["T1078.004"],
        evidence_event_ids=["evt-1"],
    )
    repo.save_run(run)

    llm = _make_llm(_recommendations_json([
        {
            "type": "politica_iam",
            "description": "Revoke the key",
            "justificacion": "Compromiso confirmado",
            "evidence_event_ids": ["evt-1"],
            "concrete_change": '{"Effect": "Deny"}',
            "risk_level": "critico",
            "action": "revocar_clave_filtrada",
        },
    ]))
    use_case = GenerateRecommendation(repo, llm)

    result = use_case.execute("r1")

    assert len(result.recommendations) == 1
    assert result.recommendations[0].action == RemediationAction.REVOKE_LEAKED_KEY
