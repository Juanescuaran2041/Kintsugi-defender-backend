"""Tests for the investigate_incident use case (G1, task 1.2)."""

from datetime import datetime, timezone

import pytest

from src.application.investigate_incident import (
    InvestigateIncident,
    InvestigateIncidentResult,
    EVENT_TO_TECHNIQUE,
)
from src.domain.entities.decision import VerdictResult
from src.domain.entities.finding import Finding, Hypothesis
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.ports.log_query_port import LogQueryPort, QueryResult
from src.domain.ports.reasoning_engine import ReasoningEngine
from src.shared.exceptions import RunNotFoundError
from tests.unit import fakes


def _make_repo(run: Run | None = None) -> fakes.FakeRunRepository:
    repo = fakes.FakeRunRepository()
    if run is not None:
        repo.save_run(run)
    return repo


def _make_run(run_id: str = "r1", status: RunStatus = RunStatus.PENDING) -> Run:
    return Run(
        run_id=run_id,
        mode=RunMode.REPLAY,
        status=status,
        created_at=datetime.now(timezone.utc),
    )


def _make_log_query(events: list[dict] | None = None, timeout: bool = False) -> fakes.FakeLogQueryPort:
    return fakes.FakeLogQueryPort(events=events or [], timeout_expired=timeout)


def _make_llm(response: str = "") -> fakes.FakeReasoningEngine:
    return fakes.FakeReasoningEngine(default=response)


def _make_evento(event_id: str, event_name: str, event_time: str, source_ip: str = "203.0.113.42") -> dict:
    return {
        "eventID": event_id,
        "eventTime": event_time,
        "eventName": event_name,
        "sourceIPAddress": source_ip,
        "userAgent": "aws-sdk-python/1.34.0",
        "userIdentity": {"accessKeyId": "AKIAEXAMPLE"},
        "resources": [{"ARN": f"arn:aws:s3:::decoy-bucket/{event_id}"}],
    }


def test_event_to_technique_mapping():
    """Every CloudTrail event maps to its MITRE technique."""
    assert EVENT_TO_TECHNIQUE["GetCallerIdentity"] == "T1078.004"
    assert EVENT_TO_TECHNIQUE["ListUsers"] == "T1087.004"
    assert EVENT_TO_TECHNIQUE["ListBuckets"] == "T1526"
    assert EVENT_TO_TECHNIQUE["GetObject"] == "T1530"
    assert EVENT_TO_TECHNIQUE["AttachUserPolicy"] == "T1098.001"


def test_investigates_run_with_events():
    """Investigates a run with CloudTrail events and creates findings."""
    base = datetime.now(timezone.utc)
    events = [
        _make_evento("evt-1", "GetCallerIdentity", base.isoformat()),
        _make_evento("evt-2", "ListUsers", base.isoformat()),
    ]
    repo = _make_repo(_make_run())
    logs = _make_log_query(events)
    llm = _make_llm('{"hypotheses": [{"text": "The attacker is scouting the environment", "evidence_event_ids": ["evt-1", "evt-2"]}]}')

    use_case = InvestigateIncident(repo, logs, llm)
    result = use_case.execute("r1")

    assert isinstance(result, InvestigateIncidentResult)
    assert result.run.status == RunStatus.INVESTIGATING
    assert len(result.findings) == 2
    assert result.findings[0].event_id == "evt-1"
    assert result.findings[0].mitre_technique == "T1078.004"
    assert result.findings[1].mitre_technique == "T1087.004"
    assert result.run.verdict is not None
    assert len(result.blast_radius) >= 1


def test_missing_run_raises():
    """A missing run raises RunNotFoundError."""
    repo = _make_repo()
    logs = _make_log_query()
    llm = _make_llm()
    use_case = InvestigateIncident(repo, logs, llm)
    with pytest.raises(RunNotFoundError):
        use_case.execute("inexistente")


def test_expired_timeout_propagates():
    """When the CloudTrail polling expires, the result records it."""
    repo = _make_repo(_make_run())
    logs = _make_log_query(timeout=True)
    llm = _make_llm()
    use_case = InvestigateIncident(repo, logs, llm)
    result = use_case.execute("r1")
    # The result does not fail, but there are no findings
    assert len(result.findings) == 0


def test_llm_failure_generates_default_hypotheses():
    """When the LLM fails, default hypotheses come from the findings."""
    base = datetime.now(timezone.utc)
    events = [_make_evento("evt-1", "GetCallerIdentity", base.isoformat())]
    repo = _make_repo(_make_run())
    logs = _make_log_query(events)
    llm = fakes.FakeReasoningEngine(error=RuntimeError("LLM down"))
    use_case = InvestigateIncident(repo, logs, llm)
    result = use_case.execute("r1")
    assert len(result.hypotheses) >= 1
    assert result.hypotheses[0].text == "The attacker attempted technique T1078.004."


def test_verdict_without_evidence():
    """With no findings the verdict is sin_evidencia."""
    repo = _make_repo(_make_run())
    logs = _make_log_query([])
    llm = _make_llm()
    use_case = InvestigateIncident(repo, logs, llm)
    result = use_case.execute("r1")
    assert result.verdict is not None
    assert result.verdict.result == VerdictResult.NO_EVIDENCE


def test_verdict_with_techniques():
    """With detected techniques the verdict is intento_bloqueado (computed fallback)."""
    base = datetime.now(timezone.utc)
    events = [_make_evento("evt-1", "GetCallerIdentity", base.isoformat())]
    repo = _make_repo(_make_run())
    logs = _make_log_query(events)
    llm = fakes.FakeReasoningEngine(error=RuntimeError("LLM down"))
    use_case = InvestigateIncident(repo, logs, llm)
    result = use_case.execute("r1")
    assert result.verdict is not None
    assert result.verdict.result == VerdictResult.ATTEMPT_BLOCKED
    assert "T1078.004" in result.verdict.techniques


def test_extracts_iocs():
    """Extracts IPs, user agents and access keys from the findings."""
    base = datetime.now(timezone.utc)
    events = [
        _make_evento("evt-1", "GetCallerIdentity", base.isoformat(), source_ip="10.0.0.1"),
        _make_evento("evt-2", "ListUsers", base.isoformat(), source_ip="10.0.0.2"),
    ]
    repo = _make_repo(_make_run())
    logs = _make_log_query(events)
    llm = _make_llm()
    use_case = InvestigateIncident(repo, logs, llm)
    result = use_case.execute("r1")
    assert "10.0.0.1" in result.iocs["source_ips"]
    assert "10.0.0.2" in result.iocs["source_ips"]
    assert "AKIAEXAMPLE" in result.iocs["access_keys"]


def test_timeline_sorted_ascending():
    """The timeline is sorted by ascending timestamp."""
    base = datetime.now(timezone.utc)
    events = [
        _make_evento("evt-2", "ListUsers", base.isoformat()),
        _make_evento("evt-1", "GetCallerIdentity", base.isoformat()),
    ]
    repo = _make_repo(_make_run())
    logs = _make_log_query(events)
    llm = _make_llm()
    use_case = InvestigateIncident(repo, logs, llm)
    result = use_case.execute("r1")
    timestamps = [e["timestamp"] for e in result.timeline]
    assert timestamps == sorted(timestamps)


def test_findings_saved_in_repo():
    """The findings are stored in the repository and can be read back."""
    base = datetime.now(timezone.utc)
    events = [_make_evento("evt-1", "GetCallerIdentity", base.isoformat())]
    repo = _make_repo(_make_run())
    logs = _make_log_query(events)
    llm = _make_llm()
    use_case = InvestigateIncident(repo, logs, llm)
    result = use_case.execute("r1")

    saved = repo.list_findings("r1")
    assert len(saved) == 1
    assert saved[0].event_id == "evt-1"
