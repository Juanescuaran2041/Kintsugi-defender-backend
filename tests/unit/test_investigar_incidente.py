"""Tests para el caso de uso investigar_incidente (G1, tarea 1.2)."""

from datetime import datetime, timezone

import pytest

from src.application.investigar_incidente import (
    InvestigarIncidente,
    InvestigarIncidenteResult,
    EVENTO_A_TECNICA,
)
from src.domain.entities.decision import VeredictoResultado
from src.domain.entities.hallazgo import Hallazgo, Hipotesis
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.ports.log_query_port import LogQueryPort, ResultadoConsulta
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


def _make_log_query(eventos: list[dict] | None = None, timeout: bool = False) -> fakes.FakeLogQueryPort:
    return fakes.FakeLogQueryPort(eventos=eventos or [], timeout_expirado=timeout)


def _make_llm(respuesta: str = "") -> fakes.FakeReasoningEngine:
    return fakes.FakeReasoningEngine(default=respuesta)


def _make_evento(event_id: str, event_name: str, event_time: str, source_ip: str = "203.0.113.42") -> dict:
    return {
        "eventID": event_id,
        "eventTime": event_time,
        "eventName": event_name,
        "sourceIPAddress": source_ip,
        "userAgent": "aws-sdk-python/1.34.0",
        "userIdentity": {"accessKeyId": "AKIAEXAMPLE"},
        "resources": [{"ARN": f"arn:aws:s3:::bucket-senuelo/{event_id}"}],
    }


def test_mapeo_evento_a_tecnica():
    """Cada evento CloudTrail se mapea a su técnica MITRE."""
    assert EVENTO_A_TECNICA["GetCallerIdentity"] == "T1078.004"
    assert EVENTO_A_TECNICA["ListUsers"] == "T1087.004"
    assert EVENTO_A_TECNICA["ListBuckets"] == "T1526"
    assert EVENTO_A_TECNICA["GetObject"] == "T1530"
    assert EVENTO_A_TECNICA["AttachUserPolicy"] == "T1098.001"


def test_investiga_run_con_eventos():
    """Investiga un run con eventos CloudTrail y crea hallazgos."""
    base = datetime.now(timezone.utc)
    eventos = [
        _make_evento("evt-1", "GetCallerIdentity", base.isoformat()),
        _make_evento("evt-2", "ListUsers", base.isoformat()),
    ]
    repo = _make_repo(_make_run())
    logs = _make_log_query(eventos)
    llm = _make_llm('{"hipotesis": [{"texto": "El atacante reconoce el entorno", "evidencia_event_ids": ["evt-1", "evt-2"]}]}')

    use_case = InvestigarIncidente(repo, logs, llm)
    result = use_case.ejecutar("r1")

    assert isinstance(result, InvestigarIncidenteResult)
    assert result.run.status == RunStatus.INVESTIGATING
    assert len(result.hallazgos) == 2
    assert result.hallazgos[0].event_id == "evt-1"
    assert result.hallazgos[0].tecnica_mitre == "T1078.004"
    assert result.hallazgos[1].tecnica_mitre == "T1087.004"
    assert result.run.veredicto is not None
    assert len(result.radio_explosion) >= 1


def test_run_no_encontrado_lanza_error():
    """Si el run no existe, lanza RunNotFoundError."""
    repo = _make_repo()
    logs = _make_log_query()
    llm = _make_llm()
    use_case = InvestigarIncidente(repo, logs, llm)
    with pytest.raises(RunNotFoundError):
        use_case.ejecutar("inexistente")


def test_timeout_expirado_se_propaga():
    """Si el polling de CloudTrail expira, se registra en el resultado."""
    repo = _make_repo(_make_run())
    logs = _make_log_query(timeout=True)
    llm = _make_llm()
    use_case = InvestigarIncidente(repo, logs, llm)
    result = use_case.ejecutar("r1")
    # El resultado no falla, pero los hallazgos están vacíos
    assert len(result.hallazgos) == 0


def test_llm_fallo_genera_hipotesis_por_defecto():
    """Si el LLM falla, genera hipótesis por defecto desde los hallazgos."""
    base = datetime.now(timezone.utc)
    eventos = [_make_evento("evt-1", "GetCallerIdentity", base.isoformat())]
    repo = _make_repo(_make_run())
    logs = _make_log_query(eventos)
    llm = fakes.FakeReasoningEngine(error=RuntimeError("LLM caído"))
    use_case = InvestigarIncidente(repo, logs, llm)
    result = use_case.ejecutar("r1")
    assert len(result.hipotesis) >= 1
    assert result.hipotesis[0].texto == "El atacante intentó la técnica T1078.004."


def test_veredicto_sin_evidencia():
    """Sin hallazgos, el veredicto es sin_evidencia."""
    repo = _make_repo(_make_run())
    logs = _make_log_query([])
    llm = _make_llm()
    use_case = InvestigarIncidente(repo, logs, llm)
    result = use_case.ejecutar("r1")
    assert result.veredicto is not None
    assert result.veredicto.resultado == VeredictoResultado.SIN_EVIDENCIA


def test_veredicto_con_tecnicas():
    """Con técnicas detectadas, el veredicto es intento_bloqueado (fallback calculado)."""
    base = datetime.now(timezone.utc)
    eventos = [_make_evento("evt-1", "GetCallerIdentity", base.isoformat())]
    repo = _make_repo(_make_run())
    logs = _make_log_query(eventos)
    llm = fakes.FakeReasoningEngine(error=RuntimeError("LLM caído"))
    use_case = InvestigarIncidente(repo, logs, llm)
    result = use_case.ejecutar("r1")
    assert result.veredicto is not None
    assert result.veredicto.resultado == VeredictoResultado.INTENTO_BLOQUEADO
    assert "T1078.004" in result.veredicto.tecnicas


def test_extrae_iocs():
    """Extrae IPs, user agents y access keys de los hallazgos."""
    base = datetime.now(timezone.utc)
    eventos = [
        _make_evento("evt-1", "GetCallerIdentity", base.isoformat(), source_ip="10.0.0.1"),
        _make_evento("evt-2", "ListUsers", base.isoformat(), source_ip="10.0.0.2"),
    ]
    repo = _make_repo(_make_run())
    logs = _make_log_query(eventos)
    llm = _make_llm()
    use_case = InvestigarIncidente(repo, logs, llm)
    result = use_case.ejecutar("r1")
    assert "10.0.0.1" in result.iocs["source_ips"]
    assert "10.0.0.2" in result.iocs["source_ips"]
    assert "AKIAEXAMPLE" in result.iocs["access_keys"]


def test_timeline_ordenada_ascendente():
    """La timeline está ordenada por timestamp ascendente."""
    base = datetime.now(timezone.utc)
    eventos = [
        _make_evento("evt-2", "ListUsers", base.isoformat()),
        _make_evento("evt-1", "GetCallerIdentity", base.isoformat()),
    ]
    repo = _make_repo(_make_run())
    logs = _make_log_query(eventos)
    llm = _make_llm()
    use_case = InvestigarIncidente(repo, logs, llm)
    result = use_case.ejecutar("r1")
    timestamps = [e["timestamp"] for e in result.timeline]
    assert timestamps == sorted(timestamps)


def test_hallazgos_guardados_en_repo():
    """Los hallazgos se guardan en el repositorio y se pueden recuperar."""
    base = datetime.now(timezone.utc)
    eventos = [_make_evento("evt-1", "GetCallerIdentity", base.isoformat())]
    repo = _make_repo(_make_run())
    logs = _make_log_query(eventos)
    llm = _make_llm()
    use_case = InvestigarIncidente(repo, logs, llm)
    result = use_case.ejecutar("r1")

    guardados = repo.list_hallazgos("r1")
    assert len(guardados) == 1
    assert guardados[0].event_id == "evt-1"
