"""Tests for the verify_evidence use case (G1, task 1.7)."""

from datetime import datetime, timezone

import pytest

from src.application.verify_evidence import (
    VerifyEvidence,
    VerifyEvidenceResult,
)
from src.domain.entities.evidence import CustodyAction
from src.domain.entities.run import Run, RunMode, RunStatus
from tests.unit import fakes


def _make_repo(run: Run | None = None) -> fakes.FakeRunRepository:
    repo = fakes.FakeRunRepository()
    if run is not None:
        repo.save_run(run)
    return repo


def _make_run(run_id: str = "r1", status: RunStatus = RunStatus.SCORING) -> Run:
    return Run(
        run_id=run_id,
        mode=RunMode.REPLAY,
        status=status,
        created_at=datetime.now(timezone.utc),
    )


def test_seals_and_verifies_evidence_integrity_ok():
    """Seals the evidence, computes the SHA-256 and reports integrity 'ok'."""
    repo = _make_repo(_make_run())
    store = fakes.FakeEvidenceStore()
    use_case = VerifyEvidence(repo, store)

    result = use_case.execute("r1")

    assert isinstance(result, VerifyEvidenceResult)
    assert result.integrity == "ok"
    assert result.sha256_stored == result.sha256_calculated
    assert len(result.sha256_stored) == 64  # SHA-256 hex

    # Check the evidence stored in the repo
    evidence = repo.get_evidence("r1")
    assert evidence is not None
    assert evidence.sha256 == result.sha256_stored
    assert evidence.manifest_key is not None
    assert len(evidence.files) > 0

    # Check the custody chain: SEALED and VERIFIED
    custody = repo.list_custody("r1")
    actions = [c.action for c in custody]
    assert CustodyAction.SEALED in actions
    assert CustodyAction.VERIFIED in actions


def test_missing_run_raises():
    """A missing run raises RunNotFoundError."""
    repo = _make_repo()
    store = fakes.FakeEvidenceStore()
    use_case = VerifyEvidence(repo, store)
    with pytest.raises(Exception):
        use_case.execute("inexistente")


def test_evidence_has_manifest_and_s3_key():
    """The evidence carries a valid s3_key and manifest_key."""
    repo = _make_repo(_make_run())
    store = fakes.FakeEvidenceStore()
    use_case = VerifyEvidence(repo, store)

    result = use_case.execute("r1")

    evidence = repo.get_evidence("r1")
    assert evidence.s3_key.startswith("r1/")
    assert evidence.manifest_key.startswith("r1/")
    assert "manifest" in evidence.manifest_key


def test_custody_sealed_then_verified_order():
    """The custody chain records SEALED first, then VERIFIED."""
    repo = _make_repo(_make_run())
    store = fakes.FakeEvidenceStore()
    use_case = VerifyEvidence(repo, store)

    use_case.execute("r1")

    custody = repo.list_custody("r1")
    sealed_idx = next(i for i, c in enumerate(custody) if c.action == CustodyAction.SEALED)
    verified_idx = next(i for i, c in enumerate(custody) if c.action == CustodyAction.VERIFIED)
    assert sealed_idx < verified_idx  # SEALED comes before VERIFIED


def test_detects_tampered_evidence_after_sealing():
    repo = _make_repo(_make_run())
    store = fakes.FakeEvidenceStore()
    use_case = VerifyEvidence(repo, store)
    sealed = use_case.execute("r1", seal=True)

    store.objects[sealed.evidence.s3_key] = b"tampered"

    assert use_case.execute("r1").integrity == "tampered"
