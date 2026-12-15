"""Use case: verify_evidence (G1, task 1.7).

Seals the run evidence in S3 with Object Lock, writes a manifest, computes the
SHA-256 digest and records the custody chain (SEALED, VERIFIED).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, asdict
from datetime import datetime, timezone

from src.domain.entities.evidence import (
    Evidence,
    CustodyEntry,
    CustodyAction,
)
from src.domain.entities.run import Run, RunStatus
from src.domain.entities.attack_technique import Phase
from src.domain.ports.evidence_store import EvidenceStore
from src.domain.ports.run_repository import RunRepository
from src.shared.exceptions import RunNotFoundError


@dataclass
class VerifyEvidenceResult:
    run: Run
    evidence: Evidence
    sha256_stored: str
    sha256_calculated: str
    integrity: str  # "ok" | "tampered"
    sealed_at: str


class VerifyEvidence:
    """Use case: seals and verifies the evidence of a run."""

    def __init__(
        self,
        run_repository: RunRepository,
        evidence_store: EvidenceStore,
    ) -> None:
        self._repo = run_repository
        self._store = evidence_store

    def execute(self, run_id: str, seal: bool = False) -> VerifyEvidenceResult:
        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        existing = self._repo.get_evidence(run_id)
        if existing is not None and not seal:
            return self._verify_sealed(run, existing)

        # 1. Collect the evidence content.
        content = self._build_evidence_content(run)
        content_bytes = json.dumps(content, indent=2, default=str).encode("utf-8")

        # 2. Seal the evidence (S3 with Object Lock, SHA-256).
        s3_key, sha256_stored = self._store.seal_evidence(
            run_id,
            content_bytes,
            f"evidence-{run_id}.json",
        )

        # 3. Build and store the manifest.
        manifest = {
            "run_id": run_id,
            "s3_key": s3_key,
            "sha256": sha256_stored,
            "sealed_at": datetime.now(timezone.utc).isoformat(),
            "files": [f"evidence-{run_id}.json"],
        }
        manifest_key = self._store.put_manifest(run_id, manifest)

        # 4. Hash what was sealed to check its integrity.
        sha256_calculated = hashlib.sha256(content_bytes).hexdigest()
        integrity = "ok" if sha256_stored == sha256_calculated else "tampered"

        # 5. Store the Evidence entity.
        evidence = Evidence(
            evidence_id=f"ev-{run_id}",
            run_id=run_id,
            s3_key=s3_key,
            sha256=sha256_stored,
            sealed_at=datetime.now(timezone.utc),
            files=list(manifest["files"]),
            manifest_key=manifest_key,
        )
        self._repo.save_evidence(evidence)

        # 6. Record the custody entries: SEALED and VERIFIED.
        now = datetime.now(timezone.utc)
        self._repo.append_custody_entry(
            run_id,
            "system",
            CustodyAction.SEALED,
            {
                "s3_key": s3_key,
                "sha256": sha256_stored,
                "manifest_key": manifest_key,
            },
        )
        self._repo.append_custody_entry(
            run_id,
            "system",
            CustodyAction.VERIFIED,
            {
                "sha256_stored": sha256_stored,
                "sha256_calculated": sha256_calculated,
                "integrity": integrity,
            },
        )

        # 7. Update the run.
        run.updated_at = now
        self._repo.save_run(run)

        return VerifyEvidenceResult(
            run=run,
            evidence=evidence,
            sha256_stored=sha256_stored,
            sha256_calculated=sha256_calculated,
            integrity=integrity,
            sealed_at=evidence.sealed_at.isoformat(),
        )

    def _verify_sealed(self, run: Run, evidence: Evidence) -> VerifyEvidenceResult:
        """Compares what is in the store today against the hash kept when it was sealed."""
        calculated = hashlib.sha256(self._store.get_evidence_bytes(evidence.s3_key)).hexdigest()
        integrity = "ok" if calculated == evidence.sha256 else "tampered"
        self._repo.append_custody_entry(
            run.run_id,
            "system",
            CustodyAction.VERIFIED,
            {"sha256_stored": evidence.sha256, "sha256_calculated": calculated, "integrity": integrity},
        )
        return VerifyEvidenceResult(
            run=run,
            evidence=evidence,
            sha256_stored=evidence.sha256,
            sha256_calculated=calculated,
            integrity=integrity,
            sealed_at=evidence.sealed_at.isoformat(),
        )

    def _build_evidence_content(self, run: Run) -> dict:
        """Builds the dictionary holding the whole evidence content of the run."""
        phases = (Phase.INITIAL, Phase.REATTACK)
        return {
            "findings": [asdict(h) for h in self._repo.list_findings(run.run_id)],
            "techniques": [asdict(t) for f in phases for t in self._repo.list_techniques(run.run_id, f)],
            "decisions": [asdict(d) for f in phases for d in self._repo.list_decisions(run.run_id, f.value)],
            "recommendations": [asdict(r) for r in self._repo.list_recommendations(run.run_id)],
            "run_id": run.run_id,
            "mode": run.mode.value,
            "status": run.status.value,
            "created_at": run.created_at.isoformat() if run.created_at else None,
            "updated_at": run.updated_at.isoformat() if run.updated_at else None,
            "score_before": run.score_before,
            "score_after": run.score_after,
            "detection_seconds": run.detection_seconds,
            "resources_touched": run.resources_touched,
            "iocs": run.iocs,
            "verdict": {
                "result": run.verdict.result.value if run.verdict else None,
                "severity": run.verdict.severity if run.verdict else None,
                "summary": run.verdict.summary if run.verdict else None,
                "techniques": run.verdict.techniques if run.verdict else [],
                "evidence_event_ids": run.verdict.evidence_event_ids if run.verdict else [],
            } if run.verdict else None,
        }
