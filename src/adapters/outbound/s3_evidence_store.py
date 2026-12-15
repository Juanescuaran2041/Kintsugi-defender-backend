"""S3 adapter for EvidenceStore (G2, task 2.7).

Seals evidence bundles in S3 with Object Lock in **governance** mode and computes
the SHA-256 digest of the content (R5.1). It also writes and reads the run
manifest (digest, timestamp, run ID and file list).

The S3 client is injected in the constructor so tests can fake it.
"""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

import boto3
from botocore.exceptions import ClientError

from src.domain.ports.evidence_store import EvidenceStore
from src.shared.config import Config
from src.shared.exceptions import InfrastructureError

logger = logging.getLogger(__name__)

# Object Lock mode: governance (it can be overridden with the bypass permission,
# but not by an ordinary user or admin). R5.1.
OBJECT_LOCK_MODE = "GOVERNANCE"
# Default retention of the seal: 2 years.
RETENTION_DAYS = 365 * 2


class S3EvidenceStore(EvidenceStore):
    """EvidenceStore implemented on Amazon S3 with Object Lock."""

    def __init__(self, config: Config, client: Any | None = None) -> None:
        self._config = config
        self._client = client or boto3.client("s3", region_name=config.region)

    # --- EvidenceStore -------------------------------------------------

    def seal_evidence(self, run_id: str, content: bytes, filename: str) -> tuple[str, str]:
        """Stores the bundle in S3 with Object Lock and returns (s3_key, sha256)."""
        s3_key = self._s3_key(run_id, filename)
        sha256 = hashlib.sha256(content).hexdigest()

        try:
            self._client.put_object(
                Bucket=self._config.evidence_bucket,
                Key=s3_key,
                Body=content,
                ObjectLockMode=OBJECT_LOCK_MODE,
                ObjectLockRetainUntilDate=self._retain_until(),
            )
        except ClientError as exc:
            raise InfrastructureError(f"Could not seal the evidence in S3: {exc}") from exc

        logger.info(
            "Evidence sealed at s3://%s/%s (sha256=%s)",
            self._config.evidence_bucket,
            s3_key,
            sha256,
        )
        return s3_key, sha256

    def get_evidence_bytes(self, s3_key: str) -> bytes:
        """Reads the bytes of an evidence bundle by its S3 key."""
        try:
            response = self._client.get_object(
                Bucket=self._config.evidence_bucket,
                Key=s3_key,
            )
        except ClientError as exc:
            raise InfrastructureError(f"Could not read the evidence {s3_key}: {exc}") from exc
        return response["Body"].read()

    def put_manifest(self, run_id: str, manifest: dict) -> str:
        """Writes the run manifest and returns its s3_key."""
        s3_key = f"manifests/{run_id}.json"
        content = json.dumps(manifest, ensure_ascii=False).encode("utf-8")
        try:
            self._client.put_object(
                Bucket=self._config.evidence_bucket,
                Key=s3_key,
                Body=content,
            )
        except ClientError as exc:
            raise InfrastructureError(f"Could not write the manifest: {exc}") from exc
        return s3_key

    # --- Helpers --------------------------------------------------------

    @staticmethod
    def _s3_key(run_id: str, filename: str) -> str:
        """Object path; keeps directory traversal out of the file name."""
        name = filename.replace("\\", "/").split("/")[-1] or "evidence.bin"
        return f"evidence/{run_id}/{name}"

    def _retain_until(self) -> datetime:
        """Object Lock retention date (now + RETENTION_DAYS)."""
        return datetime.now(timezone.utc) + timedelta(days=RETENTION_DAYS)
