"""Tests for S3EvidenceStore (G2, task 2.7) with a fake S3 client."""

from datetime import datetime, timezone
import hashlib
import json

import pytest
from botocore.exceptions import ClientError
from unittest.mock import MagicMock

from src.adapters.outbound.s3_evidence_store import S3EvidenceStore
from src.shared.config import Config
from src.shared.exceptions import InfrastructureError


def _make_config(**overrides: str) -> Config:
    env = {"AWS_DEFAULT_REGION": "us-east-1", "EVIDENCE_BUCKET": "kintsugi-evidence"}
    env.update(overrides)
    return Config.from_env(env)


def _make(client=None, **env) -> S3EvidenceStore:
    if client is None:
        client = _client()
    return S3EvidenceStore(_make_config(**env), client=client)


def _client():
    s3 = MagicMock()
    s3.put_object.return_value = {}
    s3.get_object.return_value = {"Body": MagicMock(read=lambda: b"stored-content")}
    return s3


def test_sealing_returns_key_and_sha256():
    """put_object receives the body, the bucket, the key and the Object Lock."""
    s3 = _client()
    store = _make(s3)

    key, summary = store.seal_evidence("r1", b"evidence-data", "finding.json")

    assert summary == hashlib.sha256(b"evidence-data").hexdigest()
    assert key == "evidence/r1/finding.json"

    args = s3.put_object.call_args.kwargs
    assert args["Bucket"] == "kintsugi-evidence"
    assert args["Key"] == key
    assert args["Body"] == b"evidence-data"
    assert args["ObjectLockMode"] == "GOVERNANCE"
    assert args["ObjectLockRetainUntilDate"] is not None


def test_retention_date_is_in_the_future():
    """The Object Lock retention date is in the future."""
    s3 = _client()
    store = _make(s3)

    store.seal_evidence("r1", b"x", "f.txt")

    fecha = s3.put_object.call_args.kwargs["ObjectLockRetainUntilDate"]
    assert fecha.tzinfo is not None
    assert fecha > datetime.now(timezone.utc)


def test_file_name_blocks_traversal():
    """File names carrying a path are normalized to the base name."""
    s3 = _client()
    store = _make(s3)

    store.seal_evidence("r1", b"x", "../evil.json")

    assert s3.put_object.call_args.kwargs["Key"] == "evidence/r1/evil.json"


def test_read_evidence_returns_bytes():
    """get_evidence_bytes returns the object body."""
    s3 = _client()
    store = _make(s3)

    assert store.get_evidence_bytes("evidence/r1/finding.json") == b"stored-content"


def test_put_manifest_returns_key_and_writes_json():
    """The manifest is stored as JSON and its key is returned."""
    s3 = _client()
    store = _make(s3)

    key = store.put_manifest("r1", {"sha256": "abc", "archivos": ["a.json"]})

    assert key == "manifests/r1.json"
    args = s3.put_object.call_args.kwargs
    assert args["Bucket"] == "kintsugi-evidence"
    assert args["Key"] == key
    import json

    assert json.loads(args["Body"]) == {"sha256": "abc", "archivos": ["a.json"]}


def client_error(code: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": "fallo"}}, "PutObject")


def test_seal_error_raises_infrastructure():
    s3 = _client()
    s3.put_object.side_effect = client_error("AccessDenied")
    store = _make(s3)

    with pytest.raises(InfrastructureError):
        store.seal_evidence("r1", b"x", "f.json")


def test_read_error_raises_infrastructure():
    s3 = _client()
    s3.get_object.side_effect = client_error("NoSuchKey")
    store = _make(s3)

    with pytest.raises(InfrastructureError):
        store.get_evidence_bytes("evidence/r1/falta.json")


def test_manifest_error_raises_infrastructure():
    s3 = _client()
    s3.put_object.side_effect = client_error("AccessDenied")
    store = _make(s3)

    with pytest.raises(InfrastructureError):
        store.put_manifest("r1", {})


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main([__file__, "-v"]))
