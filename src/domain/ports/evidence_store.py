from typing import Protocol


class EvidenceStore(Protocol):
    def seal_evidence(self, run_id: str, content: bytes, filename: str) -> tuple[str, str]:
        """Returns (s3_key, sha256_hex)."""
        ...

    def get_evidence_bytes(self, s3_key: str) -> bytes: ...
    def put_manifest(self, run_id: str, manifest: dict) -> str:
        """Returns the manifest s3_key."""
        ...
