import hashlib
import json


class FakeEvidenceStore:
    def __init__(self):
        self.objects: dict[str, bytes] = {}

    def seal_evidence(self, run_id, content, filename):
        key = f"{run_id}/{filename}"
        self.objects[key] = content
        return key, hashlib.sha256(content).hexdigest()

    def get_evidence_bytes(self, s3_key):
        return self.objects[s3_key]

    def put_manifest(self, run_id, manifest):
        key = f"{run_id}/manifest.json"
        self.objects[key] = json.dumps(manifest).encode()
        return key
