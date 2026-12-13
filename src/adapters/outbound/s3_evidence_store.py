"""Adaptador S3 para EvidenceStore (G2, tarea 2.7).

Sella paquetes de evidencia en S3 con Object Lock en modo **governance** y
calcula el hash SHA-256 del contenido (R5.1). También escribe y lee el
manifiesto del run (hash, sello de tiempo, run ID y listado de archivos).

El cliente S3 se inyecta en el constructor para simularlo en tests.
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

# Modo Object Lock: gobernanza (se puede sobrescribir con el permiso de bypass,
# pero no por un usuario/admin común). R5.1.
OBJECT_LOCK_MODE = "GOVERNANCE"
# Retención por defecto del sello: 2 años.
RETENCION_DIAS = 365 * 2


class S3EvidenceStore(EvidenceStore):
    """Implementación de EvidenceStore sobre Amazon S3 con Object Lock."""

    def __init__(self, config: Config, client: Any | None = None) -> None:
        self._config = config
        self._client = client or boto3.client("s3", region_name=config.region)

    # --- EvidenceStore -------------------------------------------------

    def seal_evidence(self, run_id: str, content: bytes, filename: str) -> tuple[str, str]:
        """Guarda el paquete en S3 con Object Lock y retorna (s3_key, sha256)."""
        s3_key = self._s3_key(run_id, filename)
        sha256 = hashlib.sha256(content).hexdigest()

        try:
            self._client.put_object(
                Bucket=self._config.evidence_bucket,
                Key=s3_key,
                Body=content,
                ObjectLockMode=OBJECT_LOCK_MODE,
                ObjectLockRetainUntilDate=self._fecha_retencion(),
            )
        except ClientError as exc:
            raise InfrastructureError(f"No se pudo sellar la evidencia en S3: {exc}") from exc

        logger.info(
            "Evidencia sellada en s3://%s/%s (sha256=%s)",
            self._config.evidence_bucket,
            s3_key,
            sha256,
        )
        return s3_key, sha256

    def get_evidence_bytes(self, s3_key: str) -> bytes:
        """Lee los bytes de un paquete de evidencia por su clave S3."""
        try:
            respuesta = self._client.get_object(
                Bucket=self._config.evidence_bucket,
                Key=s3_key,
            )
        except ClientError as exc:
            raise InfrastructureError(f"No se pudo leer la evidencia {s3_key}: {exc}") from exc
        return respuesta["Body"].read()

    def put_manifest(self, run_id: str, manifest: dict) -> str:
        """Escribe el manifiesto del run y retorna su s3_key."""
        s3_key = f"manifests/{run_id}.json"
        contenido = json.dumps(manifest, ensure_ascii=False).encode("utf-8")
        try:
            self._client.put_object(
                Bucket=self._config.evidence_bucket,
                Key=s3_key,
                Body=contenido,
            )
        except ClientError as exc:
            raise InfrastructureError(f"No se pudo escribir el manifiesto: {exc}") from exc
        return s3_key

    # --- Utilidades ----------------------------------------------------

    @staticmethod
    def _s3_key(run_id: str, filename: str) -> str:
        """Ruta del objeto: evita recorridos de directorio en el nombre."""
        nombre = filename.replace("\\", "/").split("/")[-1] or "evidence.bin"
        return f"evidence/{run_id}/{nombre}"

    def _fecha_retencion(self) -> datetime:
        """Fecha de retención del Object Lock (ahora + RETENCION_DIAS)."""
        return datetime.now(timezone.utc) + timedelta(days=RETENCION_DIAS)
