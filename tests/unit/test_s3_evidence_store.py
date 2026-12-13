"""Tests para S3EvidenceStore (G2, tarea 2.7) con cliente S3 simulado."""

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


def _make(cliente=None, **env) -> S3EvidenceStore:
    if cliente is None:
        cliente = _cliente()
    return S3EvidenceStore(_make_config(**env), client=cliente)


def _cliente():
    s3 = MagicMock()
    s3.put_object.return_value = {}
    s3.get_object.return_value = {"Body": MagicMock(read=lambda: b"contenido-guardado")}
    return s3


def test_sellado_devuelve_clave_y_sha256():
    """put_object recibe el cuerpo, el bucket, la clave y el Object Lock."""
    s3 = _cliente()
    store = _make(s3)

    clave, resumen = store.seal_evidence("r1", b"datos-de-evidencia", "hallazgo.json")

    assert resumen == hashlib.sha256(b"datos-de-evidencia").hexdigest()
    assert clave == "evidence/r1/hallazgo.json"

    args = s3.put_object.call_args.kwargs
    assert args["Bucket"] == "kintsugi-evidence"
    assert args["Key"] == clave
    assert args["Body"] == b"datos-de-evidencia"
    assert args["ObjectLockMode"] == "GOVERNANCE"
    assert args["ObjectLockRetainUntilDate"] is not None


def test_fecha_retencion_es_futura():
    """La fecha de retención del Object Lock está en el futuro."""
    s3 = _cliente()
    store = _make(s3)

    store.seal_evidence("r1", b"x", "f.txt")

    fecha = s3.put_object.call_args.kwargs["ObjectLockRetainUntilDate"]
    assert fecha.tzinfo is not None
    assert fecha > datetime.now(timezone.utc)


def test_nombre_archivo_no_permite_travesia():
    """Nombres de archivo con rutas se normalizan al nombre base."""
    s3 = _cliente()
    store = _make(s3)

    store.seal_evidence("r1", b"x", "../evil.json")

    assert s3.put_object.call_args.kwargs["Key"] == "evidence/r1/evil.json"


def test_leer_evidencia_retorna_bytes():
    """get_evidence_bytes devuelve el cuerpo del objeto."""
    s3 = _cliente()
    store = _make(s3)

    assert store.get_evidence_bytes("evidence/r1/hallazgo.json") == b"contenido-guardado"


def test_put_manifest_devuelve_clave_y_escribe_json():
    """El manifiesto se guarda como JSON y retorna su clave."""
    s3 = _cliente()
    store = _make(s3)

    clave = store.put_manifest("r1", {"sha256": "abc", "archivos": ["a.json"]})

    assert clave == "manifests/r1.json"
    args = s3.put_object.call_args.kwargs
    assert args["Bucket"] == "kintsugi-evidence"
    assert args["Key"] == clave
    import json

    assert json.loads(args["Body"]) == {"sha256": "abc", "archivos": ["a.json"]}


def error_cliente(codigo: str) -> ClientError:
    return ClientError({"Error": {"Code": codigo, "Message": "fallo"}}, "PutObject")


def test_error_al_sellar_lanza_infraestructura():
    s3 = _cliente()
    s3.put_object.side_effect = error_cliente("AccessDenied")
    store = _make(s3)

    with pytest.raises(InfrastructureError):
        store.seal_evidence("r1", b"x", "f.json")


def test_error_al_leer_lanza_infraestructura():
    s3 = _cliente()
    s3.get_object.side_effect = error_cliente("NoSuchKey")
    store = _make(s3)

    with pytest.raises(InfrastructureError):
        store.get_evidence_bytes("evidence/r1/falta.json")


def test_error_al_manifiesto_lanza_infraestructura():
    s3 = _cliente()
    s3.put_object.side_effect = error_cliente("AccessDenied")
    store = _make(s3)

    with pytest.raises(InfrastructureError):
        store.put_manifest("r1", {})


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main([__file__, "-v"]))
