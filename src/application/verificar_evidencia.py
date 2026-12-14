"""Caso de uso: verificar_evidencia (G1, tarea 1.7).

Sella la evidencia del run en S3 con Object Lock, crea un manifiesto,
calcula SHA-256 y registra la cadena de custodia (SEALED, VERIFIED).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, asdict
from datetime import datetime, timezone

from src.domain.entities.evidencia import (
    Evidencia,
    EntradaCustodia,
    AccionCustodia,
)
from src.domain.entities.run import Run, RunStatus
from src.domain.entities.tecnica_ataque import Fase
from src.domain.ports.evidence_store import EvidenceStore
from src.domain.ports.run_repository import RunRepository
from src.shared.exceptions import RunNotFoundError


@dataclass
class VerificarEvidenciaResult:
    run: Run
    evidencia: Evidencia
    sha256_stored: str
    sha256_calculated: str
    integridad: str  # "ok" | "alterada"
    sealed_at: str


class VerificarEvidencia:
    """Caso de uso: sella y verifica la evidencia de un run."""

    def __init__(
        self,
        run_repository: RunRepository,
        evidence_store: EvidenceStore,
    ) -> None:
        self._repo = run_repository
        self._store = evidence_store

    def ejecutar(self, run_id: str, sellar: bool = False) -> VerificarEvidenciaResult:
        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        previa = self._repo.get_evidencia(run_id)
        if previa is not None and not sellar:
            return self._verificar_sellada(run, previa)

        # 1. Recopilar el contenido de la evidencia.
        contenido = self._construir_contenido_evidencia(run)
        contenido_bytes = json.dumps(contenido, indent=2, default=str).encode("utf-8")

        # 2. Sellar la evidencia (S3 con Object Lock, SHA-256).
        s3_key, sha256_stored = self._store.seal_evidence(
            run_id,
            contenido_bytes,
            f"evidencia-{run_id}.json",
        )

        # 3. Crear y guardar el manifiesto.
        manifiesto = {
            "run_id": run_id,
            "s3_key": s3_key,
            "sha256": sha256_stored,
            "sealed_at": datetime.now(timezone.utc).isoformat(),
            "archivos": [f"evidencia-{run_id}.json"],
        }
        manifiesto_key = self._store.put_manifest(run_id, manifiesto)

        # 4. Calcular SHA-256 de lo que se selló para verificar integridad.
        sha256_calculated = hashlib.sha256(contenido_bytes).hexdigest()
        integridad = "ok" if sha256_stored == sha256_calculated else "alterada"

        # 5. Guardar la entidad Evidencia.
        evidencia = Evidencia(
            evidencia_id=f"ev-{run_id}",
            run_id=run_id,
            s3_key=s3_key,
            sha256=sha256_stored,
            sealed_at=datetime.now(timezone.utc),
            archivos=list(manifiesto["archivos"]),
            manifiesto_key=manifiesto_key,
        )
        self._repo.save_evidencia(evidencia)

        # 6. Registrar entradas de custodia: SEALED y VERIFIED.
        ahora = datetime.now(timezone.utc)
        self._repo.append_custody_entry(
            run_id,
            "sistema",
            AccionCustodia.SEALED,
            {
                "s3_key": s3_key,
                "sha256": sha256_stored,
                "manifiesto_key": manifiesto_key,
            },
        )
        self._repo.append_custody_entry(
            run_id,
            "sistema",
            AccionCustodia.VERIFIED,
            {
                "sha256_stored": sha256_stored,
                "sha256_calculated": sha256_calculated,
                "integridad": integridad,
            },
        )

        # 7. Actualizar el run.
        run.updated_at = ahora
        self._repo.save_run(run)

        return VerificarEvidenciaResult(
            run=run,
            evidencia=evidencia,
            sha256_stored=sha256_stored,
            sha256_calculated=sha256_calculated,
            integridad=integridad,
            sealed_at=evidencia.sealed_at.isoformat(),
        )

    def _verificar_sellada(self, run: Run, evidencia: Evidencia) -> VerificarEvidenciaResult:
        """Compara lo que hay hoy en el almacén con el hash guardado al sellar."""
        calculado = hashlib.sha256(self._store.get_evidence_bytes(evidencia.s3_key)).hexdigest()
        integridad = "ok" if calculado == evidencia.sha256 else "alterada"
        self._repo.append_custody_entry(
            run.run_id,
            "sistema",
            AccionCustodia.VERIFIED,
            {"sha256_stored": evidencia.sha256, "sha256_calculated": calculado, "integridad": integridad},
        )
        return VerificarEvidenciaResult(
            run=run,
            evidencia=evidencia,
            sha256_stored=evidencia.sha256,
            sha256_calculated=calculado,
            integridad=integridad,
            sealed_at=evidencia.sealed_at.isoformat(),
        )

    def _construir_contenido_evidencia(self, run: Run) -> dict:
        """Construye el diccionario con todo el contenido de evidencia del run."""
        fases = (Fase.INITIAL, Fase.REATTACK)
        return {
            "hallazgos": [asdict(h) for h in self._repo.list_hallazgos(run.run_id)],
            "tecnicas": [asdict(t) for f in fases for t in self._repo.list_tecnicas(run.run_id, f)],
            "decisiones": [asdict(d) for f in fases for d in self._repo.list_decisiones(run.run_id, f.value)],
            "recomendaciones": [asdict(r) for r in self._repo.list_recomendaciones(run.run_id)],
            "run_id": run.run_id,
            "mode": run.mode.value,
            "status": run.status.value,
            "created_at": run.created_at.isoformat() if run.created_at else None,
            "updated_at": run.updated_at.isoformat() if run.updated_at else None,
            "score_before": run.score_before,
            "score_after": run.score_after,
            "segundos_deteccion": run.segundos_deteccion,
            "recursos_tocados": run.recursos_tocados,
            "iocs": run.iocs,
            "veredicto": {
                "resultado": run.veredicto.resultado.value if run.veredicto else None,
                "severidad": run.veredicto.severidad if run.veredicto else None,
                "resumen": run.veredicto.resumen if run.veredicto else None,
                "tecnicas": run.veredicto.tecnicas if run.veredicto else [],
                "evidencia_event_ids": run.veredicto.evidencia_event_ids if run.veredicto else [],
            } if run.veredicto else None,
        }
