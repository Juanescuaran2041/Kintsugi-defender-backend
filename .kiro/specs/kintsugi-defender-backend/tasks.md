# Implementation Plan: Kintsugi Defender Backend

## Overview

Plan de cuatro días para el hackathon (Código Facilito + AWS). Cada día produce un entregable funcional autónomo. Las tareas marcadas con `*` son opcionales y pueden omitirse para cumplir el MVP. Las referencias a requisitos usan la notación `R#.#` (número de Requirement y número de criterio de aceptación).

---

## Tasks

- [ ] 1. **Día 1 — Infraestructura, dominio y agente atacante**

  - [ ] 1.1 Crear la estructura de directorios y archivos `__init__.py`
    - Crear `src/domain/entities/`, `src/domain/ports/`, `src/application/`, `src/adapters/inbound/`, `src/adapters/outbound/`, `src/shared/`, `tests/unit/`, `tests/unit/properties/`, `tests/integration/`
    - Añadir `pyproject.toml` (o `requirements.txt`) con dependencias: boto3, hypothesis, pytest, aws-cdk-lib
    - _Requisitos: R13.1, R13.2_

  - [ ] 1.2 Definir entidades de dominio
    - Implementar `src/domain/entities/run.py` (`Run`, `RunMode`, `RunStatus`)
    - Implementar `src/domain/entities/tecnica_ataque.py` (`TecnicaAtaque`, `TecnicaID`, `TecnicaStatus`)
    - Implementar `src/domain/entities/hallazgo.py` (`Hallazgo`)
    - Implementar `src/domain/entities/recomendacion.py` (`Recomendacion`, `TipoRecomendacion`, `NivelRiesgo`, `EstadoRecomendacion`)
    - Implementar `src/domain/entities/evidencia.py` (`Evidencia`)
    - Implementar `src/shared/exceptions.py` con todas las excepciones de dominio
    - _Requisitos: R2.1, R3.2, R5.1, R6.1, R13.1_

  - [ ] 1.3 Definir todos los puertos de salida como `typing.Protocol`
    - Implementar `src/domain/ports/run_repository.py` (`RunRepository`)
    - Implementar `src/domain/ports/reasoning_engine.py` (`ReasoningEngine`)
    - Implementar `src/domain/ports/log_query_port.py` (`LogQueryPort`)
    - Implementar `src/domain/ports/evidence_store.py` (`EvidenceStore`)
    - Implementar `src/domain/ports/attack_tools_port.py` (`AttackToolsPort`)
    - Implementar `src/domain/ports/killswitch_port.py` (`KillSwitchPort`)
    - Verificar que ningún archivo en `src/domain/` importa boto3 (añadir lint check)
    - _Requisitos: R13.2, R13.1_

  - [ ] 1.4 Implementar fakes de todos los puertos para tests unitarios
    - Crear `tests/unit/fakes.py` con `FakeRunRepository`, `FakeReasoningEngine`, `FakeLogQueryPort`, `FakeEvidenceStore`, `FakeAttackToolsPort`, `FakeKillSwitchPort`
    - `FakeAttackToolsPort` acepta un dict de respuestas configurables por técnica
    - `FakeReasoningEngine` acepta respuestas configurables por prompt
    - _Requisitos: R13.3, R13.4_

  - [ ] 1.5 Implementar caso de uso `ejecutar_ataque`
    - Crear `src/application/ejecutar_ataque.py`
    - Verificar kill switch antes de cada técnica; si activo → marcar Run como `INTERRUPTED` y lanzar `KillSwitchActiveError`
    - Validar ARN destino mediante `AttackToolsPort.validate_target_arn` antes de cada técnica; si falla → abortar técnica y registrar en Run
    - Ejecutar técnicas en orden: T1078.004 → T1087.004 → T1526 → T1530 → IAM escalation
    - Respetar `MAX_ATTACK_STEPS` y `MAX_TOKENS_PER_INVOKE` leyendo del entorno; al alcanzar el límite retornar resultados parciales
    - Persistir estado del Run y cada `TecnicaAtaque` vía `RunRepository`
    - _Requisitos: R2.1, R2.2, R2.3, R2.6, R2.7_

  - [ ]* 1.6 Escribir tests unitarios para `ejecutar_ataque`
    - Test: Kill switch activo detiene la secuencia en el primer paso (Property 2)
    - Test: ARN fuera de allowlist aborta la técnica y registra el intento (Property 1)
    - Test: Límite de pasos se respeta y se retornan resultados parciales (Property 3)
    - Test: flujo nominal ejecuta las cinco técnicas en orden correcto
    - _Requisitos: R2.1, R2.2, R2.3, R2.6_

  - [ ]* 1.7 Escribir property test para `ejecutar_ataque`
    - **Property 1: Toda acción del atacante apunta a un recurso en la allowlist**
    - **Validates: Requisito R2.2**
    - **Property 2: Kill switch activo detiene toda ejecución**
    - **Validates: Requisito R2.3**
    - **Property 3: Límite de pasos se respeta para cualquier configuración**
    - **Validates: Requisitos R2.6, R12.1**

  - [ ] 1.8 Implementar adaptador `boto3_attack_tools.py`
    - Crear `src/adapters/outbound/boto3_attack_tools.py`
    - Implementar `validate_target_arn`: comprueba account ID, región y pertenencia a `ALLOWLIST_ARNS`
    - Implementar `execute_t1078_004`: autenticación con credencial "filtrada" vía `sts.get_caller_identity`
    - Implementar `execute_t1087_004`: `iam.list_users` en la cuenta lab
    - Implementar `execute_t1526`: `ec2.describe_regions` para enumeración de servicios
    - Implementar `execute_t1530`: `s3.get_object` sobre el bucket señuelo
    - Implementar `execute_iam_escalation`: `iam.attach_user_policy` que debe recibir `AccessDenied`
    - _Requisitos: R2.1, R2.2, R2.4_

  - [ ] 1.9 Implementar adaptador `ssm_killswitch.py`
    - Crear `src/adapters/outbound/ssm_killswitch.py`
    - `is_active()`: lee parámetro SSM `/kintsugi/killswitch`; retorna `True` si valor es `"active"`
    - `activate()` / `deactivate()`: escribe `"active"` / `"inactive"` en SSM
    - _Requisitos: R2.3_

  - [ ] 1.10 Implementar stack CDK — recursos del laboratorio
    - Crear `infra/kintsugi_stack.py` con `KintsugiDefenderStack`
    - Provisionar: bucket S3 señuelo, usuario IAM con access key en Secrets Manager, CloudTrail trail con destino S3 y retención 7 días, base de datos Athena y tabla con partition projection, parámetro SSM kill switch, AWS Budgets alert leyendo `BUDGET_ALERT_THRESHOLD_USD`
    - Añadir permissions boundary al rol del Agente Atacante
    - _Requisitos: R1.1, R1.3, R1.4, R1.5, R12.3_

  - [ ] 1.11 Punto de control — Día 1
    - Verificar que `pytest tests/unit/ -q` pasa sin credenciales AWS
    - Verificar que `cdk synth` produce un template válido sin errores
    - Consultar al usuario si hay dudas antes de continuar.

- [ ] 2. **Día 2 — Agente Defensor, evidencia y cadena de custodia**

  - [ ] 2.1 Implementar adaptador `athena_log_query.py`
    - Crear `src/adapters/outbound/athena_log_query.py`
    - `query_cloudtrail`: ejecuta consulta Athena sobre la tabla CloudTrail con partition projection; reintenta hasta `CLOUDTRAIL_POLLING_TIMEOUT_SECONDS` (default 300 s); si timeout → retorna eventos disponibles
    - `query_replay_dataset`: carga logs desde la ruta S3 `REPLAY_DATASET_S3_PATH` y los retorna como lista de dicts
    - _Requisitos: R3.1, R11.1, R11.2, R11.3_

  - [ ] 2.2 Implementar adaptador `bedrock_reasoning.py`
    - Crear `src/adapters/outbound/bedrock_reasoning.py`
    - Invocar `bedrock-runtime.converse` con el modelo `BEDROCK_MODEL_ID`; respetar `MAX_TOKENS_PER_INVOKE`
    - Aplicar Bedrock Guardrails si `GUARDRAIL_ID` está configurado
    - Lanzar `TokenLimitExceededError` al alcanzar el límite de tokens
    - _Requisitos: R2.5, R2.7, R12.2_

  - [ ] 2.3 Implementar caso de uso `investigar_incidente`
    - Crear `src/application/investigar_incidente.py`
    - Según `run.mode`: llamar `LogQueryPort.query_cloudtrail` (live) o `query_replay_dataset` (replay)
    - Construir línea de tiempo: lista de `Hallazgo` con `event_id`, `timestamp`, `event_name`, `source_ip`, `user_agent` por cada evento relevante
    - Calcular radio de explosión: ARNs únicos tocados, IOCs (IP, access_key_id, user_agent), mapeo de cada técnica a su ID MITRE
    - Generar 2-3 hipótesis vía `ReasoningEngine`; marcar cada una como confirmada o descartada con evidencia
    - Si timeout expiró durante polling → registrar condición en el primer `Hallazgo`
    - Persistir hallazgos vía `RunRepository`
    - _Requisitos: R3.1, R3.2, R3.3, R3.4, R3.5, R4.1, R4.2, R4.3_

  - [ ]* 2.4 Escribir tests unitarios para `investigar_incidente`
    - Test: línea de tiempo contiene los cinco campos requeridos por evento (Property 5)
    - Test: hipótesis generadas son siempre entre 2 y 3 (Property 6)
    - Test: polling respeta timeout y continúa con eventos parciales (Property 7)
    - Test: radio de explosión contiene todos los ARNs de los eventos (Property 8)
    - Test: IOCs extraídos cubren IP, access key y user agent (Property 9)
    - Test: cada técnica identificada mapea al ID MITRE correcto (Property 10)
    - _Requisitos: R3.2, R3.3, R3.5, R4.1, R4.2, R4.3_

  - [ ]* 2.5 Escribir property tests para `investigar_incidente`
    - **Property 5: Eventos de la línea de tiempo contienen todos los campos requeridos**
    - **Validates: Requisito R3.2**
    - **Property 7: Polling respeta el timeout configurado**
    - **Validates: Requisitos R3.5, R11.1, R11.3**
    - **Property 8: Radio de explosión contiene todos los ARNs tocados**
    - **Validates: Requisito R4.1**
    - **Property 9: IOCs completos extraídos de cualquier conjunto de eventos**
    - **Validates: Requisito R4.2**
    - **Property 10: Técnicas identificadas siempre mapean a IDs MITRE ATT&CK del catálogo**
    - **Validates: Requisito R4.3**

  - [ ] 2.6 Implementar adaptador `s3_evidence_store.py`
    - Crear `src/adapters/outbound/s3_evidence_store.py`
    - `seal_evidence`: sube `content` a S3 con Object Lock en modo governance; calcula SHA-256 del contenido; retorna `(s3_key, sha256_hex)`
    - `get_evidence_bytes`: descarga y retorna bytes del objeto S3
    - `put_manifest`: sube el manifiesto JSON a S3; retorna `s3_key`
    - _Requisitos: R5.1_

  - [ ] 2.7 Implementar caso de uso `verificar_evidencia`
    - Crear `src/application/verificar_evidencia.py`
    - Sellar el paquete de evidencia: invocar `EvidenceStore.seal_evidence` y `put_manifest`
    - El manifiesto debe incluir `sha256`, `sealed_at`, `run_id` y lista de `archivos`
    - Para verificación: descargar paquete, recalcular SHA-256, comparar con manifiesto; si difieren → lanzar `EvidenceTamperedError`
    - Registrar entrada `SEALED` / `VERIFIED` en cadena de custodia vía `RunRepository.append_custody_entry` usando `condition_expression = "attribute_not_exists(SK)"` (append-only)
    - _Requisitos: R5.1, R5.2, R5.3, R5.4_

  - [ ]* 2.8 Escribir tests unitarios para `verificar_evidencia`
    - Test: manifiesto contiene los cuatro campos obligatorios con contenido arbitrario (Property 12)
    - Test: SHA-256 recalculado coincide con el manifiesto para datos correctos (Property 11)
    - Test: SHA-256 modificado dispara `EvidenceTamperedError` (Property 11)
    - Test: número de entradas en cadena de custodia crece monotónicamente (Property 13)
    - _Requisitos: R5.1, R5.2, R5.3, R5.4_

  - [ ]* 2.9 Escribir property tests para `verificar_evidencia`
    - **Property 11: Hash de evidencia — round trip de integridad**
    - **Validates: Requisitos R5.1, R5.4**
    - **Property 12: Manifiesto de evidencia contiene todos los campos requeridos**
    - **Validates: Requisito R5.2**
    - **Property 13: Cadena de custodia es append-only**
    - **Validates: Requisito R5.3**

  - [ ] 2.10 Implementar adaptador `dynamo_run_repository.py`
    - Crear `src/adapters/outbound/dynamo_run_repository.py`
    - Implementar todos los métodos de `RunRepository` usando las tablas `KintsugiRuns`, `KintsugiFindings`, `KintsugiRecommendations`, `KintsugiEvidenceChain`
    - `append_custody_entry`: usa `ConditionExpression = "attribute_not_exists(SK)"` para garantizar append-only
    - _Requisitos: R5.3, R7.2, R9.2_

  - [ ] 2.11 Añadir tablas DynamoDB al stack CDK
    - Tablas `KintsugiRuns`, `KintsugiFindings`, `KintsugiRecommendations`, `KintsugiEvidenceChain`
    - GSI en `KintsugiRuns` (status/created_at) y en `KintsugiRecommendations` (run_id/estado)
    - Bucket S3 de evidencia con Object Lock habilitado
    - _Requisitos: R1.1, R5.1, R5.3_

  - [ ] 2.12 Punto de control — Día 2
    - Verificar que `pytest tests/unit/ -q` pasa sin credenciales AWS
    - Consultar al usuario si hay dudas antes de continuar.

- [ ] 3. **Día 3 — Recomendaciones, API REST, aprobación, reataque, puntaje y Step Functions**

  - [ ] 3.1 Implementar caso de uso `generar_recomendacion`
    - Crear `src/application/generar_recomendacion.py`
    - Invocar `ReasoningEngine` con el contexto de hallazgos y la línea de tiempo
    - Producir entre 1 y 5 `Recomendacion` con los siete campos obligatorios, priorizadas por `nivel_riesgo` de mayor a menor
    - Vincular cada recomendación al `hallazgo_id` y a los `evidencia_event_ids` de CloudTrail que la fundamentan
    - Persistir recomendaciones vía `RunRepository`
    - _Requisitos: R6.1, R6.2, R6.3_

  - [ ]* 3.2 Escribir tests unitarios para `generar_recomendacion`
    - Test: recomendaciones contienen los siete campos obligatorios (Property 14)
    - Test: número de recomendaciones está entre 1 y 5 (Property 15)
    - Test: orden de prioridad va de mayor a menor nivel de riesgo
    - _Requisitos: R6.1, R6.2_

  - [ ]* 3.3 Escribir property tests para `generar_recomendacion`
    - **Property 14: Recomendaciones contienen todos los campos requeridos**
    - **Validates: Requisito R6.1**
    - **Property 15: Número de recomendaciones dentro del rango permitido**
    - **Validates: Requisito R6.2**

  - [ ] 3.4 Implementar caso de uso `aprobar_recomendacion`
    - Crear `src/application/aprobar_recomendacion.py`
    - Si la recomendación ya tiene estado `aprobada` o `rechazada` → lanzar `RecommendationAlreadyDecidedError`
    - Si aprobada: actualizar `estado = APROBADA`, registrar `operador_id` y `decision_timestamp`; añadir entrada `APPROVED` a cadena de custodia
    - Si rechazada: actualizar `estado = RECHAZADA`, registrar motivo; añadir entrada `REJECTED`; el Run continúa válido
    - Cuando todas las recomendaciones tienen decisión → actualizar estado del Run a `APPLYING`
    - _Requisitos: R7.1, R7.2, R7.3, R7.4_

  - [ ]* 3.5 Escribir tests unitarios para `aprobar_recomendacion`
    - Test: aprobar recomendación ya decidida lanza `RecommendationAlreadyDecidedError` (Property 16)
    - Test: recomendación aplicada siempre tiene entrada `APPROVED` antes del timestamp de aplicación (Property 16)
    - Test: rechazo deja el Run en estado válido
    - _Requisitos: R7.1, R7.2, R7.4_

  - [ ]* 3.6 Escribir property test para `aprobar_recomendacion`
    - **Property 16: Toda recomendación aplicada tiene una aprobación registrada**
    - **Validates: Requisitos R7.1, R7.2**

  - [ ] 3.7 Implementar caso de uso `calcular_puntaje`
    - Crear `src/application/calcular_puntaje.py`
    - Fórmula: `round(coverage×40 + blast_reduction×40 + detection_time×20)` donde cada componente está en [0.0, 1.0]
    - Resultado siempre en [0, 100]; persistir `score_before` y `score_after` en el Run vía `RunRepository.update_scores`
    - Generar comparación de reataque: listar técnicas que cambiaron de `success` a `blocked`/`detected`, diferencia en radio de explosión
    - _Requisitos: R8.2, R8.3, R9.1, R9.2_

  - [ ]* 3.8 Escribir tests unitarios y property test para `calcular_puntaje`
    - Test: puntaje con componentes extremos (todos en 0 → 0; todos en 1 → 100) (Property 18)
    - Test: comparación de reataque detecta todos los cambios de estado (Property 17)
    - **Property 18: Puntaje siempre en rango 0-100**
    - **Validates: Requisito R9.1**
    - **Property 17: Comparación de reataque detecta todos los cambios de estado**
    - **Validates: Requisitos R8.2, R8.3**
    - _Requisitos: R8.2, R8.3, R9.1_

  - [ ] 3.9 Implementar Lambda handlers (inbound adapters)
    - Crear `src/adapters/inbound/api_handler.py`: enruta peticiones de API Gateway a los casos de uso; mapea excepciones de dominio a HTTP 400/404/409/422/500; nunca expone stack traces
    - Crear `src/adapters/inbound/task_handler.py`: ejecuta casos de uso invocados desde Step Functions
    - Validar `mode` en `POST /runs`; retornar HTTP 400 con `error`+`message`+`field` si es inválido
    - _Requisitos: R10.1, R10.2, R10.3, R10.5, R10.6_

  - [ ]* 3.10 Escribir tests unitarios para `api_handler`
    - Test: request con `mode` inválido retorna HTTP 400 con cuerpo JSON correcto (Property 19)
    - Test: request con campos faltantes retorna HTTP 400
    - _Requisitos: R10.5_

  - [ ]* 3.11 Escribir property test para `api_handler`
    - **Property 19: Respuestas inválidas a la API retornan HTTP 400**
    - **Validates: Requisito R10.5**

  - [ ] 3.12 Añadir API Gateway y Step Functions al stack CDK
    - API Gateway HTTP API con CORS (`Allow-Origin: *`, `Allow-Methods: GET, POST, OPTIONS`, `Allow-Headers: Content-Type, Authorization`)
    - Registrar todos los endpoints de R10.1; integración proxy con `api_handler` Lambda
    - Step Functions Standard Workflow con la máquina de estados del diseño (incluye `waitForTaskToken` para aprobación humana)
    - `POST /runs` invoca `StartExecution` asíncronamente y retorna 202 con `execution_arn`
    - _Requisitos: R1.1, R10.1, R10.2, R10.3, R10.4, R10.6_

  - [ ] 3.13 Integrar el ciclo completo de extremo a extremo
    - Cablear `api_handler` → `StartExecution` → Step Functions → `task_handler` → casos de uso → adaptadores
    - Verificar que el patrón `waitForTaskToken` funciona: el endpoint de aprobación llama `SendTaskSuccess`/`SendTaskFailure` para reanudar el workflow
    - _Requisitos: R7.1, R10.2, R10.3_

  - [ ] 3.14 Punto de control — Día 3
    - Verificar que `pytest tests/unit/ -q` pasa sin credenciales AWS
    - Verificar que `cdk deploy` provisiona correctamente en la cuenta lab
    - Ejecutar un run completo de extremo a extremo en modo `replay` y validar el score
    - Consultar al usuario si hay dudas antes de continuar.

- [ ] 4. **Día 4 — Modo replay, documentación, demo y teardown**

  - [ ] 4.1 Implementar y verificar modo replay completo
    - Crear un dataset de logs pregrabado de ejemplo en `tests/fixtures/cloudtrail_replay.json` que cubra las cinco técnicas del catálogo
    - Verificar que `POST /runs` con `mode: replay` inicia el Run en modo replay y el Agente Defensor usa el dataset fijo
    - _Requisitos: R3.4, R10.6, R11.2_

  - [ ] 4.2 Documentar fórmula de puntaje
    - Crear `docs/scoring-formula.md` con la definición completa de la fórmula, método de normalización de cada componente y ejemplos de cálculo
    - _Requisitos: R9.3_

  - [ ] 4.3 Crear script de teardown
    - Crear `scripts/teardown.sh` que elimine objetos de S3 (bucket señuelo, bucket de evidencia), tablas DynamoDB (vaciar ítems) y access key IAM del usuario señuelo antes de `cdk destroy`
    - _Requisitos: R1.2, R12.4_

  - [ ] 4.4 Documentar la API REST para el equipo de frontend
    - Crear `docs/api.md` con ejemplos de request/response para todos los endpoints de R10.1; incluir el flujo de polling con `execution_arn`
    - _Requisitos: R10.1_

  - [ ] 4.5 Crear README con diagrama de arquitectura y guion de demo
    - Escribir `README.md` en la raíz con: diagrama Mermaid de arquitectura, instrucciones de despliegue (`cdk deploy`), variables de entorno requeridas, guion de demo de 5 minutos paso a paso, y comandos de limpieza
    - _Requisitos: R1.2, R1.3_

  - [ ]* 4.6 Añadir lint check de imports de dominio en CI
    - Crear `scripts/check_domain_imports.py` que recorre `src/domain/` y `src/application/` y falla si detecta `import boto3` o `import botocore`
    - **Property 20: Ningún módulo de domain/ ni application/ importa boto3**
    - **Validates: Requisito R13.1**

  - [ ]* 4.7 (Opcional) Exportar hallazgos en JSON para Security PR Guardian
    - Añadir endpoint `GET /runs/{runId}/findings/export` que retorna la lista de `Hallazgo` serializada como JSON compatible con Security PR Guardian
    - Marcar como tarea futura; no forma parte del MVP del hackathon

  - [ ] 4.8 Punto de control final
    - Verificar que `pytest tests/unit/ -q` pasa en limpio
    - Verificar que `cdk synth` y `cdk deploy` completan sin errores
    - Revisar que todos los endpoints de la API retornan las respuestas correctas con el dataset de replay
    - Consultar al usuario si hay dudas antes de la demo.

---

## Notes

- Las tareas marcadas con `*` son opcionales y pueden omitirse para cumplir el MVP del hackathon.
- Las property tests (Hypothesis) están marcadas como opcionales para el MVP; los tests unitarios básicos con fakes **sí son parte del MVP**.
- El ciclo completo puede probarse de extremo a extremo con `mode: replay` sin incurrir en costos de CloudTrail ni Athena reales.
- El check de imports boto3 en dominio y aplicación (tarea 4.6) puede ejecutarse localmente con `python scripts/check_domain_imports.py`.
- Cada Lambda handler importa casos de uso de `src/application/`; los adaptadores se inyectan en el handler usando variables de entorno para los nombres de los recursos AWS.

---

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1"] },
    { "id": 1, "tasks": ["1.2", "1.3"] },
    { "id": 2, "tasks": ["1.4", "1.8", "1.9", "1.10"] },
    { "id": 3, "tasks": ["1.5"] },
    { "id": 4, "tasks": ["1.6", "1.7", "2.1", "2.2", "2.6"] },
    { "id": 5, "tasks": ["2.3", "2.10"] },
    { "id": 6, "tasks": ["2.4", "2.5", "2.7", "2.11"] },
    { "id": 7, "tasks": ["2.8", "2.9", "3.1"] },
    { "id": 8, "tasks": ["3.2", "3.3", "3.4", "3.7"] },
    { "id": 9, "tasks": ["3.5", "3.6", "3.8", "3.9"] },
    { "id": 10, "tasks": ["3.10", "3.11", "3.12"] },
    { "id": 11, "tasks": ["3.13"] },
    { "id": 12, "tasks": ["4.1", "4.2", "4.3", "4.4", "4.5"] },
    { "id": 13, "tasks": ["4.6", "4.7", "4.8"] }
  ]
}
```
