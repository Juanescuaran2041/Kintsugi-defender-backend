# Implementation Plan: Kintsugi Defender Backend

## Overview

**Entrega: lunes 14-dic-2026, 23:59 CDMX.** Criterios del jurado en `docs/hackathon.md`.

| Cuándo | Meta |
|---|---|
| Sáb 12 | G0 y frontend F0 |
| Dom 13 | G1–G4, frontend F1–F3 y **primer despliegue**; dashboard en modo mock publicado como respaldo |
| Lun 14 | G5, README y video; **entregar antes de las 20:00** |

**Si falta tiempo, se recorta en este orden:** opcionales, 5.4 (`live`), pulido visual.

Las tareas se reparten por **grupos con carriles paralelos**, no por días. G0 desbloquea todo; G1, G2 y G3 avanzan a la vez; G4 y G5 integran. Las tareas con `*` son opcionales y van al final. `R#.#` = requirement y criterio de aceptación.

| Grupo | Contenido | Depende de | Paralelo con |
|---|---|---|---|
| G0 | Base: estructura, dominio, puertos, fakes | — | Frontend F0 |
| G1 | Casos de uso + tests unitarios | G0 | G2, G3, Frontend |
| G2 | Adaptadores AWS | G0 | G1, G3, Frontend |
| G3 | Stack CDK | 0.1 | G1, G2, Frontend |
| G4 | Handlers y orquestación | G1 (G2, G3 para desplegar) | Frontend |
| G5 | Replay, deploy y e2e | G4 | — |
| G6 | Docs y teardown | contrato de design.md | cualquiera |
| G8 | Asistente y consultas de CLI web | G0, G4 | Frontend F7 |

**Reparto sugerido (3 personas):** A: G0 → G1 → G4. B: G2 → G5. C: G3 → G6. El dashboard es un carril aparte (ver su `tasks.md`).

**Camino crítico:** G0 → G1 → G4 → G5.

**Convenciones:** una rama por grupo; un commit por tarea, Conventional Commits en inglés con sufijo `[x.y]`, marcando `[x]` en ese mismo commit. `python -m pytest tests/unit/ -q` debe pasar antes de cada commit. Python 3.12 (`py -3.12 -m venv .venv`); CDK con `npx aws-cdk`.

---

## Decisiones (prevalecen sobre design.md, requirements.md y steering)

| # | Decisión |
|---|---|
| D1 | Variables: `ATTACKER_MAX_STEPS` (10), `DEFENDER_MAX_STEPS` (20), `MAX_TOKENS_PER_INVOKE` (4096), `CLOUDTRAIL_POLL_TIMEOUT_SECONDS` (300), `BUDGET_ALERT_THRESHOLD_USD` (10), `AWS_DEFAULT_REGION`. |
| D2 | Nombres: `kill_switch_port.py`, `ssm_kill_switch.py`, `tests/unit/fakes/`. Kill switch en SSM. |
| D3 | T1526 = `s3:ListBuckets` (no `ec2:DescribeRegions`). |
| D4 | Step Functions **Standard**. Estados: Attack → Investigate → Recommend → WaitApproval → Apply → Reattack → Score → Seal. El kill switch se comprueba dentro del caso de uso, sin estado propio. |
| D5 | Sin Strands. El atacante es un **agente generativo**: en cada paso el LLM recibe el catálogo MITRE cerrado y los resultados anteriores, y responde un JSON; el código lo valida y ejecuta. El LLM nunca toca AWS. Ver D20 y D21. |
| D6 | Todas las técnicas del atacante usan las **credenciales del usuario señuelo**, que tiene el permissions boundary. Si no, las remediaciones no cambian el reataque. |
| D7 | `aplicar_recomendaciones` solo ejecuta acciones de un **catálogo cerrado** (deny inline sobre el usuario señuelo, alarma, regla de detección). El JSON que escribe el LLM se muestra al operador, nunca se ejecuta tal cual. |
| D8 | El `Run` guarda `task_token` y `score_breakdown`. Al decidir la última recomendación se llama `SendTaskSuccess`; un rechazo nunca llama `SendTaskFailure` (R7.4). |
| D9 | `RunRepository` añade `save_tecnica` / `list_tecnicas(run_id, fase)` (`initial` \| `reattack`), usa `get_recomendacion(run_id, rec_id)` y `append_custody_entry(run_id, actor, action, detail)`. Sin GSIs: no hay endpoint que los use. |
| D10 | El kill switch se reinicia al crear un Run nuevo (`InitRun`). |
| D11 | **En `replay`, ataque, apply y reataque son reales** contra el laboratorio; solo los registros vienen de un dataset grabado en formato CloudTrail, consultado con **Athena** en su propia tabla. `SIMULATED_LAB=1` (al desplegar) simula el laboratorio para desarrollo local y como respaldo. |
| D12 | La API exige un token de operador en `Authorization: Bearer`, salvo `OPTIONS`. Sin él, cualquiera con la URL puede lanzar ataques o aplicar cambios IAM. |
| D13 | Puntaje: `cobertura` = técnicas `blocked`/`detected` ÷ 5 (`detected` = cubierta por una detección **aplicada**); `reducción` = 1 − recursos_tocados_después ÷ antes (0 en el ataque inicial); `detección` = max(0, 1 − segundos_hasta_detectar ÷ timeout). |
| D14 | **G0 congela lo que comparten G1–G3:** enum `AccionRemediacion` (catálogo de D7) y `Recomendacion.accion`; séptimo puerto `RemediationPort.apply(accion)`; `TecnicaAtaque.fase`; `Run.task_token` y `score_breakdown`; en `config.py`, los nombres de variables de recursos (tablas, buckets, parámetro SSM, ARN de la máquina de estados, secreto del token) y el esquema PK/SK de design.md. El token de operador se genera en Secrets Manager (3.3) y lo lee `api_handler`. |
| D15 | `GET /runs/{runId}/status` incluye `tecnicas: [{id, inicial, reataque, explicacion}]` (`explicacion`: la del reataque si existe; si no, la inicial), con valores `success` \| `blocked` \| `detected` \| `error` \| `null` (sin ejecutar). Sin esto el dashboard no puede mostrar qué cambió en el reataque (R8.2). |
| D19 | **Reataque real:** (a) `WaitState` de 30 s entre Apply y Reattack, porque IAM tarda en propagar (3.3, 4.2); (b) `REVOCAR_CLAVE_FILTRADA` pone la clave `Inactive` con `UpdateAccessKey` y **nunca la borra**, para que `reset()` la restaure; es la única forma de bloquear T1078.004; (c) `detected` no lo devuelve AWS: en la fase `reattack`, 1.1 lee las recomendaciones aplicadas y superpone `CUBRE` al resultado. |
| D20 | **Decisión y bitácora (trazabilidad).** El LLM responde `{"observacion", "razonamiento", "tecnica"}`: qué vio, por qué decide y qué hará. El código exige: técnica del catálogo y sin ejecutar en esa fase, `T1078.004` primero, allowlist, kill switch y límite de pasos. **Cada propuesta se guarda, también las rechazadas**, como `DecisionAtacante(paso, fase, observacion, razonamiento, tecnica_propuesta, aceptada, motivo_rechazo, origen: llm\|fallback, resultado, timestamp)`, append-only. Con dos respuestas inválidas seguidas o Bedrock caído, el paso sigue el orden del catálogo (`origen=fallback`). Se intentan las cinco técnicas en cada fase, para que el puntaje sea comparable (sustituye el orden fijo de R2.1). La explicación de cada técnica es el `razonamiento` de su decisión. El defensor **nunca lee la bitácora** (R3.1). En `replay` los registros grabados pueden ir en otro orden: se comparan por técnica. |
| D21 | **Veredicto.** El defensor devuelve `Veredicto(resultado: compromiso_confirmado\|intento_bloqueado\|sin_evidencia, severidad, resumen, tecnicas, evidencia_event_ids)` en JSON. Los eventIDs que no estén en los registros se descartan; si el JSON no sirve, el código calcula un veredicto a partir de los hallazgos. |
| D22 | `GET /runs/{runId}/status` añade `decisiones: [...]` y `veredicto` (o `null`), sin endpoints nuevos. |
| D16 | El laboratorio conserva estado: `RemediationPort.reset()` quita en `InitRun` las políticas y alarmas de runs anteriores, junto al reinicio del kill switch. |
| D17 | Modelo por defecto: un inference profile disponible, `us.anthropic.claude-haiku-4-5-20251001-v1:0` (Claude 3.5 Sonnet v2 ya no aparece). El rol de Lambda necesita `bedrock:InvokeModel` sobre el profile y sobre el `foundation-model` en cada región a la que enruta. |
| D18 | `AttackToolsPort` expone `validate_target_arn`, `target_arn(tecnica)` y `execute(tecnica)`; las credenciales del señuelo viven en el adaptador y no cruzan el dominio. |

---

## Tasks

## G0 — Base (bloquea G1 y G2)

- [x] 0.1 Estructura, `pyproject.toml` (boto3, pytest, hypothesis, aws-cdk-lib) y `__init__.py` — _R13.1_
- [x] 0.2 Entidades de dominio, `shared/exceptions.py`, `shared/config.py` (D1, D8, D14) — _R2.1, R3.2, R5.1, R6.1_
- [x] 0.3 Siete puertos `typing.Protocol` (D2, D9, D14) y test que falla si `domain/` o `application/` importan boto3/botocore — _R13.1, R13.2_
- [x] 0.4 Fakes de los siete puertos — _R13.3, R13.4_
- [x] 0.5 **Antes de 1.1, 1.2 y 2.1:** `DecisionAtacante`, `Veredicto`, `Run.veredicto`; `RunRepository.save_decision(run_id, decision)` y `list_decisiones(run_id, fase)`; SK `DECISION#{fase}#{paso:03d}`; ampliar el fake y sus tests — _D20, D21_

## G1 — Casos de uso (cada uno con sus tests unitarios con fakes)

- [x] 1.1 `ejecutar_ataque`: agente generativo (D20), validación y bitácora, fallback, kill switch y allowlist antes de cada paso, límite de pasos, fase `initial`/`reattack` con `CUBRE` (D19). Tests: técnica fuera de catálogo, repetida, JSON roto y Bedrock caído — _R2.1–2.3, R2.6, R8.1, R12.1_
- [x] 1.2 `investigar_incidente`: timeline, radio de explosión, IOCs, 2–3 hipótesis, **veredicto** (D21), timeout de polling — _R3, R4, R11_
- [x] 1.3 `generar_recomendacion`: 1–5, ordenadas por riesgo, ligadas a eventIDs, con `accion` del catálogo (D7). Validar la salida del LLM — _R6_
- [x] 1.4 `aprobar_recomendacion`: aprobar/rechazar, custodia, avisar cuando estén todas decididas (D8) — _R7.1–7.4_
- [x] 1.5 `aplicar_recomendaciones` (**faltaba**): aplica solo las `aprobada`, las marca `aplicada`, registra `APPLIED`; sin aprobación lanza `UnapprovedRecommendationError` — _R7.1_
- [x] 1.6 `calcular_puntaje` + comparación de reataque (D13) — _R8.2, R8.3, R9.1, R9.2_
- [x] 1.7 `verificar_evidencia`: sellar, manifiesto, verificar, custodia — _R5_

## G2 — Adaptadores (solo dependen de los puertos)

- [x] 2.1 `dynamo_run_repository.py`, custodia con `attribute_not_exists(SK)` — _R5.3, R7.2, R9.2_
- [x] 2.2 `boto3_attack_tools.py` + aplicación de las acciones del catálogo (D3, D6, D7) — _R2.1, R2.2, R2.4_
- [x] 2.3 `simulated_lab.py` (`SIMULATED_LAB=1`, D11): una técnica devuelve `AccessDenied` **solo** si se aplicó la acción que la cubre — _R11.2_
- [x] 2.4 `ssm_kill_switch.py` — _R2.3_
- [x] 2.5 `athena_log_query.py` (live y replay) — _R3.1, R11_
- [x] 2.6 `bedrock_reasoning.py`: `converse`, límite de tokens, Guardrails — _R2.5, R2.7, R12.2_
- [x] 2.7 `s3_evidence_store.py`: Object Lock governance + SHA-256 — _R5.1_

## G3 — Infraestructura (un solo stack)

- [x] 3.1 Laboratorio: bucket señuelo, usuario IAM + boundary, access key en Secrets Manager, CloudTrail con **data events del bucket señuelo** (sin ellos T1530 no aparece), Athena, SSM, Budgets — _R1.1, R1.4, R1.5, R2.4, R12.3_
- [x] 3.2 Datos: DynamoDB (una sola tabla) y bucket de evidencia con Object Lock — _R5.1, R5.3_
- [x] 3.3 App: Lambdas (Python 3.12, timeout > polling), Step Functions (D4), HTTP API con CORS — _R1.3, R10.1, R10.4_

## G4 — Handlers y orquestación

- [x] 4.1 `api_handler.py`: los nueve endpoints (status con `tecnicas`, D15), validación, 400/401/404/409/422 sin stack traces, token (D12), `StartExecution` → 202 — _R10_
- [x] 4.2 `task_handler.py`: un handler que despacha por `action`, guarda `task_token`, en `InitRun` reinicia kill switch y laboratorio (D8, D10, D16) — _R7.1, R10.2, R10.3_
- [x] 4.3 Test del ciclo completo en memoria: handlers + fakes, de `POST /runs` al puntaje — _R10, R13.4_

## G5 — Replay, despliegue y extremo a extremo

- [x] 5.1 `tests/fixtures/cloudtrail_replay.json` en formato CloudTrail con las cinco técnicas, cargado en S3 para Athena — _R3.4, R11.2_
- [x] 5.2 `cdk synth` y `cdk deploy` en la cuenta lab (pedir confirmación: crea recursos con costo) — _R1.1_
- [x] 5.3 Run completo en `replay` contra la API desplegada, con el dashboard — _R10.6_
- [x] 5.4 *Si sobra tiempo:* run completo en `live` — _R11.1_

## G6 — Documentación y limpieza

- [x] 6.1 `docs/api.md` (copiar el contrato de design.md) y `docs/scoring-formula.md` (D13) — _R9.3, R10.1_
- [x] 6.2 `scripts/teardown.py`: vaciar con `BypassGovernanceRetention`, borrar access keys, luego `cdk destroy` — _R1.2, R12.4_
- [x] 6.3 `README.md`: despliegue, variables, limpieza. El token del jurado va **solo en el formulario de entrega**, nunca en el repo — _R1_
- [x] 6.4 Diagrama de arquitectura y para qué se usa cada servicio AWS (35% de la nota)
- [ ] 6.5 Video **de máximo 5 min** (apuntar a 4:30; pasarse descalifica): problema e impacto, arquitectura AWS, demo en vivo, qué tiene de nuevo
- [ ] 6.6 Entregar: repo público, enlace de la demo, video, integrantes que contribuyeron

## G8 — Asistente y consultas de CLI web

- [ ] 8.1 Escribir primero las pruebas de run inexistente y aislamiento con `FakeRunRepository` y un motor espía. Definir el puerto `ChatEngine`. _R13, R14.1–R14.3_
- [ ] 8.2 Implementar `construir_contexto` y `ConsultarAsistente`. Probar cero frente a nulo, filtrado de secretos y ausencia de escrituras. _R14.2–R14.4_
- [ ] 8.3 Implementar `BedrockChat` con cliente compartido, límites y respaldo. Probar texto con llaves, respuesta vacía, timeout y fallo del proveedor sin AWS. _R14.3–R14.5_
- [ ] 8.4 Conectar `ApiHandler` y `lambdas.py`. Probar 200, 400, 401, 404 y 503, y que las cuatro lecturas de la CLI no llamen al modelo. _R14, R15_
- [ ] 8.5 Registrar la ruta y los permisos mínimos en CDK. Verificar la plantilla, actualizar `docs/api.md` y ejecutar la suite unitaria. _R13, R14, R15_

## Opcionales

- [ ]* 7.1 Property tests con Hypothesis (Properties 1–19 de design.md) — _design: Testing Strategy_
- [ ]* 7.2 `scripts/check_domain_imports.py` en CI (el test de 0.3 ya lo cubre) — _R13.1_
- [ ]* 7.3 Exportar hallazgos en JSON para Security PR Guardian

---

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["0.1"] },
    { "id": 1, "tasks": ["0.2", "3.1", "3.2", "6.1"] },
    { "id": 2, "tasks": ["0.3"] },
    { "id": 3, "tasks": ["0.4", "0.5", "2.1", "2.2", "2.3", "2.4", "2.5", "2.6", "2.7"] },
    { "id": 4, "tasks": ["1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7"] },
    { "id": 5, "tasks": ["4.1", "4.2", "5.1"] },
    { "id": 6, "tasks": ["3.3", "4.3", "6.2"] },
    { "id": 7, "tasks": ["5.2"] },
    { "id": 8, "tasks": ["5.3", "6.3", "6.4"] },
    { "id": 9, "tasks": ["5.4", "6.5", "7.1", "7.2", "7.3"] },
    { "id": 10, "tasks": ["6.6"] },
    { "id": 11, "tasks": ["8.1"] },
    { "id": 12, "tasks": ["8.2", "8.3"] },
    { "id": 13, "tasks": ["8.4"] },
    { "id": 14, "tasks": ["8.5"] }
  ]
}
```
