# Design Document

> **Revisión 2026-12-12:** la sección *Decisiones* de `tasks.md` prevalece sobre este documento.

## Overview

Kintsugi Defender Backend es un sistema Purple Team construido sobre arquitectura hexagonal ligera. Dos agentes de IA (Atacante y Defensor) se orquestan mediante AWS Step Functions Standard Workflows y se exponen a través de una API REST en API Gateway. El dominio y los casos de uso son completamente agnósticos a AWS; toda la infraestructura vive en adaptadores de salida e infra CDK.

---

## Architecture

### Diagrama de capas hexagonales y servicios AWS

```mermaid
graph TB
    subgraph "Inbound Adapters (src/adapters/inbound)"
        APIGW[API Gateway HTTP API]
        SFN_CB[Step Functions Callback Handler]
        APIGW --> LambdaAPI[Lambda: api_handler.py]
        SFN_CB --> LambdaTask[Lambda: task_handler.py]
    end

    subgraph "Application Layer (src/application)"
        UC1[ejecutar_ataque.py]
        UC2[investigar_incidente.py]
        UC3[generar_recomendacion.py]
        UC4[verificar_evidencia.py]
        UC5[calcular_puntaje.py]
        UC6[aprobar_recomendacion.py]
    end

    subgraph "Domain Layer (src/domain)"
        subgraph "Entities"
            E1[Run]
            E2[TecnicaAtaque]
            E3[Hallazgo]
            E4[Recomendacion]
            E5[Evidencia]
        end
        subgraph "Ports (typing.Protocol)"
            P1[RunRepository]
            P2[ReasoningEngine]
            P3[LogQueryPort]
            P4[EvidenceStore]
            P5[AttackToolsPort]
            P6[KillSwitchPort]
        end
    end

    subgraph "Outbound Adapters (src/adapters/outbound)"
        A1[dynamo_run_repository.py]
        A2[bedrock_reasoning.py]
        A3[athena_log_query.py]
        A4[s3_evidence_store.py]
        A5[boto3_attack_tools.py]
        A6[ssm_killswitch.py]
    end

    subgraph "AWS Services"
        DDB[(DynamoDB)]
        BEDROCK[Amazon Bedrock\nClaude Haiku 4.5]
        ATHENA[Amazon Athena]
        S3_EV[S3 Evidence\nObject Lock]
        S3_CT[S3 CloudTrail Logs]
        CT[CloudTrail]
        SFNEXP[Step Functions\nStandard Workflow]
        GUARDRAILS[Bedrock Guardrails]
        BUDGETS[AWS Budgets]
    end

    LambdaAPI --> UC1
    LambdaAPI --> UC6
    LambdaTask --> UC2
    LambdaTask --> UC3
    LambdaTask --> UC4
    LambdaTask --> UC5

    UC1 --> P1
    UC1 --> P2
    UC1 --> P5
    UC1 --> P6
    UC2 --> P1
    UC2 --> P2
    UC2 --> P3
    UC3 --> P1
    UC3 --> P2
    UC4 --> P1
    UC4 --> P4
    UC5 --> P1
    UC6 --> P1

    P1 -.-> A1
    P2 -.-> A2
    P3 -.-> A3
    P4 -.-> A4
    P5 -.-> A5
    P6 -.-> A6

    A1 --> DDB
    A2 --> BEDROCK
    A2 --> GUARDRAILS
    A3 --> ATHENA
    A3 --> S3_CT
    A4 --> S3_EV
    A5 --> CT
    A6 --> DDB

    APIGW --> SFNEXP
    SFNEXP --> LambdaTask
```

### Flujo de datos de alto nivel

1. El dashboard envía `POST /runs` a API Gateway.
2. El Lambda `api_handler` invoca Step Functions `StartExecution` de forma asíncrona y retorna `execution_arn` con HTTP 202.
3. Step Functions orquesta el ciclo: Ataque → Investigación → Recomendaciones → [espera aprobación humana] → Aplicar → Reataque → Puntaje.
4. Cada estado del workflow invoca un Lambda `task_handler` que ejecuta el caso de uso correspondiente.
5. La aprobación humana usa el patrón `waitForTaskToken`: Step Functions pausa y el dashboard llama `POST /runs/{id}/recommendations/{recId}/approve` para reanudar.
6. El dashboard hace polling con `GET /runs/{runId}/status` usando el `execution_arn`.

---

## Components and Interfaces

### src/domain/entities/

**run.py** — Entidad principal que agrega el ciclo completo.

```python
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime
from typing import Optional

class RunMode(str, Enum):
    LIVE = "live"
    REPLAY = "replay"

class RunStatus(str, Enum):
    PENDING = "pending"
    ATTACKING = "attacking"
    INVESTIGATING = "investigating"
    AWAITING_APPROVAL = "awaiting_approval"
    APPLYING = "applying"
    REATTACKING = "reattacking"
    SCORING = "scoring"
    COMPLETED = "completed"
    INTERRUPTED = "interrupted"
    FAILED = "failed"

@dataclass
class Run:
    run_id: str
    mode: RunMode
    status: RunStatus
    created_at: datetime
    execution_arn: Optional[str] = None
    score_before: Optional[int] = None
    score_after: Optional[int] = None
    updated_at: Optional[datetime] = None
    interrupted_reason: Optional[str] = None
```

**tecnica_ataque.py**

```python
from dataclasses import dataclass
from enum import Enum
from typing import Optional

class TecnicaID(str, Enum):
    T1078_004 = "T1078.004"
    T1087_004 = "T1087.004"
    T1526 = "T1526"
    T1530 = "T1530"
    IAM_ESCALATION = "T1098.001"

class TecnicaStatus(str, Enum):
    SUCCESS = "success"
    BLOCKED = "blocked"
    DETECTED = "detected"
    ERROR = "error"

@dataclass
class TecnicaAtaque:
    tecnica_id: TecnicaID
    nombre: str
    descripcion: str
    status: TecnicaStatus
    raw_response: Optional[str] = None
    error_detail: Optional[str] = None
```

**hallazgo.py**

```python
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

@dataclass
class Hallazgo:
    hallazgo_id: str
    run_id: str
    event_id: str                 # CloudTrail eventID
    timestamp: datetime
    event_name: str
    source_ip: str
    user_agent: str
    tecnica_mitre: str            # e.g. "T1078.004"
    descripcion: str
    hipotesis_id: Optional[str] = None
    confirmed: Optional[bool] = None
```

**recomendacion.py**

```python
from dataclasses import dataclass
from enum import Enum
from typing import Optional, List

class TipoRecomendacion(str, Enum):
    POLITICA_IAM = "politica_iam"
    REGLA_DETECCION = "regla_deteccion"
    ALARMA = "alarma"

class NivelRiesgo(str, Enum):
    CRITICO = "critico"
    ALTO = "alto"
    MEDIO = "medio"
    BAJO = "bajo"

class EstadoRecomendacion(str, Enum):
    PENDIENTE = "pendiente"
    APROBADA = "aprobada"
    RECHAZADA = "rechazada"
    APLICADA = "aplicada"

@dataclass
class Recomendacion:
    rec_id: str
    run_id: str
    tipo: TipoRecomendacion
    descripcion: str
    justificacion: str
    evidencia_event_ids: List[str]   # CloudTrail eventIDs de respaldo
    cambio_concreto: str             # JSON de política o config exacta
    nivel_riesgo: NivelRiesgo
    estado: EstadoRecomendacion = EstadoRecomendacion.PENDIENTE
    operador_id: Optional[str] = None
    decision_timestamp: Optional[str] = None
```

**evidencia.py**

```python
from dataclasses import dataclass, field
from typing import List
from datetime import datetime

@dataclass
class Evidencia:
    evidencia_id: str
    run_id: str
    s3_key: str
    sha256: str
    sealed_at: datetime
    archivos: List[str]           # lista de nombres de archivos incluidos
    manifiesto_key: str           # S3 key del manifiesto JSON
```

---

### Ports (Interfaces)

Todos los puertos se definen como `typing.Protocol` en `src/domain/ports/`. Ningún archivo en `src/domain/` importa boto3.

### RunRepository

```python
# src/domain/ports/run_repository.py
from typing import Protocol, Optional, List
from ..entities.run import Run, RunStatus
from ..entities.hallazgo import Hallazgo
from ..entities.recomendacion import Recomendacion
from ..entities.evidencia import Evidencia

class RunRepository(Protocol):
    def save_run(self, run: Run) -> None: ...
    def get_run(self, run_id: str) -> Optional[Run]: ...
    def update_run_status(self, run_id: str, status: RunStatus) -> None: ...
    def save_hallazgo(self, hallazgo: Hallazgo) -> None: ...
    def list_hallazgos(self, run_id: str) -> List[Hallazgo]: ...
    def save_recomendacion(self, rec: Recomendacion) -> None: ...
    def get_recomendacion(self, rec_id: str) -> Optional[Recomendacion]: ...
    def list_recomendaciones(self, run_id: str) -> List[Recomendacion]: ...
    def save_evidencia(self, evidencia: Evidencia) -> None: ...
    def get_evidencia(self, run_id: str) -> Optional[Evidencia]: ...
    def append_custody_entry(self, run_id: str, actor: str, action: str) -> None: ...
    def update_scores(self, run_id: str, before: Optional[int], after: Optional[int]) -> None: ...
```

### ReasoningEngine

```python
# src/domain/ports/reasoning_engine.py
from typing import Protocol, List, Any

class ReasoningEngine(Protocol):
    def invoke_agent(
        self,
        system_prompt: str,
        user_message: str,
        tools: List[Any],
        max_tokens: int,
        max_steps: int,
    ) -> str: ...
```

### LogQueryPort

```python
# src/domain/ports/log_query_port.py
from typing import Protocol, List, Dict, Any

class LogQueryPort(Protocol):
    def query_cloudtrail(
        self,
        run_id: str,
        start_time: str,
        end_time: str,
        timeout_seconds: int,
    ) -> List[Dict[str, Any]]: ...

    def query_replay_dataset(
        self,
        s3_path: str,
    ) -> List[Dict[str, Any]]: ...
```

### EvidenceStore

```python
# src/domain/ports/evidence_store.py
from typing import Protocol, Tuple

class EvidenceStore(Protocol):
    def seal_evidence(
        self,
        run_id: str,
        content: bytes,
        filename: str,
    ) -> Tuple[str, str]:
        """Retorna (s3_key, sha256_hex)."""
        ...

    def get_evidence_bytes(self, s3_key: str) -> bytes: ...

    def put_manifest(self, run_id: str, manifest: dict) -> str:
        """Retorna s3_key del manifiesto."""
        ...
```

### AttackToolsPort

```python
# src/domain/ports/attack_tools_port.py
from typing import Protocol, Dict, Any

class AttackToolsPort(Protocol):
    def validate_target_arn(self, arn: str) -> bool: ...
    def execute_t1078_004(self, access_key_id: str, secret_key: str) -> Dict[str, Any]: ...
    def execute_t1087_004(self) -> Dict[str, Any]: ...
    def execute_t1526(self) -> Dict[str, Any]: ...
    def execute_t1530(self, bucket: str, key: str) -> Dict[str, Any]: ...
    def execute_iam_escalation(self, user_arn: str, policy_arn: str) -> Dict[str, Any]: ...
```

### KillSwitchPort

```python
# src/domain/ports/killswitch_port.py
from typing import Protocol

class KillSwitchPort(Protocol):
    def is_active(self) -> bool: ...
    def activate(self) -> None: ...
    def deactivate(self) -> None: ...
```

---

## Data Models

### DynamoDB — Tabla `KintsugiRuns`

| Atributo | Tipo | Rol |
|---|---|---|
| `PK` | String | `RUN#{run_id}` |
| `SK` | String | `METADATA` |
| `run_id` | String | UUID |
| `mode` | String | `live` \| `replay` |
| `status` | String | RunStatus enum |
| `execution_arn` | String | ARN de Step Functions |
| `score_before` | Number | 0-100 |
| `score_after` | Number | 0-100 |
| `created_at` | String | ISO 8601 |
| `updated_at` | String | ISO 8601 |
| `interrupted_reason` | String | Opcional |

**GSI-1:** `GSI_status-created-index`
- PK: `status`
- SK: `created_at`
- Uso: listar runs por estado ordenados por fecha.

---

### DynamoDB — Tabla `KintsugiFindings` (entidad Hallazgo)

| Atributo | Tipo | Rol |
|---|---|---|
| `PK` | String | `RUN#{run_id}` |
| `SK` | String | `FINDING#{hallazgo_id}` |
| `hallazgo_id` | String | UUID |
| `run_id` | String | FK a Runs |
| `event_id` | String | CloudTrail eventID |
| `timestamp` | String | ISO 8601 |
| `event_name` | String | e.g. `GetObject` |
| `source_ip` | String | IP de origen |
| `user_agent` | String | User agent en CloudTrail |
| `tecnica_mitre` | String | e.g. `T1530` |
| `descripcion` | String | Texto libre |
| `hipotesis_id` | String | Opcional |
| `confirmed` | Boolean | Opcional |

---

### DynamoDB — Tabla `KintsugiRecommendations`

| Atributo | Tipo | Rol |
|---|---|---|
| `PK` | String | `RUN#{run_id}` |
| `SK` | String | `REC#{rec_id}` |
| `rec_id` | String | UUID |
| `run_id` | String | FK a Runs |
| `tipo` | String | TipoRecomendacion enum |
| `descripcion` | String | Descripción breve |
| `justificacion` | String | Justificación técnica |
| `evidencia_event_ids` | List | CloudTrail eventIDs |
| `cambio_concreto` | String | JSON de política o config |
| `nivel_riesgo` | String | `critico` \| `alto` \| `medio` \| `bajo` |
| `estado` | String | EstadoRecomendacion enum |
| `operador_id` | String | Opcional |
| `decision_timestamp` | String | ISO 8601 opcional |

**GSI-1:** `GSI_run_status-index`
- PK: `run_id`
- SK: `estado`
- Uso: verificar si todas las recomendaciones de un Run tienen decisión.

---

### DynamoDB — Tabla `KintsugiEvidenceChain`

Tabla **append-only** (ningún ítem es eliminado ni sobreescrito). Se usa `PutItem` con `condition_expression = "attribute_not_exists(SK)"` para garantizar inmutabilidad.

| Atributo | Tipo | Rol |
|---|---|---|
| `PK` | String | `RUN#{run_id}` |
| `SK` | String | `CUSTODY#{timestamp_iso}#{ulid}` |
| `actor` | String | ID del operador o sistema |
| `action` | String | `SEALED` \| `APPROVED` \| `REJECTED` \| `APPLIED` \| `VERIFIED` |
| `timestamp` | String | ISO 8601 |
| `detail` | String | JSON con contexto adicional |

---

## Step Functions State Machine

La máquina de estados es un **Standard Workflow**: puede esperar la aprobación humana durante horas.

> **Decisión de arquitectura:** se usa **Standard Workflow** por el patrón `waitForTaskToken` necesario para la aprobación humana (Express Workflows no soportan `.waitForTaskToken` de forma nativa en la SDK de integración optimizada).

```mermaid
stateDiagram-v2
    [*] --> InitRun
    InitRun --> AttackPhase : Run creado OK
    InitRun --> Failed : Error al crear Run

    AttackPhase --> CheckKillSwitch
    CheckKillSwitch --> ExecuteTechnique : Kill switch inactivo
    CheckKillSwitch --> Interrupted : Kill switch activo

    ExecuteTechnique --> NextTechniqueOrInvestigate : Técnica ejecutada
    ExecuteTechnique --> Failed : Error irrecuperable

    NextTechniqueOrInvestigate --> CheckKillSwitch : Más técnicas pendientes
    NextTechniqueOrInvestigate --> InvestigatePhase : Catálogo completo

    InvestigatePhase --> BuildTimeline
    BuildTimeline --> CalculateBlastRadius
    CalculateBlastRadius --> GenerateHypotheses
    GenerateHypotheses --> GenerateRecommendations

    GenerateRecommendations --> WaitHumanApproval : Recomendaciones generadas

    WaitHumanApproval --> WaitHumanApproval : Aprobación parcial pendiente
    WaitHumanApproval --> ApplyRemediation : Todas las rec. decididas

    ApplyRemediation --> ReattackPhase : Cambios aplicados
    ApplyRemediation --> Failed : Error al aplicar

    ReattackPhase --> ScorePhase : Reataque completado
    ReattackPhase --> Failed : Error irrecuperable

    ScorePhase --> SealEvidence
    SealEvidence --> Completed

    Interrupted --> [*]
    Failed --> [*]
    Completed --> [*]
```

### Definición de estados (extracto ASL)

```json
{
  "Comment": "Kintsugi Defender Purple Team Workflow",
  "StartAt": "InitRun",
  "States": {
    "InitRun": {
      "Type": "Task",
      "Resource": "arn:aws:lambda:REGION:ACCOUNT:function:kintsugi-init-run",
      "ResultPath": "$.run",
      "Retry": [{"ErrorEquals": ["Lambda.ServiceException"], "MaxAttempts": 2}],
      "Catch": [{"ErrorEquals": ["States.ALL"], "Next": "Failed"}],
      "Next": "AttackPhase"
    },
    "CheckKillSwitch": {
      "Type": "Task",
      "Resource": "arn:aws:lambda:REGION:ACCOUNT:function:kintsugi-check-killswitch",
      "ResultPath": "$.killswitch",
      "Next": "KillSwitchChoice"
    },
    "KillSwitchChoice": {
      "Type": "Choice",
      "Choices": [
        {"Variable": "$.killswitch.active", "BooleanEquals": true, "Next": "Interrupted"}
      ],
      "Default": "ExecuteTechnique"
    },
    "WaitHumanApproval": {
      "Type": "Task",
      "Resource": "arn:aws:states:::lambda:invoke.waitForTaskToken",
      "Parameters": {
        "FunctionName": "kintsugi-approval-waiter",
        "Payload": {
          "task_token.$": "$$.Task.Token",
          "run_id.$": "$.run.run_id"
        }
      },
      "HeartbeatSeconds": 86400,
      "Catch": [{"ErrorEquals": ["States.HeartbeatTimeout"], "Next": "Failed"}],
      "Next": "ApplyRemediation"
    },
    "Interrupted": {
      "Type": "Task",
      "Resource": "arn:aws:lambda:REGION:ACCOUNT:function:kintsugi-mark-interrupted",
      "End": true
    },
    "Failed": {
      "Type": "Fail",
      "Error": "WorkflowFailed",
      "Cause": "An unrecoverable error occurred"
    },
    "Completed": {
      "Type": "Succeed"
    }
  }
}
```

---

## API Contract

### Base URL

```
https://{api-id}.execute-api.{region}.amazonaws.com/v1
```

### CORS

Todos los endpoints permiten:
- `Access-Control-Allow-Origin: *` (configurable a dominio específico)
- `Access-Control-Allow-Methods: GET, POST, OPTIONS`
- `Access-Control-Allow-Headers: Content-Type, Authorization`

### Endpoints

#### `POST /runs` — Iniciar ejecución

**Request:**
```json
{
  "mode": "live"
}
```
`mode` es opcional; si está ausente se trata como `"live"`. Valores: `"live"` | `"replay"`.

**Response 202:**
```json
{
  "run_id": "550e8400-e29b-41d4-a716-446655440000",
  "execution_arn": "arn:aws:states:us-east-1:123456789:execution:KintsugiWorkflow:550e8400",
  "status": "pending",
  "created_at": "2024-01-15T10:30:00Z"
}
```

**Response 400:**
```json
{
  "error": "VALIDATION_ERROR",
  "message": "El campo 'mode' debe ser 'live' o 'replay'.",
  "field": "mode"
}
```

---

#### `GET /runs/{runId}/status` — Polling de estado

**Response 200:**
```json
{
  "run_id": "550e8400-e29b-41d4-a716-446655440000",
  "execution_arn": "arn:aws:states:us-east-1:123456789:execution:KintsugiWorkflow:550e8400",
  "status": "awaiting_approval",
  "mode": "live",
  "created_at": "2024-01-15T10:30:00Z",
  "updated_at": "2024-01-15T10:35:12Z",
  "score_before": null,
  "score_after": null,
  "tecnicas": [{ "id": "T1530", "inicial": "success", "reataque": null, "explicacion": "Lee un objeto del bucket señuelo." }]
}
```

**Response 404:**
```json
{
  "error": "NOT_FOUND",
  "message": "Run '550e8400' no encontrado."
}
```

---

#### `GET /runs/{runId}/timeline` — Línea de tiempo

**Response 200:**
```json
{
  "run_id": "550e8400-e29b-41d4-a716-446655440000",
  "timeline": [
    {
      "hallazgo_id": "hal-001",
      "event_id": "evt-aabbcc112233",
      "timestamp": "2024-01-15T10:31:05Z",
      "event_name": "GetObject",
      "source_ip": "203.0.113.42",
      "user_agent": "aws-sdk-python/1.34.0",
      "tecnica_mitre": "T1530",
      "descripcion": "Lectura de objeto en bucket señuelo."
    }
  ]
}
```

---

#### `GET /runs/{runId}/recommendations` — Lista de recomendaciones

**Response 200:**
```json
{
  "run_id": "550e8400-e29b-41d4-a716-446655440000",
  "recommendations": [
    {
      "rec_id": "rec-uuid-001",
      "tipo": "politica_iam",
      "descripcion": "Revocar access key filtrada y aplicar política de denegar acceso a S3.",
      "justificacion": "La técnica T1530 leyó el objeto 'secret.txt'. El actor explotó una access key expuesta.",
      "evidencia_event_ids": ["evt-aabbcc112233"],
      "cambio_concreto": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Deny\",\"Action\":\"s3:*\",\"Resource\":\"*\"}]}",
      "nivel_riesgo": "alto",
      "estado": "pendiente"
    }
  ]
}
```

---

#### `POST /runs/{runId}/recommendations/{recId}/approve` — Aprobar recomendación

**Request:**
```json
{
  "operator_id": "ops@empresa.com"
}
```

**Response 200:**
```json
{
  "rec_id": "rec-uuid-001",
  "estado": "aprobada",
  "operator_id": "ops@empresa.com",
  "decision_timestamp": "2024-01-15T10:40:00Z"
}
```

**Response 409:**
```json
{
  "error": "ALREADY_DECIDED",
  "message": "La recomendación 'rec-uuid-001' ya tiene una decisión registrada."
}
```

---

#### `POST /runs/{runId}/recommendations/{recId}/reject` — Rechazar recomendación

**Request:**
```json
{
  "operator_id": "ops@empresa.com",
  "reason": "No aplica al entorno de producción actual."
}
```

**Response 200:**
```json
{
  "rec_id": "rec-uuid-001",
  "estado": "rechazada",
  "operator_id": "ops@empresa.com",
  "decision_timestamp": "2024-01-15T10:41:00Z"
}
```

---

#### `POST /runs/{runId}/verify-evidence` — Verificar integridad de evidencia

**Request body:** vacío `{}`

**Response 200:**
```json
{
  "run_id": "550e8400-e29b-41d4-a716-446655440000",
  "evidencia_id": "ev-uuid-001",
  "sha256_stored": "a1b2c3d4e5f6...",
  "sha256_calculated": "a1b2c3d4e5f6...",
  "integrity": "ok",
  "sealed_at": "2024-01-15T10:50:00Z"
}
```

**Response 422:**
```json
{
  "error": "EVIDENCE_TAMPERED",
  "message": "El hash recalculado no coincide con el manifiesto.",
  "sha256_stored": "a1b2c3d4e5f6...",
  "sha256_calculated": "deadbeef1234..."
}
```

---

#### `POST /killswitch` — Activar Kill Switch

**Request:**
```json
{
  "operator_id": "ops@empresa.com",
  "reason": "Ataque fuera de control detectado."
}
```

**Response 200:**
```json
{
  "killswitch": "activated",
  "activated_at": "2024-01-15T10:55:00Z",
  "operator_id": "ops@empresa.com"
}
```

---

#### `GET /runs/{runId}/score` — Obtener puntaje

**Response 200:**
```json
{
  "run_id": "550e8400-e29b-41d4-a716-446655440000",
  "score_before": 35,
  "score_after": 78,
  "delta": 43,
  "breakdown": {
    "coverage_blocked_detected": 0.8,
    "blast_radius_reduction": 0.75,
    "detection_time_normalized": 0.6
  }
}
```

**Response 404:**
```json
{
  "error": "SCORE_NOT_READY",
  "message": "El Run aún no ha completado el ciclo completo."
}
```

---

### OpenAPI YAML (fragmento representativo)

```yaml
openapi: "3.1.0"
info:
  title: Kintsugi Defender API
  version: "1.0.0"
servers:
  - url: https://{apiId}.execute-api.{region}.amazonaws.com/v1
paths:
  /runs:
    post:
      summary: Iniciar ejecución Purple Team
      requestBody:
        required: false
        content:
          application/json:
            schema:
              type: object
              properties:
                mode:
                  type: string
                  enum: [live, replay]
                  default: live
      responses:
        "202":
          description: Ejecución iniciada
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/RunCreated"
        "400":
          $ref: "#/components/responses/ValidationError"
  /runs/{runId}/status:
    get:
      summary: Polling de estado del Run
      parameters:
        - name: runId
          in: path
          required: true
          schema:
            type: string
            format: uuid
      responses:
        "200":
          description: Estado actual del Run
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/RunStatus"
        "404":
          $ref: "#/components/responses/NotFound"
  /killswitch:
    post:
      summary: Activar Kill Switch de emergencia
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [operator_id]
              properties:
                operator_id:
                  type: string
                reason:
                  type: string
      responses:
        "200":
          description: Kill Switch activado
components:
  schemas:
    RunCreated:
      type: object
      properties:
        run_id:
          type: string
          format: uuid
        execution_arn:
          type: string
        status:
          type: string
        created_at:
          type: string
          format: date-time
    RunStatus:
      type: object
      properties:
        run_id:
          type: string
          format: uuid
        execution_arn:
          type: string
        status:
          type: string
          enum: [pending, attacking, investigating, awaiting_approval, applying, reattacking, scoring, completed, interrupted, failed]
        mode:
          type: string
          enum: [live, replay]
        created_at:
          type: string
          format: date-time
        updated_at:
          type: string
          format: date-time
        score_before:
          type: integer
          nullable: true
        score_after:
          type: integer
          nullable: true
  responses:
    ValidationError:
      description: Parámetros inválidos o faltantes
      content:
        application/json:
          schema:
            type: object
            properties:
              error:
                type: string
                example: VALIDATION_ERROR
              message:
                type: string
              field:
                type: string
    NotFound:
      description: Recurso no encontrado
      content:
        application/json:
          schema:
            type: object
            properties:
              error:
                type: string
                example: NOT_FOUND
              message:
                type: string
```

---

## Error Handling

### Estrategia por capa

| Capa | Estrategia |
|---|---|
| Domain | Excepciones de dominio (`KillSwitchActiveError`, `AllowlistViolationError`, `EvidenceTamperedError`). Sin dependencias de infraestructura. |
| Application | Captura excepciones de dominio, registra el error en el Run y relanza como `ApplicationError` con código. |
| Adapters outbound | Captura errores de boto3/AWS y los convierte a excepciones de dominio o `InfrastructureError`. |
| Lambda handlers | Mapea excepciones a respuestas HTTP (400/404/409/422/500). Nunca expone stack traces al cliente. |
| Step Functions | Estados `Catch` en cada tarea; errores irrecuperables van al estado `Failed`. Reintentos configurados para errores transitorios de Lambda. |

### Excepciones de dominio

```python
# src/shared/exceptions.py
class KintsugiError(Exception): ...
class KillSwitchActiveError(KintsugiError): ...
class AllowlistViolationError(KintsugiError): ...
class EvidenceTamperedError(KintsugiError): ...
class TokenLimitExceededError(KintsugiError): ...
class StepLimitExceededError(KintsugiError): ...
class RunNotFoundError(KintsugiError): ...
class RecommendationAlreadyDecidedError(KintsugiError): ...
class UnapprovedRecommendationError(KintsugiError): ...
```

---

## Infrastructure (CDK)

Archivo principal: `infra/kintsugi_stack.py`. Un solo stack `KintsugiDefenderStack` con las siguientes secciones:

1. **Lab resources:** bucket S3 señuelo, usuario IAM con access key "filtrada" (almacenada en Secrets Manager), CloudTrail trail con destino S3, base de datos Athena y tabla con partition projection.
2. **Application resources:** tablas DynamoDB (Runs, Findings, Recommendations, EvidenceChain), bucket S3 de evidencia con Object Lock, Lambdas, Step Functions Standard Workflow, API Gateway HTTP API con CORS.
3. **Security controls:** roles IAM con permissions boundary, Bedrock Guardrails, SSM Parameter para Kill Switch.
4. **Cost controls:** AWS Budgets alert, límites de concurrencia Lambda reservada.

### Configuración por variables de entorno

| Variable | Valor por defecto | Descripción |
|---|---|---|
| `BEDROCK_MODEL_ID` | `us.anthropic.claude-haiku-4-5-20251001-v1:0` | Modelo Bedrock |
| `ATTACKER_MAX_STEPS` | `10` | Máximo de pasos del agente atacante |
| `MAX_TOKENS_PER_INVOKE` | `4096` | Máximo de tokens por invocación Bedrock |
| `CLOUDTRAIL_POLL_TIMEOUT_SECONDS` | `300` | Timeout de polling en modo live |
| `REPLAY_DATASET_S3_PATH` | — | Ruta S3 del dataset de replay |
| `BUDGET_ALERT_THRESHOLD_USD` | `10` | Umbral de alerta de costos en USD |
| `BUDGET_ALERT_EMAIL` | — | Email para notificaciones de Budgets |
| `ALLOWLIST_ARNS` | — | JSON array de ARNs permitidos |
| `LAB_ACCOUNT_ID` | — | Account ID del laboratorio |
| `AWS_DEFAULT_REGION` | `us-east-1` | Región del laboratorio |

---

## Testing Strategy

### Enfoque dual: tests unitarios + tests basados en propiedades

La suite de tests se divide en dos capas complementarias:

**Tests unitarios (`tests/unit/`):**
- Verifican comportamientos específicos con ejemplos concretos.
- Cubren flujos de error deterministas (Kill Switch activo, fallo de validación de allowlist, aprobación ya registrada).
- Usan fakes de todos los puertos de salida definidos en `src/domain/ports/`; no requieren credenciales AWS.
- Se ejecutan con `pytest tests/unit/ --no-header -q`.

**Tests de propiedades (`tests/unit/properties/`):**
- Usan Hypothesis para generar entradas aleatorias (ARNs, payloads, listas de eventos).
- Mínimo 100 iteraciones por propiedad (Hypothesis por defecto: `max_examples=100`).
- Cada test hace referencia a su propiedad de corrección con la etiqueta `@settings(suppress_health_check=[...])` y un comentario `# Property N: <título>`.

**Tests de integración (`tests/integration/`):**
- Verifican la configuración de infraestructura (CDK snapshots, CORS, permisos IAM).
- Se ejecutan solo en CI con credenciales AWS y la variable `RUN_INTEGRATION_TESTS=1`.
- Cubren los criterios clasificados como INTEGRATION y SMOKE.

### Fakes requeridos

| Puerto | Fake |
|---|---|
| `RunRepository` | `FakeRunRepository` (dict en memoria) |
| `ReasoningEngine` | `FakeReasoningEngine` (respuestas configurables) |
| `LogQueryPort` | `FakeLogQueryPort` (retorna dataset fijo) |
| `EvidenceStore` | `FakeEvidenceStore` (dict en memoria con SHA-256 real) |
| `AttackToolsPort` | `FakeAttackToolsPort` (respuestas configurables por técnica) |
| `KillSwitchPort` | `FakeKillSwitchPort` (flag en memoria) |

---

## Correctness Properties

*Una propiedad es una característica o comportamiento que debe mantenerse como verdadero en todas las ejecuciones válidas del sistema: una declaración formal sobre lo que el sistema debe hacer. Las propiedades sirven como puente entre las especificaciones legibles por humanos y las garantías de corrección verificables por máquina.*

### Property 1: Toda acción del atacante apunta a un recurso en la allowlist

*Para toda* acción ejecutada por el Agente Atacante sobre cualquier ARN de recurso, si la validación se completa, el ARN del recurso destino debe pertenecer a la allowlist configurada; si el ARN no está en la allowlist, la acción debe ser abortada y el intento debe ser registrado.

**Validates: Requirements 2.2**

---

### Property 2: Kill switch activo detiene toda ejecución

*Para cualquier* ejecución del Agente Atacante y cualquier paso del catálogo de técnicas, si el Kill Switch está activo en el momento de la consulta previa al paso, ningún paso subsiguiente se ejecuta y el Run se marca como interrumpido.

**Validates: Requirements 2.3**

---

### Property 3: Límite de pasos se respeta para cualquier configuración

*Para cualquier* valor configurado de `ATTACKER_MAX_STEPS` y cualquier secuencia de técnicas de ataque, el agente atacante no ejecuta más pasos que el límite configurado y retorna los resultados parciales acumulados hasta ese punto.

**Validates: Requirements 2.6, 12.1**

---

### Property 4: Límite de tokens se respeta para cualquier configuración

*Para cualquier* valor configurado de `MAX_TOKENS_PER_INVOKE` y cualquier invocación de Bedrock, el agente se detiene cuando el consumo de tokens alcanza el límite y retorna los resultados acumulados, sin consumir tokens adicionales.

**Validates: Requirements 2.7, 12.2**

---

### Property 5: Eventos de la línea de tiempo contienen todos los campos requeridos

*Para cualquier* conjunto de eventos de CloudTrail analizados por el Agente Defensor, cada entrada en la línea de tiempo construida debe contener: `event_id`, `timestamp`, `event_name`, `source_ip` y `user_agent`.

**Validates: Requirements 3.2**

---

### Property 6: Número de hipótesis dentro del rango permitido

*Para cualquier* conjunto de eventos de CloudTrail analizados, el número de hipótesis propuestas por el Agente Defensor es siempre mayor o igual a 2 y menor o igual a 3.

**Validates: Requirements 3.3**

---

### Property 7: Polling respeta el timeout configurado

*Para cualquier* valor de `CLOUDTRAIL_POLL_TIMEOUT_SECONDS` y cualquier escenario de polling en modo live, el sistema deja de hacer reintentos de Athena después de que el timeout expira y continúa el flujo con los eventos disponibles.

**Validates: Requirements 3.5, 11.1, 11.3**

---

### Property 8: Radio de explosión contiene todos los ARNs tocados

*Para cualquier* conjunto de eventos de CloudTrail de un ataque, todos los ARNs de recursos que aparecen como destino de operaciones en los eventos deben estar presentes en el radio de explosión calculado por el Agente Defensor.

**Validates: Requirements 4.1**

---

### Property 9: IOCs completos extraídos de cualquier conjunto de eventos

*Para cualquier* conjunto de eventos de CloudTrail que contengan campos de IP de origen, access key ID y user agent, el Agente Defensor extrae los tres tipos de IOC: dirección IP de origen, access key ID utilizada y user agent registrado.

**Validates: Requirements 4.2**

---

### Property 10: Técnicas identificadas siempre mapean a IDs MITRE ATT&CK del catálogo

*Para cualquier* subconjunto de técnicas identificadas del catálogo cerrado (T1078.004, T1087.004, T1526, T1530, T1098.001), cada técnica mapea a su ID MITRE ATT&CK correspondiente y no a ningún otro identificador.

**Validates: Requirements 4.3**

---

### Property 11: Hash de evidencia — round trip de integridad

*Para cualquier* paquete de evidencia sellado por el caso de uso `verificar_evidencia`, recalcular el SHA-256 del contenido almacenado en S3 debe producir exactamente el mismo hash que está registrado en el manifiesto; si el contenido ha sido modificado de cualquier manera, la verificación debe retornar error `EVIDENCE_TAMPERED`.

**Validates: Requirements 5.1, 5.4**

---

### Property 12: Manifiesto de evidencia contiene todos los campos requeridos

*Para cualquier* paquete de evidencia sellado, el manifiesto generado debe contener: `sha256`, `sealed_at`, `run_id` y `archivos`; ninguno de estos campos puede ser nulo o estar ausente.

**Validates: Requirements 5.2**

---

### Property 13: Cadena de custodia es append-only

*Para cualquier* secuencia de operaciones sobre la cadena de custodia de un Run, el número de entradas en la tabla `KintsugiEvidenceChain` para ese Run es monotónicamente no decreciente: nunca disminuye entre operaciones consecutivas.

**Validates: Requirements 5.3**

---

### Property 14: Recomendaciones contienen todos los campos requeridos

*Para cualquier* recomendación generada por el caso de uso `generar_recomendacion`, los siete campos obligatorios deben estar presentes y no nulos: `rec_id`, `tipo`, `descripcion`, `justificacion`, `evidencia_event_ids` (lista no vacía), `cambio_concreto` y `nivel_riesgo`.

**Validates: Requirements 6.1**

---

### Property 15: Número de recomendaciones dentro del rango permitido

*Para cualquier* Run analizado, el número de recomendaciones generadas es siempre mayor o igual a 1 y menor o igual a 5.

**Validates: Requirements 6.2**

---

### Property 16: Toda recomendación aplicada tiene una aprobación registrada

*Para cualquier* recomendación en estado `aplicada`, debe existir en la cadena de custodia de DynamoDB al menos una entrada con `action = "APPROVED"` que referencie el `rec_id` y un `operator_id` no nulo y un `decision_timestamp` no nulo antes del timestamp de aplicación.

**Validates: Requirements 7.1, 7.2**

---

### Property 17: Comparación de reataque detecta todos los cambios de estado

*Para cualquier* par de resultados (ataque inicial, reataque) donde una o más técnicas cambian de estado (`success` → `blocked` o `success` → `detected`), la comparación generada por el sistema incluye cada una de esas técnicas en el conjunto de "técnicas bloqueadas o detectadas nuevamente" y la diferencia en el radio de explosión.

**Validates: Requirements 8.2, 8.3**

---

### Property 18: Puntaje siempre en rango 0-100

*Para cualquier* valores normalizados de los tres componentes de la fórmula (cobertura bloqueada/detectada, reducción de radio de explosión, tiempo de detección normalizado), cada uno en el rango [0.0, 1.0], el puntaje calculado es siempre un entero en el rango [0, 100] que coincide con la fórmula: `round(coverage×40 + blast_reduction×40 + detection_time×20)`.

**Validates: Requirements 9.1**

---

### Property 19: Respuestas inválidas a la API retornan HTTP 400

*Para cualquier* request a cualquier endpoint de la API con parámetros inválidos o campos requeridos faltantes, la respuesta debe tener código HTTP 400 y un cuerpo JSON que contenga los campos `error` y `message` describiendo el problema de validación.

**Validates: Requirements 10.5**

---

### Property 20: Ningún módulo de domain/ ni application/ importa boto3

*Para cualquier* archivo Python en `src/domain/` o `src/application/`, el árbol de importaciones del módulo no contiene ninguna referencia directa a `boto3` o `botocore`.

**Validates: Requirements 13.1**

## Asistente y CLI web · R14–R15

### Contrato compartido con el dashboard

`POST /runs/{runId}/chat` con el token de operador de la API. El cuerpo solo admite `message` y, opcionalmente, `history`.

```json
{"message":"¿Qué cambió en el puntaje?","history":[{"role":"user","content":"¿Terminó?"},{"role":"assistant","content":"Sí."}]}
```

Respuesta 200 de ejemplo para una ejecución sin puntaje publicado.

```json
{"answer":"Todavía no hay un puntaje disponible para esta ejecución."}
```

Cada pregunta contiene de 1 a 1000 caracteres tras recortar espacios. El historial admite hasta tres pares completos en orden `user`, `assistant`, con hasta 1000 y 2000 caracteres respectivamente. Se rechazan roles adicionales, contenido vacío y campos desconocidos. Errores con el formato de la API existente, 400 por entrada inválida, 401 por token inválido, 404 por ejecución inexistente y 503 por modelo no disponible o respuesta inválida.

### Responsabilidades

- `ApiHandler` autentica, valida el contrato y traduce errores. `lambdas.py` inyecta el caso de uso y registra sus dependencias. Añadir la ruta POST en `infra/stack.py`.
- `ConsultarAsistente.ejecutar(run_id, pregunta, historial=())` coordina la lectura y una consulta al puerto `ChatEngine.responder(contexto, pregunta, historial) -> str`. Si `get_run` devuelve `None`, lanza `RunNotFoundError` antes de consultar el modelo. El caso de uso desconoce HTTP, boto3 y Step Functions.
- `construir_contexto` es una función pura de aplicación. Selecciona estado, puntajes, resultado y severidad del veredicto, técnicas y confirmación de hallazgos, tipos y estados de recomendaciones. Obtener las listas con `list_hallazgos` y `list_recomendaciones` del mismo run. Resumir por conteos y conservar los nulos. Nunca serializar el Run completo, que contiene `task_token`.
- `BedrockChat` implementa el puerto conversacional con `converse`. Compartir la construcción del cliente de `_llm` y el respaldo configurado sin pasar por la extracción JSON de `BedrockReasoning.invoke`. Mantener las instrucciones del sistema separadas y fijas. Limitar la salida a 2000 caracteres y al presupuesto de tokens. No dar al modelo herramientas ni acceso al repositorio.
- Conceder a la Lambda API solo los permisos adicionales para el modelo de D17 y la lectura del secreto de respaldo si se usa. Filtrar datos sensibles antes de enviar mensajes y advertir sobre el proveedor externo. Acotar esperas y reintentos al presupuesto HTTP de la API (Lambda de 29 s). No heredar esperas del flujo de tareas que lo excedan.
- La CLI resuelve `help` localmente y reutiliza los GET de `status`, `timeline`, `recommendations` y `score`. El único POST nuevo es el de chat.

### Pruebas de aislamiento

Con dos runs de puntajes diferentes, el motor falso recibe solo datos del run solicitado. Un token señuelo nunca aparece en el contexto. Una petición de aprobar una corrección deja el repositorio intacto. Probar también ausencia de puntaje, historial inválido y fallo del modelo sin AWS.
