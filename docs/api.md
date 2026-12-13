# API Reference — Kintsugi Defender

Base URL: `https://{api-id}.execute-api.{region}.amazonaws.com/v1`

Todos los endpoints permiten CORS:
- `Access-Control-Allow-Origin: *`
- `Access-Control-Allow-Methods: GET, POST, OPTIONS`
- `Access-Control-Allow-Headers: Content-Type, Authorization`

## Autenticación

Todos los endpoints (salvo `OPTIONS`) requieren un token de operador en el header:
```
Authorization: Bearer <token>
```
El token se obtiene de Secrets Manager (`OPERATOR_TOKEN_SECRET`) y se envía en cada petición (D12). Sin él, la API responde `401 UNAUTHORIZED`.

## Endpoints

### POST /runs — Iniciar ejecución

Inicia una ejecución Purple Team contra el laboratorio.

**Request:**
```json
{
  "mode": "live"
}
```
`mode` es opcional; si está ausente se trata como `"live"`. Valores: `"live" | "replay"`.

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

### GET /runs/{runId}/status — Polling de estado

Devuelve el estado actual del Run, incluyendo técnicas, decisiones del atacante y veredicto del defensor.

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
  "tecnicas": [
    { "id": "T1530", "inicial": "success", "reataque": null, "explicacion": "Lee un objeto del bucket señuelo." }
  ],
  "decisiones": [...],
  "veredicto": { ... } | null
}
```

Campos de `tecnicas[]` (D15):
- `id`: identificador de la técnica MITRE
- `inicial`: `success | blocked | detected | error | null` (resultado en fase inicial)
- `reataque`: `success | blocked | detected | error | null` (resultado en fase reattack, `null` si no se ejecutó aún)
- `explicacion`: razonamiento de la decisión del atacante

Estados válidos de `status`: `pending, attacking, investigating, awaiting_approval, applying, reattacking, scoring, completed, interrupted, failed`.

**Response 404:**
```json
{
  "error": "NOT_FOUND",
  "message": "Run '550e8400' no encontrado."
}
```

---

### GET /runs/{runId}/timeline — Línea de tiempo

Devuelve los hallazgos (eventos CloudTrail) del run ordenados ascendentemente por timestamp.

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

**Response 404:** Run no encontrado.

---

### GET /runs/{runId}/recommendations — Lista de recomendaciones

Devuelve las recomendaciones de remediación del run.

**Response 200:**
```json
{
  "run_id": "550e8400-e29b-41d4-a716-446655440000",
  "recommendations": [
    {
      "rec_id": "rec-uuid-001",
      "tipo": "politica_iam",
      "descripcion": "Revocar access key filtrada y aplicar política de denegar acceso a S3.",
      "justificacion": "La técnica T1530 leyó el objeto 'secret.txt'.",
      "evidencia_event_ids": ["evt-aabbcc112233"],
      "cambio_concreto": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Deny\",\"Action\":\"s3:*\",\"Resource\":\"*\"}]}",
      "nivel_riesgo": "alto",
      "estado": "pendiente"
    }
  ]
}
```

Campos de cada recomendación:
- `rec_id`: identificador único
- `tipo`: `politica_iam | regla_deteccion | alarma`
- `descripcion`: título de la recomendación
- `justificacion`: por qué se recomienda
- `evidencia_event_ids`: IDs de eventos CloudTrail asociados
- `cambio_concreto`: JSON con la acción IAM/S3 a aplicar
- `nivel_riesgo`: `critico | alto | medio | bajo`
- `estado`: `pendiente | aprobada | rechazada | aplicada`

**Response 404:** Run no encontrado.

---

### POST /runs/{runId}/recommendations/{recId}/approve — Aprobar recomendación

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

**Response 404:** Run o recomendación no encontrada.

---

### POST /runs/{runId}/recommendations/{recId}/reject — Rechazar recomendación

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

**Response 404:** Run o recomendación no encontrada.

---

### POST /runs/{runId}/verify-evidence — Verificar integridad de evidencia

Sella y verifica la evidencia del run en S3 con Object Lock y SHA-256 (R5.1).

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

**Response 404:** Run no encontrado.

---

### POST /killswitch — Activar Kill Switch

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

### GET /runs/{runId}/score — Obtener puntaje

Devuelve el puntaje antes y después del reataque según la fórmula D13.

**Response 200:**
```json
{
  "run_id": "550e8400-e29b-41d4-a716-446655440000",
  "score_before": 35,
  "score_after": 78,
  "delta": 43,
  "breakdown": {
    "cobertura": 0.8,
    "reduccion": 0.75,
    "deteccion": 0.6
  }
}
```

**Response 422:**
```json
{
  "error": "SCORE_NOT_READY",
  "message": "El Run aún no ha completado el ciclo completo."
}
```

**Response 404:** Run no encontrado.

---

## Códigos de error

| Código | HTTP | Significado |
|--------|------|-------------|
| `VALIDATION_ERROR` | 400 | Parámetros inválidos o faltantes |
| `UNAUTHORIZED` | 401 | Falta o es inválido el token de operador |
| `NOT_FOUND` | 404 | Run, recomendación o endpoint no encontrado |
| `ALREADY_DECIDED` | 409 | La recomendación ya tiene una decisión |
| `EVIDENCE_TAMPERED` | 422 | El hash de evidencia no coincide (alterada) |
| `SCORE_NOT_READY` | 422 | El Run aún no completó el ciclo completo |
| `INTERNAL_ERROR` | 500 | Error interno (sin stack trace al cliente) |

Nunca se exponen stack traces al cliente (D4 de design.md).
