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

### POST /runs/{runId}/chat — Preguntar sobre el run

Responde una pregunta del operador sobre un run concreto. El contexto lo arma el
servidor a partir del run guardado, así que el cliente no puede ampliar lo que ve
el modelo: solo envía la pregunta y, como mucho, los últimos tres turnos.

**Request body:**
```json
{
  "message": "¿Por qué subió tanto el puntaje?",
  "history": [
    {"role": "user", "content": "¿Cuál era el puntaje inicial?"},
    {"role": "assistant", "content": "El puntaje antes del run era 38."}
  ]
}
```

`message` es obligatorio, de 1 a 1000 caracteres. `history` es opcional: una lista
de turnos alternos que empieza por `user`, de longitud par y como máximo 6. Cada
turno lleva exactamente `role` y `content`. Cualquier otra forma, incluido el rol
`system`, se rechaza con 400 antes de llamar al modelo.

**Response 200:**
```json
{
  "answer": "El puntaje aumentó del 38 al 98 debido a una mejora en la cobertura y la reducción, que pasaron del 20 % al 100 %."
}
```

La respuesta es texto plano: el panel la imprime tal cual, así que el adaptador
quita el formato Markdown antes de devolverla.

**Response 400:**
```json
{
  "error": "VALIDATION_ERROR",
  "message": "El cuerpo de la petición del chat es inválido.",
  "field": "body"
}
```

**Response 404:** Run no encontrado.

**Response 503:**
```json
{
  "error": "CHAT_UNAVAILABLE",
  "message": "El asistente no está disponible."
}
```

Ocurre cuando ni Bedrock ni el proveedor de respaldo responden, por ejemplo al
agotarse una cuota. El motivo concreto queda en CloudWatch, no en la respuesta.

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

### POST /review — Estimar la próxima revisión

Calcula la probabilidad de requerir correcciones con los coeficientes de la
regresión logística entrenada en SageMaker Processing, y recomienda qué indicador
atender primero. No necesita un run: funciona por sí sola.

**Request body:** exactamente los tres indicadores, enteros.
```json
{
  "mfa_percent": 27,
  "unencrypted_percent": 60,
  "key_age_days": 115
}
```

Rangos: `mfa_percent` y `unencrypted_percent` de 0 a 100, `key_age_days` de 0 a 365.

**Response 200:**
```json
{
  "probability": 0.7178,
  "action": "Pide al responsable de accesos que active la verificación en dos pasos en las cuentas pendientes y confirme la cobertura.",
  "explanation": "Es bueno hacer la revisión porque así nos aseguramos de que las cuentas estén más protegidas.",
  "synthetic": true,
  "job": "kintsugi-review-1797308364",
  "metrics": {
    "train": 4000, "test": 1000, "accuracy": 0.721,
    "majority_accuracy": 0.533, "roc_auc": 0.8016, "brier": 0.1815
  }
}
```

`synthetic` recuerda que el modelo se entrenó con datos sintéticos: la estimación
describe el escenario ingresado y no mide la probabilidad de sufrir un ataque.
`explanation` la redacta Nova Lite en Bedrock y es `null` si el modelo no responde
o si su texto no cumple las reglas; la estimación y la medida se devuelven igual.

**Response 400:**
```json
{
  "error": "VALIDATION_ERROR",
  "message": "Ingresa un entero entre 0 y 100.",
  "field": "mfa_percent"
}
```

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
| `CHAT_UNAVAILABLE` | 503 | Ni Bedrock ni el proveedor de respaldo respondieron |

Nunca se exponen stack traces al cliente (D4 de design.md).
