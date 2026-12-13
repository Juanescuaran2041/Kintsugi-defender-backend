# Fórmula de Puntuación — Kintsugi Defender

Basado en la **Decisión D13** y validado por **Property 18** de `design.md`.

## Fórmula

El puntaje final es el promedio ponderado de tres componentes, cada uno en el rango [0, 100]:

```
score = round(cobertura × 40 + reducción × 40 + detección × 20)
```

El resultado es siempre un entero en el rango **[0, 100]**.

## Componentes

### 1. Cobertura (40%)

Porcentaje de técnicas con estado `blocked` o `detected` sobre el total de técnicas del catálogo (5):

```
cobertura = (técnicas bloqueadas o detectadas ÷ 5) × 100
```

- Una técnica cuenta como protegida si su estado es `BLOCKED` o `DETECTED`.
- En la fase `reattack`, las remediaciones aplicadas superponen `CUBRE` sobre el resultado real de cada técnica (D19).

### 2. Reducción de radio de explosión (40%)

```
reducción = 1 − (recursos_tocados_después ÷ recursos_tocados_antes)
```

- `recursos_tocados_antes`: recursos únicos tocados en la fase `initial`.
- `recursos_tocados_después`: recursos únicos tocados en la fase `reattack`.
- En el ataque inicial, la reducción es siempre `0` (no hay comparación previa).
- El resultado se normaliza a [0, 100].

### 3. Tiempo de detección (20%)

```
detección = max(0, 1 − segundos_hasta_detectar ÷ timeout)
```

- `segundos_hasta_detectar`: tiempo transcurrido hasta la primera detección.
- `timeout`: `CLOUDTRAIL_POLL_TIMEOUT_SECONDS` (por defecto 300 segundos).
- Si no hay detección, el valor es `0`.
- El resultado se normaliza a [0, 100].

## Ejemplo

| Componente | Valor | Ponderación | Contribución |
|------------|-------|-------------|--------------|
| Cobertura | 0.80 | 40% | 32 |
| Reducción | 0.75 | 40% | 30 |
| Detección | 0.60 | 20% | 12 |
| **Total** | | | **74** |

```
score = round(0.80 × 40 + 0.75 × 40 + 0.60 × 20)
      = round(32 + 30 + 12)
      = 74
```

## Validaciones

- **R9.1, R9.2, R9.3:** El puntaje se calcula tras el reataque y se compara con el puntaje inicial para obtener el delta.
- **Property 18:** Para cualquier valores normalizados en [0.0, 1.0], el puntaje es siempre un entero en [0, 100].

## Endpoint relacionado

`GET /runs/{runId}/score` devuelve `score_before`, `score_after`, `delta` y el `breakdown` con los tres componentes.
