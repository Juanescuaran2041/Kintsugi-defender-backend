<div align="center">

# Kintsugi Defender

**Un ataque simulado en AWS, una defensa que lo investiga y una persona que decide qué se repara.**

Hackathon AWS desde Cero · Código Facilito + AWS · diciembre 2026

[Dashboard](https://github.com/Juanescuaran2041/Kintsugi-defender-frontend) · [Plan de trabajo](.kiro/specs/kintsugi-defender-backend/tasks.md) · [Reglas del hackathon](docs/hackathon.md)

</div>

> Como en el *kintsugi*, donde la cerámica rota se repara con oro: cada brecha que se encuentra se cierra y queda a la vista.

## Demo

| | |
|---|---|
| 🎬 **Video (máx. 5 min):** | _pendiente_ |
| 🌐 **Demo en línea:** | _pendiente_ |

📷 **Captura del sistema funcionando:** _pendiente_

## El problema

Practicar defensa en la nube sin un entorno seguro es difícil: hay que atacar algo para aprender a detectarlo. Kintsugi Defender crea un laboratorio aislado con recursos señuelo y recorre el ciclo completo.

## Cómo funciona

```mermaid
flowchart LR
    A[Atacar] --> B[Investigar] --> C[Recomendar] --> D{Aprobación humana}
    D --> E[Aplicar] --> F[Reatacar] --> G[Puntaje antes / después]
```

- **Atacante:** un agente con un LLM que elige técnicas de un catálogo MITRE ATT&CK cerrado. El código valida cada propuesta y guarda qué vio, por qué decidió, qué hizo y qué pasó.
- **Defensor:** investiga solo con los registros de CloudTrail, entrega un veredicto con evidencia y propone correcciones.
- **Persona:** aprueba o rechaza cada corrección. Nada se aplica solo.

| Técnica | Qué intenta |
|---|---|
| T1078.004 | Usar una clave IAM filtrada |
| T1087.004 | Listar usuarios |
| T1526 | Descubrir buckets |
| T1530 | Leer datos de S3 |
| T1098.001 | Escalar privilegios |

## Arquitectura prevista

```mermaid
flowchart TB
    UI[Dashboard React] --> API[API Gateway] --> L[Lambda]
    L --> SF[Step Functions] --> T[Lambda: casos de uso]
    T --> BR[Bedrock + Guardrails]
    T --> LAB[Laboratorio señuelo: IAM y S3]
    LAB --> CT[CloudTrail] --> AT[Athena] --> T
    T --> DB[(DynamoDB)]
    T --> EV[(S3 con Object Lock)]
```

| Servicio AWS | Para qué |
|---|---|
| Amazon Bedrock | Decisiones del atacante, hipótesis, veredicto y recomendaciones |
| Step Functions | Orquestar el ciclo y esperar la aprobación humana |
| Lambda y API Gateway | API y casos de uso |
| CloudTrail y Athena | Registros y consultas |
| DynamoDB | Runs, hallazgos, recomendaciones y cadena de custodia |
| S3 | Evidencia sellada y bucket señuelo |

El código sigue una arquitectura hexagonal: el dominio y los casos de uso no dependen de AWS.

## Estado

| Parte | Estado |
|---|---|
| Base: dominio, puertos y fakes | ✅ Lista |
| Casos de uso y adaptadores AWS | ✅ Lista |
| Infraestructura y despliegue | ⏳ Pendiente (CDK) |
| Documentación (API, scoring) | ✅ Lista |

## Desarrollo

Requiere Python 3.12. En PowerShell:

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
pip install boto3 pytest hypothesis
python -m pytest tests/unit -q
```

## Seguridad

El atacante solo actúa sobre recursos de una lista permitida, dentro de una cuenta de laboratorio, y hay un botón de parada de emergencia. No lo despliegues en una cuenta con recursos reales.

## Documentación

- `docs/api.md` — referencia de los 9 endpoints de la API
- `docs/scoring-formula.md` — fórmula de puntuación D13 (cobertura 40 % + reducción 40 % + detección 20 %)

## Equipo

<table>
  <tr>
    <td align="center"><a href="https://github.com/Juanescuaran2041"><img src="https://github.com/Juanescuaran2041.png" width="96" alt=""><br><b>Juanescuaran2041</b></a></td>
    <td align="center"><a href="https://github.com/Josuram-xd"><img src="https://github.com/Josuram-xd.png" width="96" alt=""><br><b>Joseph Herrera C</b></a></td>
    <td align="center"><a href="https://github.com/JD-ACUR"><img src="https://github.com/JD-ACUR.png" width="96" alt=""><br><b>Juan David Acosta Urbano</b></a></td>
  </tr>
</table>
