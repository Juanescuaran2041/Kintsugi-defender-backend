<div align="center">

# Kintsugi Defender

**Un ataque simulado en AWS, una defensa que lo investiga y una persona que decide qué se repara.**

Hackathon AWS desde Cero · Código Facilito + AWS · diciembre 2026

[Dashboard](https://github.com/Juanescuaran2041/Kintsugi-defender-frontend) · [Plan de trabajo](.kiro/specs/kintsugi-defender-backend/tasks.md) · [Reglas del hackathon](docs/hackathon.md)

</div>

> Como en el *kintsugi*, donde la cerámica rota se repara con oro: cada brecha que se encuentra se cierra y queda a la vista.

## Predicción para la próxima revisión

En la [demo](https://d2bn37jax1bgvb.cloudfront.net), ingresa el token de operador y abre **Predecir riesgo**. No necesitas iniciar un ejercicio. Indica el porcentaje de cuentas con verificación en dos pasos, el porcentaje de recursos sin cifrar y la antigüedad en días de la clave más antigua. Pulsa **Calcular y recomendar**.

Ejemplo educativo con datos sintéticos. Con valores de 60 %, 25 % y 120 días, el modelo estima un 23,5 % de probabilidad de que la próxima revisión requiera correcciones. Cambia los valores a 95 %, 5 % y 30 días para comparar escenarios. La estimación baja al 3,4 %. La diferencia describe el comportamiento del modelo. No mide el efecto causal de una intervención ni la probabilidad de sufrir un ataque.

[Entrenamiento, validación y contrato de la API](docs/prediccion.md)

## Demo

| | |
|---|---|
| 🎬 **Video (máx. 5 min):** | _pendiente_ |
| 🌐 **Demo en línea:** | <https://d2bn37jax1bgvb.cloudfront.net> (pide el token de operador) |

![Run completo en replay contra la API desplegada](docs/img/app.png)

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

> **Para probar la demo:** hay un solo laboratorio, así que lanza **un run a la vez** y espera a que termine antes de crear otro.

## Arquitectura

```mermaid
flowchart TB
    U[Persona] --> CF[CloudFront] --> WEB[(S3 privado: dashboard React)]
    U -->|token de operador| API[API Gateway HTTP] --> LA[Lambda API]
    LA --> SF[Step Functions] --> LT[Lambda de tareas]
    SF -->|espera la aprobación| LA
    LT --> BR[Bedrock: Amazon Nova Lite]
    SP[SageMaker Processing] -->|coeficientes durante el despliegue| LA
    LA -->|explicación preventiva| BR
    LT --> LAB[Laboratorio señuelo: usuario IAM y bucket S3]
    LAB --> CT[CloudTrail con data events] --> RS[(S3 de registros)]
    RS --> AT[Athena + Glue] --> LT
    LT --> DB[(DynamoDB)]
    LT --> EV[(S3 con Object Lock)]
    LT --> SM[Secrets Manager]
    LT --> SSM[SSM: parada de emergencia]
    LT --> AL[EventBridge y CloudWatch: alarmas]
```

| Servicio AWS | Para qué |
|---|---|
| Amazon SageMaker Processing | Entrena y evalúa la regresión logística con datos sintéticos |
| Amazon Bedrock | El atacante elige técnicas; el defensor propone hipótesis, veredicto y recomendaciones |
| AWS Step Functions | Orquesta el ciclo y se detiene con un *task token* hasta que una persona decide |
| AWS Lambda | API y casos de uso (una función para cada lado) |
| Amazon API Gateway | API HTTP del laboratorio y de predicción |
| Amazon DynamoDB | Runs, decisiones, hallazgos, recomendaciones y cadena de custodia, en una sola tabla |
| Amazon S3 | Bucket señuelo, registros, evidencia sellada con Object Lock y sitio web |
| Amazon CloudFront | Publica el dashboard desde un bucket privado |
| AWS CloudTrail | Registra cada acción del atacante, incluidas las lecturas de objetos |
| Amazon Athena y AWS Glue | El defensor consulta esos registros con SQL |
| AWS IAM | Usuario señuelo con límite de permisos; las correcciones son políticas *Deny* |
| AWS Secrets Manager | Clave señuelo y token de operador |
| AWS Systems Manager | Parámetro de parada de emergencia |
| Amazon EventBridge y CloudWatch | Alarma ante intentos de escalar privilegios |
| AWS Budgets | Presupuesto de 10 USD |
| AWS CDK | Toda la infraestructura en un stack |

El código sigue una arquitectura hexagonal: el dominio y los casos de uso no dependen de AWS.

La demo usa **Amazon Nova Lite en Bedrock** para el chat y el razonamiento. Si Bedrock falla, puede intervenir un proveedor externo de respaldo. Si ambos fallan, el flujo conserva las reglas del laboratorio y el chat puede quedar temporalmente fuera de servicio.

## Estado

| Parte | Estado |
|---|---|
| Dominio, casos de uso y adaptadores AWS | ✅ Lista |
| Infraestructura y despliegue | ✅ Lista |
| Ciclo completo en modo `replay` | ✅ Probado contra AWS |
| Modo `live` (registros reales de CloudTrail, tarda unos 5 min en investigar) | ✅ Probado contra AWS |

## Desarrollo

Requiere Python 3.12. En PowerShell:

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python -m pytest tests/unit -q
```

## Despliegue

Con credenciales de una cuenta de laboratorio y Node.js instalado:

```powershell
pip install -e ".[cdk]"   # con el entorno virtual activo
npx aws-cdk@2 bootstrap
npx aws-cdk@2 deploy -c web_dist=..\Kintsugi-defender-frontend\dist
```

Sin `web_dist` no se publica el dashboard (y se borra si ya estaba). Otros contextos: `-c simulated_lab=1` (no toca IAM real) y `-c budget_email=<correo>`. Para Nova Lite verifica la cuota del perfil regional en `us-west-2`.

### Modelo de respaldo

Si Bedrock no está disponible (por ejemplo, mientras AWS verifica una cuenta nueva), se puede conectar un API compatible con OpenAI sin redesplegar:

```powershell
$env:AWS_PROFILE = "<perfil de la cuenta de laboratorio>"
python scripts/set_llm.py deepseek   # o kimi, groq, openrouter, huggingface; off para quitarlo
```

Bedrock se intenta siempre primero, así que vuelve a usarse solo cuando responda. Al proveedor externo se le envían los datos del laboratorio señuelo, con el número de cuenta ocultado.

El token de operador se lee con:

```powershell
aws secretsmanager get-secret-value --secret-id kintsugi/operator-token --query SecretString --output text
```

Para borrar todo (sin probar todavía), primero apunta a la cuenta correcta:

```powershell
$env:AWS_PROFILE = "<perfil de la cuenta de laboratorio>"
python scripts/teardown.py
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

### Bedrock en otra cuenta

Por defecto, las funciones usan Bedrock en la cuenta del despliegue. Para usar otra cuenta, configura la clave de contexto CDK `bedrock_role_arn` en `cdk.context.json` (local, fuera de Git) o agrega `-c bedrock_role_arn=ARN_DEL_ROL` al comando de despliegue anterior. Conserva ese contexto en cada despliegue. El rol debe confiar en los roles de las funciones API y Tarea y permitir `bedrock:InvokeModel` sobre el perfil de Nova Lite y sus modelos de destino. El chat y el análisis usan credenciales temporales. El operador solo necesita el token de la aplicación.
