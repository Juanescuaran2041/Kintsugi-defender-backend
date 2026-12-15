<h1 align="center"><img src="docs/img/banner.svg" width="100%" alt="Kintsugi Defender · Backend en Python"></h1>

<p align="center">
  <a href="https://youtu.be/Z9U5AupdG0E"><strong>Ver video en YouTube</strong></a> ·
  <a href="https://d2bn37jax1bgvb.cloudfront.net"><strong>Abrir la demo</strong></a> ·
  <a href="https://github.com/Juanescuaran2041/Kintsugi-defender-frontend">Repositorio del frontend</a> ·
  <a href="#equipo-de-desarrollo">Equipo</a>
</p>

**Kintsugi Defender** es un asistente de seguridad en AWS. Estima si la próxima revisión requerirá correcciones, recomienda qué revisar primero y permite comprobar el resultado de los cambios en un laboratorio con recursos de prueba.

Este repositorio contiene la API en Python, el código de entrenamiento, el modelo que usa Lambda y la infraestructura definida con AWS CDK.

## Por qué lo desarrollamos

Al preparar una revisión de seguridad, un equipo puede tener métricas de acceso y cifrado sin saber qué atender primero. Incluso después de aplicar un cambio, necesita comprobar si funcionó.

Si solo el 60 % de las cuentas tiene verificación en dos pasos, el asistente puede recomendar que el responsable de accesos complete la activación y confirme la cobertura.

El nombre viene del *kintsugi*, la técnica japonesa que deja a la vista la reparación de una pieza de cerámica. En el laboratorio, el equipo conserva la evidencia de lo que cambió y compara los resultados antes y después de cada ejercicio.

## Cómo probar la predicción

1. Abre la [aplicación](https://d2bn37jax1bgvb.cloudfront.net) e ingresa el token de operador. También puedes [ver la demostración en video](https://youtu.be/Z9U5AupdG0E) sin token.
2. Elige **Predecir riesgo** y pulsa **Calcular y recomendar**. Esta consulta funciona sin iniciar un ejercicio.
3. Cambia los tres indicadores y compara el resultado con el segundo ejemplo.

| Indicador | Escenario A | Escenario B |
|---|---:|---:|
| Cuentas con verificación en dos pasos | 60 % | 95 % |
| Recursos sin cifrar | 25 % | 5 % |
| Antigüedad de la clave más antigua | 120 días | 30 días |
| **Probabilidad de requerir correcciones** | **23,5 %** | **3,4 %** |

El modelo usa **datos sintéticos**. Entrenamos con 4.000 ejemplos y medimos un 72,1 % de exactitud en otros 1.000, frente al 53,3 % al elegir siempre la clase mayoritaria. La estimación describe el escenario ingresado. No mide la probabilidad de sufrir un ataque ni sustituye una auditoría real. [Método, métricas y límites del modelo](docs/prediccion.md).

## El laboratorio en el panel

![Panel de Kintsugi Defender con la línea de tiempo, las recomendaciones y el puntaje de defensa de 38 a 98](docs/img/app.png)

En este ejercicio de **replay**, el puntaje de defensa pasó de 38 a 98 sobre 100. Ese puntaje resume los resultados del ejercicio y se calcula por separado de la predicción anterior.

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

**El chat del operador.** Terminado un ejercicio, se puede preguntar por él en
español: qué pasó, por qué cambió el puntaje, qué técnica quedó bloqueada. El
contexto lo arma el servidor leyendo el run guardado —recuentos, resultados por
fase y el desglose del puntaje—, así que el cliente no puede ampliar lo que ve el
modelo. La respuesta vuelve en texto plano, porque el panel la imprime tal cual.
Detalle del contrato en la [referencia de la API](docs/api.md).

> **Para probar la demo:** hay un solo laboratorio, así que lanza **un run a la vez** y espera a que termine antes de crear otro.

## Infraestructura en AWS

```mermaid
flowchart TB
    S3["Amazon S3 · sitio privado"] --> CF["Amazon CloudFront"]
    CF --> UI["Panel de React en el navegador"]
    UI --> GW["Amazon API Gateway"]
    GW --> API["AWS Lambda · API en Python"]
    ML["Amazon SageMaker Processing"] -.->|Coeficientes del modelo| API
    API -->|Explicación y chat| AI["Amazon Bedrock · Nova Lite"]
    API -->|Ejercicio del laboratorio| SF["AWS Step Functions"]
    SF --> FN["AWS Lambda · tareas"]
    FN -->|Análisis| AI
    CT["AWS CloudTrail"] --> LOG["Amazon S3 · registros"]
    LOG --> ATH["Amazon Athena y AWS Glue"]
    ATH -->|Eventos del ejercicio| FN
    FN --> DB["Amazon DynamoDB · resultados"]
    FN --> EV["Amazon S3 Object Lock · evidencias"]
    API -->|Consulta| DB
```

**Predicción.** Entrenamos una regresión logística en un trabajo temporal de Amazon SageMaker Processing. AWS Lambda usa los coeficientes del modelo para calcular la probabilidad. Después compara qué ocurriría al mejorar cada indicador por separado y recomienda el cambio con mayor reducción estimada. Amazon Nova Lite explica el motivo en español mediante Bedrock. Si la explicación falla, el panel sigue mostrando la estimación y el siguiente paso.

**Laboratorio.** AWS Step Functions coordina el ejercicio y espera la decisión del operador antes de aplicar correcciones. En `live`, Athena consulta los eventos de CloudTrail del ejercicio. En `replay`, consulta registros grabados en S3. Ambos modos pueden realizar operaciones en la cuenta de laboratorio.

**Despliegue.** AWS CDK define la infraestructura de la aplicación y CloudFormation la publica. El navegador recibe el panel desde CloudFront y envía sus consultas a API Gateway. La API valida el token de operador con AWS Secrets Manager. El jurado puede usar el panel sin credenciales de AWS.

### Servicios y responsabilidades

| Servicio AWS | Para qué |
|---|---|
| Amazon SageMaker Processing | Entrena y evalúa la regresión logística con datos sintéticos |
| Amazon Bedrock | Nova Lite explica la recomendación y responde preguntas sobre el ejercicio |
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
| AWS CDK | Define la aplicación y el laboratorio en una pila de CloudFormation |

La arquitectura hexagonal separa los casos de uso y el dominio de los adaptadores de AWS.

En el chat y el análisis del laboratorio, un proveedor externo puede sustituir a Bedrock si falla. La predicción preventiva no usa ese proveedor. Si ambos fallan, el flujo conserva las reglas del laboratorio y el chat puede quedar temporalmente fuera de servicio.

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

### Bedrock en otra cuenta

Por defecto, las funciones usan Bedrock en la cuenta del despliegue. Para usar otra cuenta, configura la clave de contexto CDK `bedrock_role_arn` en `cdk.context.json` (local, fuera de Git) o agrega `-c bedrock_role_arn=ARN_DEL_ROL` al comando de despliegue anterior. Conserva ese contexto en cada despliegue. El rol debe confiar en los roles de las funciones API y Tarea y permitir `bedrock:InvokeModel` sobre el perfil de Nova Lite y sus modelos de destino. El chat y el análisis usan credenciales temporales. El operador solo necesita el token de la aplicación.

## Seguridad

El atacante solo actúa sobre recursos de una lista permitida, dentro de una cuenta de laboratorio, y hay un botón de parada de emergencia. No lo despliegues en una cuenta con recursos reales.

## Documentación

- [Contrato de predicción](docs/prediccion.md) y [referencia de la API del laboratorio](docs/api.md)
- [Cálculo del puntaje de defensa](src/application/calculate_score.py). El sistema promedia la cobertura, la reducción del alcance y la rapidez de detección.
- [Plan de trabajo](.kiro/specs/kintsugi-defender-backend/tasks.md) y [Reglas del hackathon](docs/hackathon.md)

## Equipo de desarrollo

<table>
  <tr>
    <td align="center" width="33%"><a href="https://github.com/Juanescuaran2041"><img src="https://github.com/Juanescuaran2041.png?size=160" width="80" alt=""><br><strong>Juan Esteban Cuaran</strong><br>@jn-cipher</a></td>
    <td align="center" width="33%"><a href="https://github.com/josuram"><img src="https://github.com/josuram.png?size=160" width="80" alt=""><br><strong>Joseph Herrera Cajigas</strong><br>@josuram</a></td>
    <td align="center" width="33%"><a href="https://github.com/JuanAcostaACE"><img src="https://github.com/JuanAcostaACE.png?size=160" width="80" alt=""><br><strong>Juan David Acosta Urbano</strong><br>@JuanAcostaACE</a></td>
  </tr>
</table>

<p align="center">Hackathon AWS desde Cero · Código Facilito y AWS · diciembre de 2026</p>
