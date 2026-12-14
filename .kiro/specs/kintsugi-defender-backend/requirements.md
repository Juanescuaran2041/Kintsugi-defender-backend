# Requirements Document

> **Revisión 2026-12-12:** la sección *Decisiones* de `tasks.md` prevalece sobre este documento.

## Introduction

Kintsugi Defender is the backend of a Purple Team simulation platform. Two AI agents orchestrated by AWS Step Functions operate inside an isolated AWS laboratory account: the Attacker Agent emulates MITRE ATT&CK techniques from a closed catalog against decoy resources, while the Defender Agent investigates exclusively through CloudTrail logs, reconstructs the incident timeline, calculates the blast radius, seals forensic evidence, and generates typed remediation recommendations. The full cycle is: attack → investigate → recommend → human approval → apply → verification re-attack → before/after score.

The architecture follows a lightweight hexagonal pattern (pure domain, use cases, inbound/outbound adapters). The REST API exposes endpoints for a separate dashboard application via API Gateway with Step Functions in asynchronous mode; the dashboard polls for state using the execution ARN. The LLM model runs on Amazon Bedrock and is configurable via `BEDROCK_MODEL_ID` (default: see decision D17 in tasks.md). Infrastructure is deployed with a single CDK stack (laboratory + application).

---

## Glossary

- **System**: The Kintsugi Defender backend in its entirety, including all AWS components and application code.
- **Run**: Domain entity representing a complete Purple Team cycle execution (attack → investigation → recommendation → approval → re-attack → score).
- **Attacker Agent**: Component that uses Amazon Bedrock to reason and execute MITRE ATT&CK techniques from the closed catalog against the decoy laboratory.
- **Defender Agent**: Component that uses Amazon Bedrock to investigate exclusively via CloudTrail logs through Athena, producing findings, hypotheses, and recommendations.
- **AttackTechnique**: Domain entity representing a technique from the closed catalog (T1078.004, T1087.004, T1526, T1530, IAM privilege escalation attempt).
- **Finding**: Domain entity representing an event or relevant pattern discovered by the Defender Agent during investigation.
- **Recommendation**: Typed domain entity with fields: id, type, description, justification, evidence, concrete change, and risk level.
- **Evidence**: Domain entity representing the forensic evidence package sealed in S3 with Object Lock and SHA-256.
- **Laboratory**: Isolated AWS environment with decoy resources (S3 bucket, IAM user with a "leaked" access key, CloudTrail, Athena) deployed by CDK.
- **Kill Switch**: Emergency stop mechanism stored in DynamoDB or SSM that immediately halts the Attacker Agent when activated.
- **Closed Catalog**: Fixed set of techniques permitted to the Attacker Agent: T1078.004, T1087.004, T1526, T1530, IAM privilege escalation attempt (iam:AttachUserPolicy → AccessDenied).
- **Allowlist**: List of target resource ARNs permitted for Attacker Agent actions, validated before each operation.
- **Permissions Boundary**: IAM policy that limits the maximum permission scope of the Attacker Agent's role.
- **Execution ARN**: Unique identifier of an AWS Step Functions execution, returned to the dashboard for status polling.
- **Live Mode**: Modality in which the Defender Agent queries CloudTrail in real time during an execution.
- **Replay Mode**: Modality in which the Defender Agent queries a pre-recorded log dataset in S3, selectable via a flag in the request.
- **Blast Radius**: Set of resources and data touched, IOCs (IP, access key ID, user agent), and ATT&CK mapping produced by the Defender Agent.
- **Score**: Integer metric 0–100 calculated with the documented formula (covered blocked/detected techniques, detection time, blast radius reduction).
- **CDK Stack**: Single AWS CDK stack in Python that deploys both the laboratory and the application.
- **Dashboard**: Frontend application in a separate repository that consumes this backend's REST API.

---

## Requirements

### Requirement 1: Reproducible Laboratory with CDK

**User Story:** As a backend developer, I want to deploy and destroy the complete environment with a single CDK command, so that I can reproduce the laboratory consistently and clean up resources easily.

#### Acceptance Criteria

1. WHEN `cdk deploy` is executed against the CDK Stack, THE System SHALL provision a decoy S3 bucket, an IAM user with a "leaked" access key, an active CloudTrail trail that delivers events to S3, an Athena database and table with partition projection over CloudTrail logs, and a DynamoDB table for the Runs repository.
2. WHEN `cdk destroy` is executed against the CDK Stack, THE System SHALL remove all laboratory and application resources without leaving orphaned resources in the AWS account.
3. THE CDK Stack SHALL deploy both laboratory and application in a single Python stack, without independent nested stacks that require separate commands.
4. WHEN the CDK Stack is deployed, THE System SHALL configure CloudTrail with an S3 destination and a minimum log retention of 7 days.
5. WHEN the CDK Stack is deployed, THE System SHALL create an AWS Budgets alert that notifies by email when the projected spend exceeds the threshold configured by environment variable.

---

### Requirement 2: Attacker Agent with Closed Catalog and Security Controls

**User Story:** As a security operator, I want the Attacker Agent to execute only techniques from the closed catalog against resources in the allowlist, so that the laboratory cannot cause damage outside the sandbox.

#### Acceptance Criteria

1. WHEN the `execute_attack` use case is invoked with a Run, THE Attacker Agent SHALL execute techniques in the following order: T1078.004 → T1087.004 → T1526 → T1530 → IAM privilege escalation attempt (iam:AttachUserPolicy), returning the result for each step.
2. BEFORE each Attacker Agent action, THE System SHALL validate that the target resource ARN is in the Allowlist and that the account ID and region match the configured values; IF the validation fails, THEN THE System SHALL abort the action and log the attempt.
3. BEFORE each Attacker Agent step, THE System SHALL query the Kill Switch in DynamoDB or SSM; IF the Kill Switch is active, THEN THE Attacker Agent SHALL stop immediately and mark the Run as interrupted.
4. THE Attacker Agent SHALL execute with an IAM role that has a Permissions Boundary restricting actions to the minimum set required by the closed catalog.
5. WHEN the Attacker Agent communicates with Amazon Bedrock, THE System SHALL apply Bedrock Guardrails to block content outside the context of offensive laboratory security.
6. WHEN the number of Attacker Agent steps reaches the configured maximum limit, THE Attacker Agent SHALL stop and return the accumulated partial results.
7. WHEN the Attacker Agent token consumption reaches the maximum limit configured by environment variable, THE Attacker Agent SHALL stop and return the accumulated partial results.

---

### Requirement 3: Defender Agent with Log-Based Investigation

**User Story:** As a security analyst, I want the Defender Agent to reconstruct the incident timeline from CloudTrail logs, so that I can understand exactly what happened and when.

#### Acceptance Criteria

1. WHEN the `investigate_incident` use case is invoked with a Run, THE Defender Agent SHALL query only CloudTrail logs via Athena to perform the investigation, without direct access to laboratory resources.
2. WHEN the Defender Agent builds the timeline, THE Defender Agent SHALL include the specific CloudTrail eventID, timestamp, eventName, sourceIPAddress, and userAgent for each relevant event.
3. WHEN the Defender Agent analyzes events, THE Defender Agent SHALL propose between 2 and 3 hypotheses about the attack vector, marking each one as confirmed or discarded with the log evidence that supports the decision.
4. WHERE Replay Mode is enabled in the request, THE Defender Agent SHALL query the pre-recorded log dataset in S3 instead of the real-time CloudTrail logs.
5. WHILE the Defender Agent performs CloudTrail polling in Live Mode, THE System SHALL respect the polling timeout configurable by environment variable; IF the timeout expires before all events are obtained, THEN THE Defender Agent SHALL continue the investigation with the available events and record the timeout condition in the Finding.

---

### Requirement 4: Blast Radius and IOCs

**User Story:** As a security analyst, I want to know the full impact of the attack in terms of affected resources and indicators of compromise, so that I can assess severity and prioritize the response.

#### Acceptance Criteria

1. WHEN the `investigate_incident` use case completes the investigation, THE Defender Agent SHALL calculate the blast radius by listing all AWS resources (ARN) touched during the attack.
2. WHEN the Defender Agent calculates the blast radius, THE Defender Agent SHALL identify the incident's IOCs, including: source IP address, access key ID used, and user agent recorded in CloudTrail.
3. WHEN the Defender Agent calculates the blast radius, THE Defender Agent SHALL map each identified technique to its corresponding MITRE ATT&CK ID from the closed catalog.

---

### Requirement 5: Evidence Integrity and Chain of Custody

**User Story:** As a security operator, I want the incident evidence sealed with a hash and protected against modification, so that the forensic package is auditable and tamper-evident.

#### Acceptance Criteria

1. WHEN the `seal_evidence` use case seals an evidence package, THE System SHALL store the package in S3 with Object Lock in governance mode and calculate the SHA-256 hash of the content.
2. WHEN the evidence package is stored in S3, THE System SHALL generate a manifest that includes the SHA-256 hash, the sealing timestamp, the Run ID, and the list of included files.
3. THE System SHALL maintain an append-only chain of custody in DynamoDB where each entry records who accessed or modified the evidence, the timestamp, and the action taken; no entry may be deleted or modified.
4. WHEN the evidence verification endpoint receives a Run ID, THE System SHALL recalculate the SHA-256 of the package in S3 and compare it with the hash stored in the manifest; IF the hashes do not match, THEN THE System SHALL return an error indicating that the evidence has been altered.

---

### Requirement 6: Typed Recommendations

**User Story:** As a security operator, I want to receive structured remediation recommendations with justification and a concrete change, so that I can make informed approval decisions.

#### Acceptance Criteria

1. WHEN the `generate_recommendation` use case produces a recommendation, THE System SHALL structure it with the following fields: id, type (IAM policy | detection rule | alarm), description, justification, evidence (reference to CloudTrail eventID), concrete change (JSON policy or exact configuration), and risk level.
2. WHEN the Defender Agent generates recommendations, THE System SHALL produce between 1 and 5 recommendations per Run, prioritized by risk level from highest to lowest.
3. THE System SHALL link each recommendation to the Finding or set of Findings that supports it, referencing the corresponding CloudTrail eventIDs.

---

### Requirement 7: Human Approval Before Applying Changes

**User Story:** As a security operator, I want to approve or reject each recommendation before it is applied, so that no change to the AWS account occurs without explicit authorization.

#### Acceptance Criteria

1. THE System SHALL require explicit human approval before applying any recommendation to the AWS account; no recommendation is applied automatically.
2. WHEN an operator approves or rejects a recommendation via the REST API, THE System SHALL record the operator identifier, the timestamp of the decision, and the decision (approved/rejected) in the DynamoDB chain of custody.
3. WHEN all recommendations for a Run have been approved or rejected, THE System SHALL mark the Run as ready for the verification re-attack.
4. IF a recommendation is rejected, THEN THE System SHALL keep the Run in a valid state and continue the flow with the remaining approved recommendations.

---

### Requirement 8: Verification Re-Attack and Comparison

**User Story:** As a security analyst, I want the Attacker Agent to repeat the attack chain after corrections are applied, so that I can measure whether the remediations were effective.

#### Acceptance Criteria

1. WHEN the `execute_attack` use case is invoked in re-attack mode on a Run with applied corrections, THE Attacker Agent SHALL repeat the full closed-catalog chain against the same decoy resources.
2. WHEN the re-attack completes, THE System SHALL compare the results of the initial attack with those of the re-attack, identifying which techniques were blocked or detected that previously were not.
3. WHEN the System generates the re-attack comparison, THE System SHALL include the difference in blast radius between the initial attack and the re-attack.

---

### Requirement 9: 0-100 Score

**User Story:** As a security analyst, I want to see a quantifiable score before and after the cycle, so that I can demonstrate security posture improvement objectively.

#### Acceptance Criteria

1. WHEN the `calculate_score` use case is invoked on a Run, THE System SHALL calculate an integer score between 0 and 100 using the formula: (coverage of blocked or detected techniques × 40) + (blast radius reduction × 40) + (normalized detection time × 20), where each component is normalized to a 0–1 scale.
2. WHEN the score is calculated, THE System SHALL persist the before and after re-attack score values on the Run in DynamoDB so that the dashboard can display both.
3. THE System SHALL document the complete scoring formula, including the definition and normalization method for each component, in the file `docs/scoring-formula.md` in the repository.

---

### Requirement 10: REST API for the Dashboard

**User Story:** As a dashboard developer, I want to consume a REST API with all endpoints required for the full cycle, so that the dashboard can display real-time status and enable human interaction.

#### Acceptance Criteria

1. THE System SHALL expose the following REST endpoints via API Gateway: `POST /runs` (start execution), `GET /runs/{runId}/status` (status polling with execution ARN), `GET /runs/{runId}/timeline` (timeline), `GET /runs/{runId}/recommendations` (list of recommendations), `POST /runs/{runId}/recommendations/{recId}/approve` (approve), `POST /runs/{runId}/recommendations/{recId}/reject` (reject), `POST /runs/{runId}/verify-evidence` (verify hash), `POST /killswitch` (activate kill switch), `GET /runs/{runId}/score` (get score).
2. WHEN `POST /runs` receives a valid request, THE System SHALL start an AWS Step Functions execution asynchronously and return the execution ARN in the response with HTTP 202.
3. WHEN the dashboard polls with `GET /runs/{runId}/status`, THE System SHALL return the current Run state (in progress, awaiting approval, completed, interrupted) and the execution ARN.
4. THE System SHALL enable CORS on all API Gateway endpoints to allow requests from the dashboard origin.
5. IF a request to the API receives invalid or missing parameters, THEN THE System SHALL return HTTP 400 with a JSON body describing the specific validation error.
6. WHEN `POST /runs` receives a `mode` flag with value `replay`, THE System SHALL start the Run in Replay Mode; WHEN the `mode` flag has value `live` or is absent, THE System SHALL start the Run in Live Mode.

---

### Requirement 11: Log Latency and Operation Modes

**User Story:** As a security operator, I want to control whether the Defender Agent uses real-time logs or a pre-recorded dataset, so that I can demonstrate the system in environments without active CloudTrail or with variable latency.

#### Acceptance Criteria

1. WHEN the Run mode is `live`, THE Defender Agent SHALL query Athena over the CloudTrail logs generated during the current execution, with retries until the configured polling timeout expires.
2. WHEN the Run mode is `replay`, THE Defender Agent SHALL load the log dataset from the S3 path configured by environment variable and use it as the exclusive source for Athena queries.
3. THE System SHALL configure the CloudTrail polling timeout via environment variable with a default value of 300 seconds; WHEN the timeout expires, THE System SHALL continue the flow with the available events without blocking execution.

---

### Requirement 12: Cost Controls

**User Story:** As a security operator, I want the system to have active cost controls, so that unexpected charges do not occur during demonstrations or extended use.

#### Acceptance Criteria

1. THE System SHALL limit the maximum number of steps per Attacker Agent and Defender Agent execution to a value configurable by environment variable.
2. THE System SHALL limit the maximum number of tokens per Bedrock execution to a value configurable by environment variable, applicable to each invocation of the Attacker Agent and the Defender Agent.
3. WHEN the CDK Stack is deployed, THE System SHALL create an AWS Budgets alert that sends a notification when the projected monthly spend exceeds the threshold defined by environment variable `BUDGET_ALERT_THRESHOLD_USD`.
4. THE System SHALL include a script `scripts/teardown.sh` that removes all AWS resources outside the CDK Stack (logs, evidence packages in S3, DynamoDB records) as a step prior to `cdk destroy`.

---

### Requirement 13: Pure Hexagonal Architecture in Domain and Use Cases

**User Story:** As a backend developer, I want the domain and use cases to have no infrastructure dependencies, so that business logic is testable with fakes and without real AWS.

#### Acceptance Criteria

1. THE System SHALL guarantee that no file in `src/domain/` or `src/application/` imports boto3, botocore, or any other AWS SDK, verifiable through static analysis.
2. THE System SHALL define all output ports (repositories, storage, LLM reasoning, log queries) as `typing.Protocol` in `src/domain/`, implemented only in `src/adapters/outbound/`.
3. THE System SHALL provide fakes for all output ports in `tests/unit/` that allow use cases to run without an AWS connection.
4. WHEN unit tests are executed with `pytest tests/unit/`, THE System SHALL complete the suite without requiring AWS credentials or network connectivity to external services.

### Requirement 14 — Asistente de consulta por ejecución

**Historia de usuario**. Como operador quiero entender los resultados de la ejecución seleccionada y hacer preguntas de seguimiento sin modificar el laboratorio.

#### Criterios de aceptación

1. El sistema autenticará `POST /runs/{runId}/chat` igual que el resto de la API. Una petición inválida, sin autorización o para un run inexistente no invocará al modelo.
2. El asistente explicará en español el estado, veredicto, hallazgos, recomendaciones y puntajes disponibles. Distinguirá datos pendientes de valores cero e indicará cuándo falta evidencia.
3. El servidor obtendrá los hechos del run de la ruta. Tratará historial, pregunta y registros como datos no confiables. Excluirá credenciales, tokens, identificadores de cuenta y registros completos del contexto. No persistirá ni registrará conversaciones.
4. Una pregunta solo podrá producir texto. No podrá iniciar ejecuciones, tomar decisiones, cambiar permisos ni ejecutar instrucciones del usuario o del modelo.
5. El chat respetará el límite de tokens configurado y devolverá un error controlado si falla el proveedor. El resto del dashboard seguirá operativo.

### Requirement 15 — Consultas de la CLI web

1. La CLI consultará estado, cronología, recomendaciones y puntaje mediante los GET existentes. Ninguna de esas lecturas invocará al LLM.
2. Solo `ask` usará el contrato R14. La API no aceptará comandos de sistema ni incorporará un intérprete de comandos.
