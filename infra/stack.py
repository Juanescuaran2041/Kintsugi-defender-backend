"""Stack único de Kintsugi Defender: laboratorio, datos, aplicación y sitio."""

import json
from pathlib import Path

from aws_cdk import CfnOutput, Duration, RemovalPolicy, SecretValue, Stack
from aws_cdk import aws_apigatewayv2 as apigw
from aws_cdk import aws_apigatewayv2_integrations as integrations
from aws_cdk import aws_athena as athena
from aws_cdk import aws_budgets as budgets
from aws_cdk import aws_cloudfront as cloudfront
from aws_cdk import aws_cloudfront_origins as origins
from aws_cdk import aws_cloudtrail as cloudtrail
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_glue as glue
from aws_cdk import aws_iam as iam
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_s3_deployment as s3deploy
from aws_cdk import aws_secretsmanager as secretsmanager
from aws_cdk import aws_ssm as ssm
from aws_cdk import aws_stepfunctions as sfn
from aws_cdk import aws_stepfunctions_tasks as tasks
from constructs import Construct

RAIZ = Path(__file__).resolve().parents[1]
MODELO = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
# En cuentas nuevas la cuota de Bedrock puede ser 0 en una región y no en otra.
REGION_MODELO = "us-west-2"
USUARIO_SENUELO = "kintsugi-decoy"
OBJETO_SENUELO = "datos-senuelo.json"
# Deben coincidir con TECNICA_TARGET_ARN de los adaptadores de ataque.
ALLOWLIST = [
    "arn:aws:sts::*:get-caller-identity",
    "arn:aws:iam::*:user",
    "arn:aws:s3:::*",
    "arn:aws:s3:::decoy/*",
    "arn:aws:iam::*:policy",
]
COLUMNAS_EVENTO = [
    "eventid", "eventtime", "eventname", "eventsource", "awsregion", "sourceipaddress",
    "useragent", "useridentity", "resources", "requestid", "errorcode", "errormessage",
    "eventtype", "recipientaccountid",
]


class KintsugiStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        simulado = self.node.try_get_context("simulated_lab") == "1"
        web_dist = self.node.try_get_context("web_dist")

        senuelo = self._bucket("Senuelo")
        datos = self._bucket("Datos")
        rastro = self._bucket("Rastro")
        evidencia = s3.Bucket(
            self, "Evidencia", object_lock_enabled=True, enforce_ssl=True,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            removal_policy=RemovalPolicy.DESTROY,  # scripts/teardown.py la vacía antes
        )
        tabla = dynamodb.Table(
            self, "Runs",
            partition_key=dynamodb.Attribute(name="PK", type=dynamodb.AttributeType.STRING),
            sort_key=dynamodb.Attribute(name="SK", type=dynamodb.AttributeType.STRING),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            removal_policy=RemovalPolicy.DESTROY,
        )

        clave_senuelo = self._usuario_senuelo(senuelo)
        token = secretsmanager.Secret(
            self, "TokenOperador", secret_name="kintsugi/operator-token",
            generate_secret_string=secretsmanager.SecretStringGenerator(
                password_length=40, exclude_punctuation=True
            ),
        )
        kill_switch = ssm.StringParameter(
            self, "KillSwitch", parameter_name="/kintsugi/killswitch", string_value="0"
        )
        self._athena(datos, rastro)

        s3deploy.BucketDeployment(
            self, "ObjetoSenuelo", destination_bucket=senuelo,
            sources=[s3deploy.Source.json_data(OBJETO_SENUELO, {"aviso": "dato ficticio de laboratorio"})],
        )
        eventos = json.loads((RAIZ / "tests/fixtures/cloudtrail_replay.json").read_text(encoding="utf-8"))
        s3deploy.BucketDeployment(
            self, "DatasetReplay", destination_bucket=datos, destination_key_prefix="replay",
            sources=[s3deploy.Source.data("cloudtrail.jsonl", "\n".join(json.dumps(e) for e in eventos))],
        )
        trail = cloudtrail.Trail(self, "Trail", bucket=rastro, is_multi_region_trail=True)
        trail.add_s3_event_selector([cloudtrail.S3EventSelector(bucket=senuelo)])

        entorno = {
            "LAB_ACCOUNT_ID": self.account,
            "ALLOWLIST_ARNS": json.dumps(ALLOWLIST),
            "BEDROCK_MODEL_ID": MODELO,
            "BEDROCK_REGION": REGION_MODELO,
            "REPLAY_DATASET_S3_PATH": f"s3://{datos.bucket_name}/replay",
            "RUNS_TABLE": tabla.table_name,
            "EVIDENCE_BUCKET": evidencia.bucket_name,
            "DECOY_BUCKET": senuelo.bucket_name,
            "DECOY_USER_NAME": USUARIO_SENUELO,
            "CLOUDTRAIL_POLL_TIMEOUT_SECONDS": "300",
            "SIMULATED_LAB": "1" if simulado else "0",
            "LLM_SECRET_ID": "kintsugi/llm",
        }
        codigo = lambda_.Code.from_asset(str(RAIZ), exclude=["*", "!src", "!src/**", "**/__pycache__"])

        tarea = self._funcion("Tarea", "src.adapters.inbound.lambdas.task", codigo, entorno, Duration.minutes(10))
        api_fn = self._funcion("Api", "src.adapters.inbound.lambdas.api", codigo, entorno, Duration.seconds(29))

        maquina = self._flujo(tarea)
        api_fn.add_environment("STATE_MACHINE_ARN", maquina.state_machine_arn)
        maquina.grant_start_execution(api_fn)
        maquina.grant_task_response(api_fn)

        for fn in (tarea, api_fn):
            tabla.grant_read_write_data(fn)
            evidencia.grant_read_write(fn)
            fn.add_to_role_policy(iam.PolicyStatement(
                actions=["s3:PutObjectRetention"], resources=[evidencia.arn_for_objects("*")]
            ))
            kill_switch.grant_read(fn)
            kill_switch.grant_write(fn)
        token.grant_read(api_fn)
        # Vacío hasta que scripts/set_llm.py guarde un proveedor de respaldo.
        llm = secretsmanager.Secret(
            self, "LlmExterno", secret_name="kintsugi/llm",
            secret_string_value=SecretValue.unsafe_plain_text("{}"),
        )
        llm.grant_read(tarea)
        clave_senuelo.grant_read(tarea)
        self._permisos_tarea(tarea, datos, rastro)

        http = apigw.HttpApi(
            self, "Http",
            cors_preflight=apigw.CorsPreflightOptions(
                allow_origins=["*"],
                allow_methods=[apigw.CorsHttpMethod.GET, apigw.CorsHttpMethod.POST],
                allow_headers=["content-type", "authorization"],
            ),
        )
        integracion = integrations.HttpLambdaIntegration("ApiFn", api_fn)
        rutas = {
            apigw.HttpMethod.GET: [
                "/runs/{runId}/status", "/runs/{runId}/timeline",
                "/runs/{runId}/recommendations", "/runs/{runId}/score",
            ],
            apigw.HttpMethod.POST: [
                "/runs", "/killswitch", "/runs/{runId}/verify-evidence",
                "/runs/{runId}/recommendations/{recId}/approve",
                "/runs/{runId}/recommendations/{recId}/reject",
            ],
        }
        for metodo, caminos in rutas.items():
            for camino in caminos:
                http.add_routes(path=camino, methods=[metodo], integration=integracion)

        # BUDGET_ALERT_THRESHOLD_USD (R12.3); el aviso por correo, con -c budget_email=...
        correo = self.node.try_get_context("budget_email")
        aviso = budgets.CfnBudget.NotificationWithSubscribersProperty(
            notification=budgets.CfnBudget.NotificationProperty(
                notification_type="ACTUAL", comparison_operator="GREATER_THAN", threshold=80
            ),
            subscribers=[budgets.CfnBudget.SubscriberProperty(subscription_type="EMAIL", address=correo or "")],
        )
        budgets.CfnBudget(
            self, "Presupuesto",
            budget=budgets.CfnBudget.BudgetDataProperty(
                budget_name="kintsugi", budget_type="COST", time_unit="MONTHLY",
                budget_limit=budgets.CfnBudget.SpendProperty(amount=10, unit="USD"),
            ),
            notifications_with_subscribers=[aviso] if correo else None,
        )

        CfnOutput(self, "ApiUrl", value=http.api_endpoint)
        CfnOutput(self, "TokenOperadorSecreto", value=token.secret_name)
        CfnOutput(self, "BucketEvidencia", value=evidencia.bucket_name)
        CfnOutput(self, "BucketSenuelo", value=senuelo.bucket_name)
        if web_dist:
            self._sitio(Path(web_dist))

    # --- Piezas ----------------------------------------------------------

    def _bucket(self, nombre: str) -> s3.Bucket:
        return s3.Bucket(
            self, nombre, enforce_ssl=True, block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            removal_policy=RemovalPolicy.DESTROY, auto_delete_objects=True,
        )

    def _usuario_senuelo(self, senuelo: s3.Bucket) -> secretsmanager.Secret:
        """El señuelo solo puede lo que las técnicas intentan; el boundary impide escalar."""
        permitido = [
            iam.PolicyStatement(actions=["iam:ListUsers", "s3:ListAllMyBuckets"], resources=["*"]),
            iam.PolicyStatement(actions=["s3:GetObject"], resources=[senuelo.arn_for_objects("*")]),
        ]
        boundary = iam.ManagedPolicy(self, "Boundary", statements=permitido)
        usuario = iam.User(self, "Senuelo_", user_name=USUARIO_SENUELO, permissions_boundary=boundary)
        iam.Policy(self, "BaseSenuelo", policy_name="KintsugiDecoyBase", statements=permitido, users=[usuario])
        clave = iam.AccessKey(self, "ClaveFiltrada", user=usuario)
        return secretsmanager.Secret(
            self, "ClaveSecreto", secret_name="kintsugi/decoy-key",
            secret_object_value={
                "access_key_id": SecretValue.unsafe_plain_text(clave.access_key_id),
                "secret_access_key": clave.secret_access_key,
            },
        )

    def _athena(self, datos: s3.Bucket, rastro: s3.Bucket) -> None:
        athena.CfnWorkGroup(
            self, "Workgroup", name="kintsugi", recursive_delete_option=True,
            work_group_configuration=athena.CfnWorkGroup.WorkGroupConfigurationProperty(
                result_configuration=athena.CfnWorkGroup.ResultConfigurationProperty(
                    output_location=f"s3://{datos.bucket_name}/athena/"
                )
            ),
        )
        base = glue.CfnDatabase(
            self, "Base", catalog_id=self.account,
            database_input=glue.CfnDatabase.DatabaseInputProperty(name="kintsugi"),
        )
        json_serde = "org.openx.data.jsonserde.JsonSerDe"
        texto = "org.apache.hadoop.mapred.TextInputFormat"
        tablas = {
            "cloudtrail_replay": (f"s3://{datos.bucket_name}/replay/", json_serde, texto),
            "cloudtrail_logs": (
                f"s3://{rastro.bucket_name}/AWSLogs/{self.account}/CloudTrail/",
                "org.apache.hive.hcatalog.data.JsonSerDe",
                "com.amazon.emr.cloudtrail.CloudTrailInputFormat",
            ),
        }
        for nombre, (ubicacion, serde, entrada) in tablas.items():
            tabla = glue.CfnTable(
                self, nombre, catalog_id=self.account, database_name="kintsugi",
                table_input=glue.CfnTable.TableInputProperty(
                    name=nombre, table_type="EXTERNAL_TABLE",
                    storage_descriptor=glue.CfnTable.StorageDescriptorProperty(
                        location=ubicacion, input_format=entrada,
                        output_format="org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
                        serde_info=glue.CfnTable.SerdeInfoProperty(serialization_library=serde),
                        columns=[glue.CfnTable.ColumnProperty(name=c, type="string") for c in COLUMNAS_EVENTO],
                    ),
                ),
            )
            tabla.add_dependency(base)

    def _funcion(self, nombre, handler, codigo, entorno, timeout) -> lambda_.Function:
        return lambda_.Function(
            self, nombre, runtime=lambda_.Runtime.PYTHON_3_12, handler=handler, code=codigo,
            environment=entorno, timeout=timeout, memory_size=512,
            log_group=logs.LogGroup(
                self, f"{nombre}Logs", retention=logs.RetentionDays.ONE_WEEK,
                removal_policy=RemovalPolicy.DESTROY,
            ),
        )

    def _permisos_tarea(self, tarea: lambda_.Function, datos: s3.Bucket, rastro: s3.Bucket) -> None:
        datos.grant_read_write(tarea)
        rastro.grant_read(tarea)

        def permitir(acciones: list[str], recursos: list[str]) -> None:
            tarea.add_to_role_policy(iam.PolicyStatement(actions=acciones, resources=recursos))

        arn = f"arn:aws:%s:{self.region}:{self.account}:%s"
        # El inference profile us.* enruta a varias regiones (D17).
        permitir(["bedrock:InvokeModel"], [
            f"arn:aws:bedrock:{REGION_MODELO}:{self.account}:inference-profile/{MODELO}",
            f"arn:aws:bedrock:us-*::foundation-model/{MODELO.removeprefix('us.')}",
        ])
        permitir(
            ["athena:StartQueryExecution", "athena:GetQueryExecution", "athena:GetQueryResults"],
            [arn % ("athena", "workgroup/kintsugi")],
        )
        permitir(["glue:GetDatabase", "glue:GetTable", "glue:GetPartitions"], [
            arn % ("glue", "catalog"), arn % ("glue", "database/kintsugi"), arn % ("glue", "table/kintsugi/*"),
        ])
        permitir(
            ["iam:ListAccessKeys", "iam:UpdateAccessKey", "iam:PutUserPolicy",
             "iam:DeleteUserPolicy", "iam:ListUserPolicies"],
            [f"arn:aws:iam::{self.account}:user/{USUARIO_SENUELO}"],
        )
        permitir(["events:PutRule", "events:DeleteRule"], [arn % ("events", "rule/Kintsugi*")])
        permitir(["cloudwatch:PutMetricAlarm", "cloudwatch:DeleteAlarms"], [arn % ("cloudwatch", "alarm:Kintsugi*")])

    def _flujo(self, tarea: lambda_.Function) -> sfn.StateMachine:
        """InitRun → Attack → Investigate → Recommend → WaitApproval → Apply → Reattack → Score → Seal."""

        def paso(nombre: str, accion: str, **extra) -> tasks.LambdaInvoke:
            return tasks.LambdaInvoke(
                self, nombre, lambda_function=tarea, result_path=sfn.JsonPath.DISCARD,
                payload=sfn.TaskInput.from_object(
                    {"action": accion, "run_id": sfn.JsonPath.string_at("$.run_id"), **extra}
                ),
            )

        def fallo(nombre: str, estado: str, motivo: str) -> sfn.IChainable:
            return paso(nombre, "mark_interrupted", status=estado, reason=motivo).next(
                sfn.Fail(self, f"{nombre}Fin")
            )

        def espera(nombre: str) -> sfn.Wait:
            # IAM tarda en propagar los cambios (D19).
            return sfn.Wait(self, nombre, time=sfn.WaitTime.duration(Duration.seconds(30)))

        inicio = paso("InitRun", "init_run", mode=sfn.JsonPath.string_at("$.mode"))
        ataque = paso("Attack", "execute_attack")
        investigar = paso("Investigate", "investigate")
        recomendar = paso("Recommend", "recommend")
        aprobar = tasks.LambdaInvoke(
            self, "WaitApproval", lambda_function=tarea, result_path=sfn.JsonPath.DISCARD,
            integration_pattern=sfn.IntegrationPattern.WAIT_FOR_TASK_TOKEN,
            task_timeout=sfn.Timeout.duration(Duration.days(1)),
            payload=sfn.TaskInput.from_object({
                "action": "wait_approval",
                "run_id": sfn.JsonPath.string_at("$.run_id"),
                "task_token": sfn.JsonPath.task_token,
            }),
        )
        aplicar = paso("Apply", "apply")
        reataque = paso("Reattack", "reattack")
        puntuar = paso("Score", "score")
        sellar = paso("Seal", "seal")

        detenido = fallo("Interrumpido", "interrupted", "Kill switch activado")
        roto = fallo("Fallido", "failed", "Error durante el run")
        for estado in (inicio, ataque, investigar, recomendar, aprobar, aplicar, reataque, puntuar, sellar):
            estado.add_catch(detenido, errors=["KillSwitchActiveError"], result_path=sfn.JsonPath.DISCARD)
            estado.add_catch(roto, errors=["States.ALL"], result_path=sfn.JsonPath.DISCARD)

        cadena = (
            inicio.next(espera("EsperaReset")).next(ataque).next(investigar).next(recomendar)
            .next(aprobar).next(aplicar).next(espera("EsperaIam")).next(reataque).next(puntuar).next(sellar)
        )
        return sfn.StateMachine(self, "Flujo", definition_body=sfn.DefinitionBody.from_chainable(cadena))

    def _sitio(self, dist: Path) -> None:
        """Dashboard en S3 privado + CloudFront con OAC (frontend F5)."""
        bucket = self._bucket("Sitio")
        cdn = cloudfront.Distribution(
            self, "Cdn", default_root_object="index.html",
            default_behavior=cloudfront.BehaviorOptions(
                origin=origins.S3BucketOrigin.with_origin_access_control(bucket),
                viewer_protocol_policy=cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
            ),
            error_responses=[
                cloudfront.ErrorResponse(http_status=c, response_http_status=200, response_page_path="/index.html")
                for c in (403, 404)
            ],
        )
        s3deploy.BucketDeployment(
            self, "SitioArchivos", destination_bucket=bucket, distribution=cdn,
            sources=[s3deploy.Source.asset(str(dist))],
        )
        CfnOutput(self, "SitioUrl", value=f"https://{cdn.distribution_domain_name}")
