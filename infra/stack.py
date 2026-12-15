"""The single Kintsugi Defender stack: lab, data, application and site."""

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

ROOT = Path(__file__).resolve().parents[1]
# Nova, not Anthropic: Anthropic models refuse this account until a use case
# form is filled, while Nova only ever waits on the account's Bedrock quota.
MODEL = "us.amazon.nova-lite-v1:0"
# On new accounts the Bedrock quota can be 0 in one region and not in another.
MODEL_REGION = "us-west-2"


def _bedrock_arns(account: str) -> list[str]:
    """The us.* inference profile routes across several regions (D17)."""
    return [
        f"arn:aws:bedrock:{MODEL_REGION}:{account}:inference-profile/{MODEL}",
        f"arn:aws:bedrock:us-*::foundation-model/{MODEL.removeprefix('us.')}",
    ]
DECOY_USER_NAME = "kintsugi-decoy"
DECOY_OBJECT_KEY = "datos-senuelo.json"
# These must match TECHNIQUE_TARGET_ARN in the attack adapters.
ALLOWLIST = [
    "arn:aws:sts::*:get-caller-identity",
    "arn:aws:iam::*:user",
    "arn:aws:s3:::*",
    "arn:aws:s3:::decoy/*",
    "arn:aws:iam::*:policy",
]
EVENT_COLUMNS = [
    "eventid", "eventtime", "eventname", "eventsource", "awsregion", "sourceipaddress",
    "useragent", "useridentity", "resources", "requestid", "errorcode", "errormessage",
    "eventtype", "recipientaccountid",
]


class KintsugiStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        simulated = self.node.try_get_context("simulated_lab") == "1"
        web_dist = self.node.try_get_context("web_dist")

        decoy = self._bucket("Senuelo")
        data = self._bucket("Datos")
        trail_logs = self._bucket("Rastro")
        evidence = s3.Bucket(
            self, "Evidencia", object_lock_enabled=True, enforce_ssl=True,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            removal_policy=RemovalPolicy.DESTROY,  # scripts/teardown.py empties it first
        )
        table = dynamodb.Table(
            self, "Runs",
            partition_key=dynamodb.Attribute(name="PK", type=dynamodb.AttributeType.STRING),
            sort_key=dynamodb.Attribute(name="SK", type=dynamodb.AttributeType.STRING),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            removal_policy=RemovalPolicy.DESTROY,
        )

        decoy_key = self._decoy_user(decoy)
        token = secretsmanager.Secret(
            self, "TokenOperador", secret_name="kintsugi/operator-token",
            generate_secret_string=secretsmanager.SecretStringGenerator(
                password_length=40, exclude_punctuation=True
            ),
        )
        kill_switch = ssm.StringParameter(
            self, "KillSwitch", parameter_name="/kintsugi/killswitch", string_value="0"
        )
        self._athena(data, trail_logs)

        s3deploy.BucketDeployment(
            self, "ObjetoSenuelo", destination_bucket=decoy,
            sources=[s3deploy.Source.json_data(DECOY_OBJECT_KEY, {"notice": "fictitious lab data"})],
        )
        events = json.loads((ROOT / "tests/fixtures/cloudtrail_replay.json").read_text(encoding="utf-8"))
        s3deploy.BucketDeployment(
            self, "DatasetReplay", destination_bucket=data, destination_key_prefix="replay",
            sources=[s3deploy.Source.data("cloudtrail.jsonl", "\n".join(json.dumps(e) for e in events))],
        )
        trail = cloudtrail.Trail(self, "Trail", bucket=trail_logs, is_multi_region_trail=True)
        trail.add_s3_event_selector([cloudtrail.S3EventSelector(bucket=decoy)])

        env = {
            "LAB_ACCOUNT_ID": self.account,
            "ALLOWLIST_ARNS": json.dumps(ALLOWLIST),
            "BEDROCK_MODEL_ID": MODEL,
            "BEDROCK_REGION": MODEL_REGION,
            "REPLAY_DATASET_S3_PATH": f"s3://{data.bucket_name}/replay",
            "RUNS_TABLE": table.table_name,
            "EVIDENCE_BUCKET": evidence.bucket_name,
            "DECOY_BUCKET": decoy.bucket_name,
            "DECOY_USER_NAME": DECOY_USER_NAME,
            "CLOUDTRAIL_POLL_TIMEOUT_SECONDS": "300",
            "SIMULATED_LAB": "1" if simulated else "0",
            "LLM_SECRET_ID": "kintsugi/llm",
        }
        code = lambda_.Code.from_asset(str(ROOT), exclude=["*", "!src", "!src/**", "**/__pycache__"])

        task_fn = self._function("Tarea", "src.adapters.inbound.lambdas.task", code, env, Duration.minutes(15))
        api_fn = self._function("Api", "src.adapters.inbound.lambdas.api", code, env, Duration.seconds(29))

        machine = self._workflow(task_fn)
        api_fn.add_environment("STATE_MACHINE_ARN", machine.state_machine_arn)
        machine.grant_start_execution(api_fn)
        machine.grant_task_response(api_fn)

        role = self.node.try_get_context("bedrock_role_arn")
        for fn in (task_fn, api_fn):
            if role:
                fn.add_environment("BEDROCK_ROLE_ARN", role)
                fn.add_to_role_policy(iam.PolicyStatement(actions=["sts:AssumeRole"], resources=[role]))
            table.grant_read_write_data(fn)
            evidence.grant_read_write(fn)
            fn.add_to_role_policy(iam.PolicyStatement(
                actions=["s3:PutObjectRetention"], resources=[evidence.arn_for_objects("*")]
            ))
            kill_switch.grant_read(fn)
            kill_switch.grant_write(fn)
        token.grant_read(api_fn)
        # consult_assistant answers from the API Lambda: the model, nothing else.
        api_fn.add_to_role_policy(iam.PolicyStatement(
            actions=["bedrock:InvokeModel"], resources=_bedrock_arns(self.account)
        ))
        # Empty until scripts/set_llm.py stores a fallback provider.
        llm = secretsmanager.Secret(
            self, "LlmExterno", secret_name="kintsugi/llm",
            secret_string_value=SecretValue.unsafe_plain_text("{}"),
        )
        llm.grant_read(task_fn)
        # The chat falls back to the same provider, on a shorter budget.
        llm.grant_read(api_fn)
        decoy_key.grant_read(task_fn)
        self._task_permissions(task_fn, data, trail_logs)

        http = apigw.HttpApi(
            self, "Http",
            cors_preflight=apigw.CorsPreflightOptions(
                allow_origins=["*"],
                allow_methods=[apigw.CorsHttpMethod.GET, apigw.CorsHttpMethod.POST],
                allow_headers=["content-type", "authorization"],
            ),
        )
        integration = integrations.HttpLambdaIntegration("ApiFn", api_fn)
        routes = {
            apigw.HttpMethod.GET: [
                "/runs/{runId}/status", "/runs/{runId}/timeline",
                "/runs/{runId}/recommendations", "/runs/{runId}/score",
            ],
            apigw.HttpMethod.POST: [
                "/runs", "/killswitch", "/runs/{runId}/verify-evidence",
                "/runs/{runId}/chat", "/review",
                "/runs/{runId}/recommendations/{recId}/approve",
                "/runs/{runId}/recommendations/{recId}/reject",
            ],
        }
        for method, paths in routes.items():
            for path in paths:
                http.add_routes(path=path, methods=[method], integration=integration)

        # BUDGET_ALERT_THRESHOLD_USD (R12.3); the email alert comes from -c budget_email=...
        email = self.node.try_get_context("budget_email")
        notification = budgets.CfnBudget.NotificationWithSubscribersProperty(
            notification=budgets.CfnBudget.NotificationProperty(
                notification_type="ACTUAL", comparison_operator="GREATER_THAN", threshold=80
            ),
            subscribers=[budgets.CfnBudget.SubscriberProperty(subscription_type="EMAIL", address=email or "")],
        )
        budgets.CfnBudget(
            self, "Presupuesto",
            budget=budgets.CfnBudget.BudgetDataProperty(
                budget_name="kintsugi", budget_type="COST", time_unit="MONTHLY",
                budget_limit=budgets.CfnBudget.SpendProperty(amount=10, unit="USD"),
            ),
            notifications_with_subscribers=[notification] if email else None,
        )

        CfnOutput(self, "ApiUrl", value=http.api_endpoint)
        CfnOutput(self, "TokenOperadorSecreto", value=token.secret_name)
        CfnOutput(self, "BucketEvidencia", value=evidence.bucket_name)
        CfnOutput(self, "BucketSenuelo", value=decoy.bucket_name)
        if web_dist:
            self._site(Path(web_dist))

    # --- Pieces -------------------------------------------------------------

    def _bucket(self, name: str) -> s3.Bucket:
        return s3.Bucket(
            self, name, enforce_ssl=True, block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            removal_policy=RemovalPolicy.DESTROY, auto_delete_objects=True,
        )

    def _decoy_user(self, decoy: s3.Bucket) -> secretsmanager.Secret:
        """The decoy can do only what the techniques attempt; the boundary blocks escalation."""
        allowed = [
            iam.PolicyStatement(actions=["iam:ListUsers", "s3:ListAllMyBuckets"], resources=["*"]),
            iam.PolicyStatement(actions=["s3:GetObject"], resources=[decoy.arn_for_objects("*")]),
        ]
        boundary = iam.ManagedPolicy(self, "Boundary", statements=allowed)
        user = iam.User(self, "Senuelo_", user_name=DECOY_USER_NAME, permissions_boundary=boundary)
        iam.Policy(self, "BaseSenuelo", policy_name="KintsugiDecoyBase", statements=allowed, users=[user])
        key = iam.AccessKey(self, "ClaveFiltrada", user=user)
        return secretsmanager.Secret(
            self, "ClaveSecreto", secret_name="kintsugi/decoy-key",
            secret_object_value={
                "access_key_id": SecretValue.unsafe_plain_text(key.access_key_id),
                "secret_access_key": key.secret_access_key,
            },
        )

    def _athena(self, data: s3.Bucket, trail_logs: s3.Bucket) -> None:
        athena.CfnWorkGroup(
            self, "Workgroup", name="kintsugi", recursive_delete_option=True,
            work_group_configuration=athena.CfnWorkGroup.WorkGroupConfigurationProperty(
                result_configuration=athena.CfnWorkGroup.ResultConfigurationProperty(
                    output_location=f"s3://{data.bucket_name}/athena/"
                )
            ),
        )
        database = glue.CfnDatabase(
            self, "Base", catalog_id=self.account,
            database_input=glue.CfnDatabase.DatabaseInputProperty(name="kintsugi"),
        )
        json_serde = "org.openx.data.jsonserde.JsonSerDe"
        text_input_format = "org.apache.hadoop.mapred.TextInputFormat"
        tables = {
            "cloudtrail_replay": (f"s3://{data.bucket_name}/replay/", json_serde, text_input_format),
            "cloudtrail_logs": (
                f"s3://{trail_logs.bucket_name}/AWSLogs/{self.account}/CloudTrail/",
                "org.openx.data.jsonserde.JsonSerDe",
                "com.amazon.emr.cloudtrail.CloudTrailInputFormat",
            ),
        }
        for name, (location, serde, input_format) in tables.items():
            table = glue.CfnTable(
                self, name, catalog_id=self.account, database_name="kintsugi",
                table_input=glue.CfnTable.TableInputProperty(
                    name=name, table_type="EXTERNAL_TABLE",
                    storage_descriptor=glue.CfnTable.StorageDescriptorProperty(
                        location=location, input_format=input_format,
                        output_format="org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
                        serde_info=glue.CfnTable.SerdeInfoProperty(serialization_library=serde),
                        columns=[glue.CfnTable.ColumnProperty(name=c, type="string") for c in EVENT_COLUMNS],
                    ),
                ),
            )
            table.add_dependency(database)

    def _function(self, name, handler, code, env, timeout) -> lambda_.Function:
        return lambda_.Function(
            self, name, runtime=lambda_.Runtime.PYTHON_3_12, handler=handler, code=code,
            environment=env, timeout=timeout, memory_size=512,
            log_group=logs.LogGroup(
                self, f"{name}Logs", retention=logs.RetentionDays.ONE_WEEK,
                removal_policy=RemovalPolicy.DESTROY,
            ),
        )

    def _task_permissions(self, task_fn: lambda_.Function, data: s3.Bucket, trail_logs: s3.Bucket) -> None:
        data.grant_read_write(task_fn)
        trail_logs.grant_read(task_fn)

        def allow(actions: list[str], resources: list[str]) -> None:
            task_fn.add_to_role_policy(iam.PolicyStatement(actions=actions, resources=resources))

        arn = f"arn:aws:%s:{self.region}:{self.account}:%s"
        allow(["bedrock:InvokeModel"], _bedrock_arns(self.account))
        allow(
            ["athena:StartQueryExecution", "athena:GetQueryExecution", "athena:GetQueryResults"],
            [arn % ("athena", "workgroup/kintsugi")],
        )
        allow(["glue:GetDatabase", "glue:GetTable", "glue:GetPartitions"], [
            arn % ("glue", "catalog"), arn % ("glue", "database/kintsugi"), arn % ("glue", "table/kintsugi/*"),
        ])
        allow(
            ["iam:ListAccessKeys", "iam:UpdateAccessKey", "iam:PutUserPolicy",
             "iam:DeleteUserPolicy", "iam:ListUserPolicies"],
            [f"arn:aws:iam::{self.account}:user/{DECOY_USER_NAME}"],
        )
        allow(["events:PutRule", "events:DeleteRule"], [arn % ("events", "rule/Kintsugi*")])
        allow(["cloudwatch:PutMetricAlarm", "cloudwatch:DeleteAlarms"], [arn % ("cloudwatch", "alarm:Kintsugi*")])

    def _workflow(self, task_fn: lambda_.Function) -> sfn.StateMachine:
        """InitRun → Attack → Investigate → Recommend → WaitApproval → Apply → Reattack → Score → Seal."""

        def step(name: str, action: str, **extra) -> tasks.LambdaInvoke:
            return tasks.LambdaInvoke(
                self, name, lambda_function=task_fn, result_path=sfn.JsonPath.DISCARD,
                payload=sfn.TaskInput.from_object(
                    {"action": action, "run_id": sfn.JsonPath.string_at("$.run_id"), **extra}
                ),
            )

        def failure(name: str, state: str, reason: str) -> sfn.IChainable:
            return step(name, "mark_interrupted", status=state, reason=reason).next(
                sfn.Fail(self, f"{name}End")
            )

        def wait(name: str) -> sfn.Wait:
            # IAM takes a while to propagate the changes (D19).
            return sfn.Wait(self, name, time=sfn.WaitTime.duration(Duration.seconds(30)))

        init_step = step("InitRun", "init_run", mode=sfn.JsonPath.string_at("$.mode"))
        attack = step("Attack", "execute_attack")
        investigate = step("Investigate", "investigate")
        recommend = step("Recommend", "recommend")
        approve = tasks.LambdaInvoke(
            self, "WaitApproval", lambda_function=task_fn, result_path=sfn.JsonPath.DISCARD,
            integration_pattern=sfn.IntegrationPattern.WAIT_FOR_TASK_TOKEN,
            task_timeout=sfn.Timeout.duration(Duration.days(1)),
            payload=sfn.TaskInput.from_object({
                "action": "wait_approval",
                "run_id": sfn.JsonPath.string_at("$.run_id"),
                "task_token": sfn.JsonPath.task_token,
            }),
        )
        apply = step("Apply", "apply")
        reattack = step("Reattack", "reattack")
        score_step = step("Score", "score")
        seal = step("Seal", "seal")

        stopped = failure("Interrupted", "interrupted", "Kill switch engaged")
        broken = failure("Failed", "failed", "Error during the run")
        for state in (init_step, attack, investigate, recommend, approve, apply, reattack, score_step, seal):
            state.add_catch(stopped, errors=["KillSwitchActiveError"], result_path=sfn.JsonPath.DISCARD)
            state.add_catch(broken, errors=["States.ALL"], result_path=sfn.JsonPath.DISCARD)

        chain = (
            init_step.next(wait("WaitReset")).next(attack).next(investigate).next(recommend)
            .next(approve).next(apply).next(wait("WaitIam")).next(reattack).next(score_step).next(seal)
        )
        return sfn.StateMachine(self, "Flujo", definition_body=sfn.DefinitionBody.from_chainable(chain))

    def _site(self, dist: Path) -> None:
        """Dashboard on a private S3 bucket + CloudFront with OAC (frontend F5)."""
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
