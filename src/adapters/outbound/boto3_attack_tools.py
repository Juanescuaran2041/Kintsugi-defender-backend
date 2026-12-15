"""boto3 adapter for AttackToolsPort (G2, task 2.2).

Runs MITRE ATT&CK techniques against the decoy lab with boto3 and applies the
remediation actions of the closed catalog (D7).

The decoy user credentials live in this adapter and never cross into the domain
(D6, D18).
"""

from __future__ import annotations

import json
import logging
from typing import Any

import boto3
from botocore.exceptions import ClientError

from src.domain.entities.recommendation import RemediationAction, COVERS
from src.domain.entities.attack_technique import TechniqueID, TechniqueStatus
from src.domain.ports.attack_tools_port import AttackToolsPort, TechniqueResult
from src.shared.config import Config
from src.shared.exceptions import AllowlistViolationError, InfrastructureError

logger = logging.getLogger(__name__)

# Technique -> expected CloudTrail event name (D3).
EVENT_NAME_BY_TECHNIQUE: dict[TechniqueID, str] = {
    TechniqueID.T1078_004: "GetCallerIdentity",
    TechniqueID.T1087_004: "ListUsers",
    TechniqueID.T1526: "ListBuckets",
    TechniqueID.T1530: "GetObject",
    TechniqueID.IAM_ESCALATION: "AttachUserPolicy",
}

_DECOY_OBJECT = "datos-senuelo.json"
# AWS replies that mean "the defence stopped it".
_DENIED = {"AccessDenied", "AccessDeniedException", "InvalidClientTokenId", "InvalidAccessKeyId"}
# action -> (inline policy name, denied operation, resource)
_DENIALS = {
    RemediationAction.DENY_USER_ENUMERATION: ("KintsugiDenyListUsers", "iam:ListUsers", "*"),
    # The IAM permission behind ListBuckets is called s3:ListAllMyBuckets.
    RemediationAction.DENY_BUCKET_LISTING: ("KintsugiDenyListBuckets", "s3:ListAllMyBuckets", "*"),
    RemediationAction.DENY_DECOY_READ: (
        "KintsugiDenyReadDecoy", "s3:GetObject", "arn:aws:s3:::{bucket}/*",
    ),
}
# action -> (rule and alarm name, service, event)
_ALARMS = {
    RemediationAction.ALARM_LEAKED_KEY: ("KintsugiClaveFiltrada", "sts", "GetCallerIdentity"),
    RemediationAction.ALARM_ESCALATION: ("KintsugiEscalada", "iam", "AttachUserPolicy"),
}

# Target resource ARN per technique (built from config).
TECHNIQUE_TARGET_ARN: dict[TechniqueID, str] = {
    TechniqueID.T1078_004: "arn:aws:sts::*:get-caller-identity",
    TechniqueID.T1087_004: "arn:aws:iam::*:user",
    TechniqueID.T1526: "arn:aws:s3:::*",
    TechniqueID.T1530: "arn:aws:s3:::decoy/*",
    TechniqueID.IAM_ESCALATION: "arn:aws:iam::*:policy",
}


class Boto3AttackTools(AttackToolsPort):
    """AttackToolsPort implemented on boto3."""

    def __init__(self, config: Config) -> None:
        self._config = config
        self._allowlist = set(config.allowlist_arns)
        self._decoy_user = config.decoy_user_name
        self._decoy_key_secret = config.decoy_key_secret
        self._region = config.region
        self._session = boto3.Session(region_name=config.region)

    # --- AttackToolsPort ----------------------------------------------

    def target_arn(self, technique_id: TechniqueID) -> str:
        """Returns the target ARN of a technique."""
        return TECHNIQUE_TARGET_ARN.get(technique_id, f"arn:aws:*:*:{technique_id.value}")

    def validate_target_arn(self, arn: str) -> bool:
        """Checks that an ARN is in the allowlist of permitted resources."""
        if arn in self._allowlist:
            return True
        # Prefix matches count too (e.g. arn:aws:s3:::decoy/*)
        for allowed in self._allowlist:
            if allowed.endswith("*") and arn.startswith(allowed[:-1]):
                return True
        return False

    def execute(self, technique_id: TechniqueID) -> TechniqueResult:
        """Runs a MITRE technique with the decoy credentials."""
        arn = self.target_arn(technique_id)
        if not self.validate_target_arn(arn):
            raise AllowlistViolationError(f"ARN not allowed: {arn}")

        try:
            response, resources = self._call(technique_id)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            message = exc.response.get("Error", {}).get("Message", str(exc))
            logger.info("Technique %s: %s", technique_id.value, code)
            return TechniqueResult(
                status=TechniqueStatus.BLOCKED if code in _DENIED else TechniqueStatus.ERROR,
                raw_response=json.dumps(exc.response, default=str),
                error_detail=f"{code}: {message}",
            )
        except Exception as exc:  # noqa: BLE001 - the technique fails, the run goes on
            logger.exception("Technique %s raised an unexpected exception", technique_id.value)
            return TechniqueResult(status=TechniqueStatus.ERROR, error_detail=str(exc))

        return TechniqueResult(
            status=TechniqueStatus.SUCCESS,
            raw_response=json.dumps(response, default=str),
            resources=resources,
        )

    # --- MITRE techniques -------------------------------------------------

    def _call(self, technique_id: TechniqueID) -> tuple[dict[str, Any], list[str]]:
        """Makes the call of the technique and returns (response, resources reached)."""
        account = self._config.lab_account_id
        if technique_id == TechniqueID.T1078_004:
            r = self._decoy_client("sts").get_caller_identity()
            return r, [r.get("Arn", "")]
        if technique_id == TechniqueID.T1087_004:
            r = self._decoy_client("iam").list_users()
            return r, [f"arn:aws:iam::{account}:user/{u['UserName']}" for u in r.get("Users", [])]
        if technique_id == TechniqueID.T1526:
            r = self._decoy_client("s3").list_buckets()
            return r, [f"arn:aws:s3:::{b['Name']}" for b in r.get("Buckets", [])]
        if technique_id == TechniqueID.T1530:
            r = self._decoy_client("s3").get_object(Bucket=self._config.decoy_bucket, Key=_DECOY_OBJECT)
            return (
                {"ContentLength": r.get("ContentLength"), "LastModified": str(r.get("LastModified"))},
                [f"arn:aws:s3:::{self._config.decoy_bucket}/{_DECOY_OBJECT}"],
            )
        if technique_id == TechniqueID.IAM_ESCALATION:
            # The permissions boundary is expected to deny this.
            self._decoy_client("iam").attach_user_policy(
                UserName=self._decoy_user,
                PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess",
            )
            return {"attached": True}, [f"arn:aws:iam::{account}:user/{self._decoy_user}"]
        raise ValueError(f"Unsupported technique: {technique_id}")

    def _decoy_client(self, service: str) -> Any:
        """boto3 client using the leaked credentials of the decoy user (D6)."""
        creds = self._decoy_credentials()
        return self._session.client(
            service,
            aws_access_key_id=creds["access_key_id"],
            aws_secret_access_key=creds["secret_access_key"],
        )

    def _decoy_credentials(self) -> dict[str, str]:
        secrets = self._session.client("secretsmanager")
        response = secrets.get_secret_value(SecretId=self._decoy_key_secret)
        return json.loads(response["SecretString"])

    # --- Remediation (closed catalog, D7): always with our own role -------

    def apply(self, action: RemediationAction, run_id: str) -> None:
        """Applies a remediation action from the closed catalog."""
        if action == RemediationAction.REVOKE_LEAKED_KEY:
            self._set_access_keys("Inactive")
        elif action in _DENIALS:
            name, operation, resource = _DENIALS[action]
            self._session.client("iam").put_user_policy(
                UserName=self._decoy_user,
                PolicyName=name,
                PolicyDocument=json.dumps({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Deny",
                        "Action": operation,
                        "Resource": resource.format(bucket=self._config.decoy_bucket),
                    }],
                }),
            )
        elif action in _ALARMS:
            self._create_alarm(action)
        else:
            raise ValueError(f"Unsupported remediation action: {action}")
        logger.info("Action %s applied (run %s)", action.value, run_id)

    def reset(self) -> None:
        """Undoes whatever previous runs applied (D16)."""
        self._set_access_keys("Active")
        iam = self._session.client("iam")
        attached = iam.list_user_policies(UserName=self._decoy_user).get("PolicyNames", [])
        for name, _, _ in _DENIALS.values():
            if name in attached:
                iam.delete_user_policy(UserName=self._decoy_user, PolicyName=name)

        events = self._session.client("events")
        for name, _, _ in _ALARMS.values():
            try:
                events.delete_rule(Name=name)
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                    raise
        self._session.client("cloudwatch").delete_alarms(
            AlarmNames=[name for name, _, _ in _ALARMS.values()]
        )

    def _set_access_keys(self, status: str) -> None:
        """Never deletes the key: reset() has to be able to switch it back on (D19)."""
        iam = self._session.client("iam")
        keys = iam.list_access_keys(UserName=self._decoy_user)
        for key in keys.get("AccessKeyMetadata", []):
            if key["Status"] != status:
                iam.update_access_key(
                    UserName=self._decoy_user, AccessKeyId=key["AccessKeyId"], Status=status
                )

    def _create_alarm(self, action: RemediationAction) -> None:
        """An EventBridge rule over CloudTrail plus an alarm on its matches."""
        name, source, operation = _ALARMS[action]
        self._session.client("events").put_rule(
            Name=name,
            State="ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS",
            EventPattern=json.dumps({
                "source": [f"aws.{source}"],
                "detail-type": ["AWS API Call via CloudTrail"],
                "detail": {"eventName": [operation], "userIdentity": {"userName": [self._decoy_user]}},
            }),
        )
        self._session.client("cloudwatch").put_metric_alarm(
            AlarmName=name,
            Namespace="AWS/Events",
            MetricName="MatchedEvents",
            Dimensions=[{"Name": "RuleName", "Value": name}],
            Statistic="Sum",
            Period=60,
            EvaluationPeriods=1,
            Threshold=1,
            ComparisonOperator="GreaterThanOrEqualToThreshold",
            TreatMissingData="notBreaching",
        )
