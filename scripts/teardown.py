"""Delete the whole lab: `python scripts/teardown.py` with the account credentials.

The evidence bucket uses Object Lock in governance mode, so every version has to be
deleted with BypassGovernanceRetention before the stack can be destroyed
(R1.2, R12.4).
"""

import subprocess

import boto3

STACK = "KintsugiDefender"
REGION = "us-east-1"


def main() -> None:
    cf = boto3.client("cloudformation", region_name=REGION)
    outputs = {
        o["OutputKey"]: o["OutputValue"]
        for o in cf.describe_stacks(StackName=STACK)["Stacks"][0]["Outputs"]
    }
    s3 = boto3.client("s3", region_name=REGION)
    bucket = outputs["BucketEvidencia"]
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for obj in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(
                Bucket=bucket, Key=obj["Key"], VersionId=obj["VersionId"],
                BypassGovernanceRetention=True,
            )
    # Inactive keys and policies left behind by a run block deleting the decoy user.
    iam = boto3.client("iam")
    for name in iam.list_user_policies(UserName="kintsugi-decoy")["PolicyNames"]:
        if name.startswith("KintsugiDeny"):
            iam.delete_user_policy(UserName="kintsugi-decoy", PolicyName=name)
    events = boto3.client("events", region_name=REGION)
    for rule in events.list_rules(NamePrefix="Kintsugi")["Rules"]:
        if rule["Name"] in ("KintsugiClaveFiltrada", "KintsugiEscalada"):
            events.delete_rule(Name=rule["Name"])
    boto3.client("cloudwatch", region_name=REGION).delete_alarms(
        AlarmNames=["KintsugiClaveFiltrada", "KintsugiEscalada"]
    )
    subprocess.run("npx aws-cdk destroy --force", shell=True, check=True)


if __name__ == "__main__":
    main()
