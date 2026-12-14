"""Borra todo el laboratorio: `python scripts/teardown.py` con las credenciales de la cuenta.

La evidencia tiene Object Lock en modo governance, así que hay que borrar cada versión
con BypassGovernanceRetention antes de destruir el stack (R1.2, R12.4).
"""

import subprocess

import boto3

STACK = "KintsugiDefender"
REGION = "us-east-1"


def main() -> None:
    cf = boto3.client("cloudformation", region_name=REGION)
    salidas = {
        o["OutputKey"]: o["OutputValue"]
        for o in cf.describe_stacks(StackName=STACK)["Stacks"][0]["Outputs"]
    }
    s3 = boto3.client("s3", region_name=REGION)
    bucket = salidas["BucketEvidencia"]
    for pagina in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for objeto in pagina.get("Versions", []) + pagina.get("DeleteMarkers", []):
            s3.delete_object(
                Bucket=bucket, Key=objeto["Key"], VersionId=objeto["VersionId"],
                BypassGovernanceRetention=True,
            )
    # Las claves inactivas y políticas que dejó un run impiden borrar el usuario señuelo.
    iam = boto3.client("iam")
    for nombre in iam.list_user_policies(UserName="kintsugi-decoy")["PolicyNames"]:
        if nombre.startswith("KintsugiDeny"):
            iam.delete_user_policy(UserName="kintsugi-decoy", PolicyName=nombre)
    events = boto3.client("events", region_name=REGION)
    for regla in events.list_rules(NamePrefix="Kintsugi")["Rules"]:
        if regla["Name"] in ("KintsugiClaveFiltrada", "KintsugiEscalada"):
            events.delete_rule(Name=regla["Name"])
    boto3.client("cloudwatch", region_name=REGION).delete_alarms(
        AlarmNames=["KintsugiClaveFiltrada", "KintsugiEscalada"]
    )
    subprocess.run("npx aws-cdk destroy --force", shell=True, check=True)


if __name__ == "__main__":
    main()
