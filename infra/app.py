"""Aplicación CDK: `npx aws-cdk deploy` (ver README)."""

import os

import aws_cdk as cdk
from stack import KintsugiStack

app = cdk.App()
KintsugiStack(
    app,
    "KintsugiDefender",
    env=cdk.Environment(account=os.environ.get("CDK_DEFAULT_ACCOUNT"), region="us-east-1"),
)
app.synth()
