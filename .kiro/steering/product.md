# Kintsugi Defender — Product Steering

## Purpose

Kintsugi Defender is the backend of a Purple Team simulation system. Two AI agents compete inside an isolated AWS lab account: an Attacker Agent emulates MITRE ATT&CK techniques from a fixed closed catalog against decoy resources, while a Defender Agent investigates using only CloudTrail logs, reconstructs the attack timeline, calculates the blast radius, seals forensic evidence, and generates typed remediation recommendations. The full cycle ends with a re-attack that verifies whether the applied fixes were effective, and a 0-100 score measures the security posture improvement.

## Target Users

- **On-call developer / security student**: runs the lab to study real AWS attack patterns and defensive responses in a safe, reproducible environment.
- **Security operator**: approves or rejects remediation recommendations before any change is applied to the account; monitors the live execution via the dashboard.
- **Frontend developer (dashboard repo)**: consumes this backend exclusively through its REST API to display live status, timeline, recommendations, evidence verification, and scores.

## Core Principles

### Evidence First
Every finding, recommendation, and score must be traceable to a concrete CloudTrail event ID. No claim is made without a log reference.

### Human in the Loop
No remediation is applied to the AWS account without an explicit human approval action. The system never self-remediates.

### Lab Only
All attacker actions are restricted to the lab sandbox account and ARNs on the allowlist. Techniques outside the closed catalog are forbidden. No real data, no external accounts, no live production systems.

### Keep It Working End-to-End
Prefer a complete working cycle (attack → investigate → recommend → approve → re-attack → score) over many half-finished features. Complexity that does not serve the demo is out of scope.

### Verifiable Correctness
The five correctness properties must hold at all times: allowlist enforcement, kill switch interrupt, evidence hash round-trip, approval-before-apply, and no boto3 in domain/application layers.
