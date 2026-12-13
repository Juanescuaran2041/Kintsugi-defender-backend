#!/usr/bin/env bash
#
# scripts/teardown.sh — Limpieza de infraestructura Kintsugi Defender.
#
# Vacía los buckets S3 (evidencia con BypassGovernanceRetention para Object Lock
# y bucket señuelo), borra las access keys del usuario IAM del laboratorio y
# ejecuta `cdk destroy` para eliminar la pila CDK.
#
# Requisitos: AWS CLI, aws-cdk, jq, y variables de entorno definidas (o .env).
# Uso: ./scripts/teardown.sh
#

set -euo pipefail

# Cargar variables de entorno desde .env si existe.
if [[ -f .env ]]; then
  # shellcheck disable=SC2046
  export $(grep -v '^#' .env | xargs)
fi

REGION="${AWS_DEFAULT_REGION:-us-east-1}"
EVIDENCE_BUCKET="${EVIDENCE_BUCKET:-}"
DECOY_BUCKET="${DECOY_BUCKET:-}"
DECOY_USER_NAME="${DECOY_USER_NAME:-kintsugi-decoy}"
AWS_ACCOUNT_ID="${AWS_ACCOUNT_ID:-}"

export AWS_DEFAULT_REGION="$REGION"

echo "[teardown] Región: $REGION"
echo "[teardown] Bucket evidencia: $EVIDENCE_BUCKET"
echo "[teardown] Bucket señuelo: $DECOY_BUCKET"
echo "[teardown] Usuario IAM: $DECOY_USER_NAME"

# 1. Vaciar bucket de evidencia (Object Lock governance → --bypass-governance-retention).
if [[ -n "$EVIDENCE_BUCKET" ]]; then
  echo "[teardown] Vacía bucket de evidencia: $EVIDENCE_BUCKET"
  if aws s3api list-buckets --query "Buckets[?Name=='$EVIDENCE_BUCKET'].Name" --output text 2>/dev/null | grep -q "$EVIDENCE_BUCKET"; then
    aws s3 rm "s3://$EVIDENCE_BUCKET" --recursive --bypass-governance-retention 2>/dev/null || true
    echo "[teardown] Bucket de evidencia vaciado."
  else
    echo "[teardown] Bucket de evidencia no existe, se omite."
  fi
else
  echo "[teardown] EVIDENCE_BUCKET no definido, se omite vaciado de evidencia."
fi

# 2. Vaciar bucket señuelo.
if [[ -n "$DECOY_BUCKET" ]]; then
  echo "[teardown] Vacía bucket señuelo: $DECOY_BUCKET"
  if aws s3api list-buckets --query "Buckets[?Name=='$DECOY_BUCKET'].Name" --output text 2>/dev/null | grep -q "$DECOY_BUCKET"; then
    aws s3 rm "s3://$DECOY_BUCKET" --recursive 2>/dev/null || true
    echo "[teardown] Bucket señuelo vaciado."
  else
    echo "[teardown] Bucket señuelo no existe, se omite."
  fi
else
  echo "[teardown] DECOY_BUCKET no definido, se omite vaciado de señuelo."
fi

# 3. Borrar access keys del usuario IAM del laboratorio.
if [[ -n "$DECOY_USER_NAME" ]]; then
  echo "[teardown] Borra access keys del usuario IAM: $DECOY_USER_NAME"
  if aws iam get-user --user-name "$DECOY_USER_NAME" >/dev/null 2>&1; then
    KEYS=$(aws iam list-access-keys --user-name "$DECOY_USER_NAME" \
      --query "AccessKeyMetadata[].AccessKeyId" --output text 2>/dev/null || true)
    for KEY in $KEYS; do
      echo "[teardown] Borra access key: $KEY"
      aws iam delete-access-key --user-name "$DECOY_USER_NAME" --access-key-id "$KEY" 2>/dev/null || true
    done
    echo "[teardown] Access keys borradas."
  else
    echo "[teardown] Usuario IAM no existe, se omite borrado de access keys."
  fi
else
  echo "[teardown] DECOY_USER_NAME no definido, se omite borrado de access keys."
fi

# 4. Ejecutar cdk destroy.
echo "[teardown] Ejecuta cdk destroy..."
if command -v cdk >/dev/null 2>&1; then
  cdk destroy --force 2>/dev/null || true
  echo "[teardown] cdk destroy completado."
else
  echo "[teardown] AWS CDK CLI no encontrado. Ejecuta 'cdk destroy --force' manualmente."
fi

echo "[teardown] Limpieza finalizada."
