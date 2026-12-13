# scripts/teardown.ps1 — Limpieza de infraestructura Kintsugi Defender (PowerShell).
#
# Vacía los buckets S3 (evidencia con BypassGovernanceRetention para Object Lock
# y bucket señuelo), borra las access keys del usuario IAM del laboratorio y
# ejecuta `cdk destroy` para eliminar la pila CDK.
#
# Requisitos: AWS CLI, aws-cdk, y variables de entorno definidas (o .env).
# Uso: .\scripts\teardown.ps1

$ErrorActionPreference = "Continue"

# Cargar variables de entorno desde .env si existe.
$envFile = Join-Path -Path $PSScriptRoot -ChildPath "..\.env"
if (Test-Path $envFile) {
  Get-Content $envFile | Where-Object { $_ -match '^\s*[^#]' } | ForEach-Object {
    $parts = $_ -split '=', 2
    if ($parts.Length -eq 2) {
      $key = $parts[0].Trim()
      $value = $parts[1].Trim()
      Set-Item -Path "Env:$key" -Value $value
    }
  }
}

$region = $env:AWS_DEFAULT_REGION -or "us-east-1"
$evidenceBucket = $env:EVIDENCE_BUCKET -or ""
$decoyBucket = $env:DECOY_BUCKET -or ""
$decoyUserName = $env:DECOY_USER_NAME -or "kintsugi-decoy"

$env:AWS_DEFAULT_REGION = $region

Write-Host "[teardown] Región: $region"
Write-Host "[teardown] Bucket evidencia: $evidenceBucket"
Write-Host "[teardown] Bucket señuelo: $decoyBucket"
Write-Host "[teardown] Usuario IAM: $decoyUserName"

# 1. Vaciar bucket de evidencia (Object Lock governance → --bypass-governance-retention).
if ($evidenceBucket) {
  Write-Host "[teardown] Vacía bucket de evidencia: $evidenceBucket"
  $exists = aws s3api list-buckets --query "Buckets[?Name=='$evidenceBucket'].Name" --output text 2>$null
  if ($exists -match $evidenceBucket) {
    aws s3 rm "s3://$evidenceBucket" --recursive --bypass-governance-retention 2>$null | Out-Null
    Write-Host "[teardown] Bucket de evidencia vaciado."
  } else {
    Write-Host "[teardown] Bucket de evidencia no existe, se omite."
  }
} else {
  Write-Host "[teardown] EVIDENCE_BUCKET no definido, se omite vaciado de evidencia."
}

# 2. Vaciar bucket señuelo.
if ($decoyBucket) {
  Write-Host "[teardown] Vacía bucket señuelo: $decoyBucket"
  $exists = aws s3api list-buckets --query "Buckets[?Name=='$decoyBucket'].Name" --output text 2>$null
  if ($exists -match $decoyBucket) {
    aws s3 rm "s3://$decoyBucket" --recursive 2>$null | Out-Null
    Write-Host "[teardown] Bucket señuelo vaciado."
  } else {
    Write-Host "[teardown] Bucket señuelo no existe, se omite."
  }
} else {
  Write-Host "[teardown] DECOY_BUCKET no definido, se omite vaciado de señuelo."
}

# 3. Borrar access keys del usuario IAM del laboratorio.
if ($decoyUserName) {
  Write-Host "[teardown] Borra access keys del usuario IAM: $decoyUserName"
  $userExists = aws iam get-user --user-name "$decoyUserName" 2>$null
  if ($userExists) {
    $keys = aws iam list-access-keys --user-name "$decoyUserName" --query "AccessKeyMetadata[].AccessKeyId" --output text 2>$null
    foreach ($key in $keys) {
      Write-Host "[teardown] Borra access key: $key"
      aws iam delete-access-key --user-name "$decoyUserName" --access-key-id "$key" 2>$null | Out-Null
    }
    Write-Host "[teardown] Access keys borradas."
  } else {
    Write-Host "[teardown] Usuario IAM no existe, se omite borrado de access keys."
  }
} else {
  Write-Host "[teardown] DECOY_USER_NAME no definido, se omite borrado de access keys."
}

# 4. Ejecutar cdk destroy.
Write-Host "[teardown] Ejecuta cdk destroy..."
if (Get-Command cdk -ErrorAction SilentlyContinue) {
  cdk destroy --force 2>$null | Out-Null
  Write-Host "[teardown] cdk destroy completado."
} else {
  Write-Host "[teardown] AWS CDK CLI no encontrado. Ejecuta 'cdk destroy --force' manualmente."
}

Write-Host "[teardown] Limpieza finalizada."
