# Predicción de correcciones en la próxima revisión

El clasificador estima si la próxima revisión requerirá alguna corrección a partir de tres indicadores agregados que introduce el usuario. Funciona antes de un ejercicio y no inspecciona recursos ni modifica permisos. El puntaje de defensa de las ejecuciones sigue siendo una métrica separada.

## Evidencia de entrenamiento

El trabajo de **Amazon SageMaker Processing** `kintsugi-review-1797308364` en `us-east-1` ejecutó [train_review.py](../scripts/train_review.py) con scikit-learn. El ajuste se realizó dentro del trabajo Processing. Para comprobarlo en la consola, consulta Processing jobs. El [artefacto](../src/application/review_model.json) contiene los coeficientes exportados, la escala de entrada, las métricas, la huella del script ejecutado y una predicción de prueba. El campo `script_sha256` identifica el archivo original enviado a S3, que incluye una línea vacía final adicional (CRLF). Lambda usa esos pesos directamente, sin un endpoint de inferencia permanente.

El generador usa una semilla fija y crea 5.000 observaciones independientes. Las etiquetas son muestras de una distribución de Bernoulli con probabilidad logística y ruido. La relación entre los indicadores y el resultado es una hipótesis del generador. La regresión logística se ajustó con 4.000 ejemplos. Los otros 1.000 se reservaron mediante partición estratificada para evaluar el modelo.

| Métrica de prueba | Resultado |
|---|---:|
| Exactitud con umbral 0,5 | 72,1 % |
| Exactitud al elegir siempre la clase mayoritaria | 53,3 % |
| Área bajo la curva ROC | 0,8016 |
| Puntuación de Brier | 0,1815 |

Estos valores solo describen la distribución sintética. Una validación empresarial requeriría auditorías históricas etiquetadas y una prueba posterior en el tiempo, separada por organización. No hay validación sobre incidentes reales.

## API y asistente

`POST /review` requiere el token de operador en el encabezado de autorización habitual. El cuerpo admite exactamente tres enteros, con porcentajes de 0 a 100 y antigüedad de 0 a 365 días.

```json
{"mfa_percent": 60, "unencrypted_percent": 25, "key_age_days": 120}
```

La API devuelve la probabilidad en una escala de 0 a 1, la acción prioritaria y una explicación opcional. Para priorizar, calcula el resultado con cada indicador por separado en su extremo favorable y elige el cambio que más reduce la estimación. El extremo de comparación es una referencia matemática, no una meta obligatoria. Si todos están en su extremo favorable, recomienda mantener la revisión periódica.

Bedrock recibe solo la probabilidad y la medida propuesta para explicar el motivo en español. Si el modelo generativo falla, la recomendación sigue disponible. Esta ruta no utiliza el proveedor externo del chat. La API rechaza entradas inválidas con 400 y solicitudes sin autorización con 401.

## Reproducción

1. Usa un rol de ejecución de SageMaker con lectura del prefijo de entrada, escritura en el prefijo de salida y permisos de registro. Carga únicamente `scripts/train_review.py` en el prefijo de entrada de un bucket privado.
2. Crea un trabajo Processing en us-east-1 con la imagen oficial de scikit-learn `1.2-1-cpu-py3`, una instancia `ml.t3.medium`, aislamiento de red y un límite de 600 segundos. Monta la entrada en `/opt/ml/processing/input` y la salida en `/opt/ml/processing/output`. Usa como comando `python3 /opt/ml/processing/input/train_review.py`.
3. Tras completar el trabajo, comprueba las métricas del JSON de salida y añade los campos de procedencia `job`, `region` y `script_sha256` del nuevo trabajo antes de sustituir el artefacto del proyecto.
4. Ejecuta `python -m pytest tests/unit/test_review.py`. La prueba compara la inferencia de Lambda con la muestra exportada por scikit-learn. El flujo de publicación del backend incluye el JSON como parte de la aplicación.

El entrenamiento genera cargos de procesamiento y almacenamiento. Las consultas posteriores usan Lambda y, cuando está disponible, Bedrock.
